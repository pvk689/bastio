// fakeidp is a development-only stub Keycloak for end-to-end tests.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
)

var (
	mu       sync.Mutex
	issued   = map[string]bool{}   // device codes handed out by /auth/device
	approved = map[string]string{} // device code -> fake IdP user key
)

const (
	aliceToken = "kc-access"     // alice has bastio-admins (admin UI access)
	bobToken   = "kc-access-bob" // bob is an ordinary user, for the 403 case
)

// verificationBaseURL is the address a browser can reach. The default keeps
// local dev/E2E unchanged; remote deployments set this to the public host so
// the device-flow approval page is not stuck at localhost.
func verificationBaseURL() string {
	if v := strings.TrimRight(os.Getenv("BASTIO_FAKEIDP_PUBLIC_URL"), "/"); v != "" {
		return v
	}
	return "http://localhost:8089"
}

// isPublic reports whether the browser-facing URL is anything other than
// loopback. A public fakeidp hands out identities to whoever can reach it, so
// it must be gated (see startupError) and must not default to an admin.
func isPublic() bool {
	u, err := url.Parse(verificationBaseURL())
	if err != nil {
		return true
	}
	switch strings.ToLower(u.Hostname()) {
	case "localhost", "127.0.0.1", "::1":
		return false
	}
	return true
}

func approveSecret() string { return os.Getenv("BASTIO_FAKEIDP_APPROVE_SECRET") }

// startupError refuses to boot a public fakeidp without an approve secret.
func startupError() error {
	if isPublic() && approveSecret() == "" {
		return fmt.Errorf("BASTIO_FAKEIDP_PUBLIC_URL %q is not localhost: set BASTIO_FAKEIDP_APPROVE_SECRET "+
			"(approve requires it via basic-auth password or X-Approve-Secret header)", verificationBaseURL())
	}
	return nil
}

// defaultUser is who /approve signs in when ?user= is absent. Local dev/E2E
// keeps alice (admin) for convenience; a public fakeidp defaults to the
// non-admin bob unless BASTIO_FAKEIDP_DEFAULT_USER says otherwise.
func defaultUser() string {
	if v := os.Getenv("BASTIO_FAKEIDP_DEFAULT_USER"); v == "alice" || v == "bob" {
		return v
	}
	if isPublic() {
		return "bob"
	}
	return "alice"
}

// authorized checks the approve secret (basic-auth password or header). With
// no secret configured (localhost only, enforced by startupError) it allows.
func authorized(r *http.Request) bool {
	want := approveSecret()
	if want == "" {
		return true
	}
	got := r.Header.Get("X-Approve-Secret")
	if _, pw, ok := r.BasicAuth(); ok && got == "" {
		got = pw
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func randomCode() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("random: %v", err)
	}
	return "dev-" + hex.EncodeToString(b)
}

func main() {
	if err := startupError(); err != nil {
		log.Fatalf("fakeidp: %v", err)
	}
	http.HandleFunc("/realms/bastio/protocol/openid-connect/auth/device", device)
	http.HandleFunc("/realms/bastio/protocol/openid-connect/token", token)
	http.HandleFunc("/realms/bastio/protocol/openid-connect/userinfo", userinfo)
	http.HandleFunc("/approve", approve)
	log.Println("fake IdP listening on :8089")
	log.Fatal(http.ListenAndServe(":8089", nil))
}

func device(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	code := randomCode()
	mu.Lock()
	issued[code] = true
	mu.Unlock()
	// verification_uri_complete mirrors Keycloak: the verification page with
	// the code already filled in. fakeidp's approve page takes the device
	// code, so here the complete URI carries it too.
	verify := verificationBaseURL() + "/approve?code=" + code
	write(w, http.StatusOK, map[string]any{
		"device_code":               code,
		"user_code":                 "ABCD-1234",
		"verification_uri":          verify,
		"verification_uri_complete": verify,
		"interval":                  1,
		"expires_in":                600,
	})
}

func approve(w http.ResponseWriter, r *http.Request) {
	if !authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="fakeidp approve"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	code := r.URL.Query().Get("code")
	// alice belongs to bastio-admins; ?user=bob approves as a non-admin (used by
	// the admin 403 assertion). The default is alice locally, bob when public.
	user := r.URL.Query().Get("user")
	if user == "" {
		user = defaultUser()
	}
	if user != "alice" && user != "bob" {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	mu.Lock()
	known := issued[code]
	if known {
		approved[code] = user
	}
	mu.Unlock()
	if !known {
		http.Error(w, "unknown device code", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<h1>Approved %s (%s)</h1>", html.EscapeString(code), html.EscapeString(user))
}

func token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	grant := r.Form.Get("grant_type")
	if grant != "urn:ietf:params:oauth:grant-type:device_code" && grant != "device_code" {
		// Never mint a token for an unrecognised grant (it used to be alice's).
		write(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	code := r.Form.Get("device_code")
	mu.Lock()
	user, ok := approved[code]
	known := issued[code]
	mu.Unlock()
	if !known {
		write(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	if !ok {
		write(w, http.StatusBadRequest, map[string]any{"error": "authorization_pending"})
		return
	}
	access := aliceToken
	if user == "bob" {
		access = bobToken
	}
	write(w, http.StatusOK, map[string]any{
		"access_token": access, "refresh_token": "kc-refresh", "expires_in": 300,
	})
}

func userinfo(w http.ResponseWriter, r *http.Request) {
	// Trusted posture claims: the control plane normalises these to the
	// policy keys managed/client_version/os. Clients cannot override them
	// with X-Bastio-* headers.
	access := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if access == bobToken {
		write(w, http.StatusOK, map[string]any{
			"sub": "user-2", "email": "bob@example.com", "name": "Bob",
			"groups":         []string{"engineering"},
			"bastio_managed": true, "bastio_client_version": "0.2.0", "bastio_device_os": "linux",
		})
		return
	}
	write(w, http.StatusOK, map[string]any{
		"sub": "user-1", "email": "alice@example.com", "name": "Alice",
		// bastio-admins is an IdP-sourced group: membership here is what grants
		// the admin JWT (see config.example.yaml: admin.group).
		"groups":         []string{"engineering", "bastio-admins"},
		"bastio_managed": true, "bastio_client_version": "0.2.0", "bastio_device_os": "linux",
	})
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
