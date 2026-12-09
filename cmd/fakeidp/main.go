// fakeidp is a development-only OIDC provider for end-to-end tests. It speaks
// the same authorization-code + PKCE flow as Google, but skips the login UI: the
// authorization endpoint immediately redirects back with a code, and ?user=
// selects the identity (alice or bob).
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// fakeUser is one identity the fake IdP can sign in. alice is the admin of the
// E2E suite (her email is in BASTIO_ADMIN_EMAILS); bob is an ordinary user.
type fakeUser struct {
	Sub   string
	Email string
	Name  string
}

var (
	alice = fakeUser{Sub: "user-1", Email: "alice@example.com", Name: "Alice"}
	bob   = fakeUser{Sub: "user-2", Email: "bob@example.com", Name: "Bob"}
)

// pendingCode is an issued authorization code waiting for the token exchange.
type pendingCode struct {
	user      fakeUser
	challenge string
	redirect  string
	nonce     string
	expires   time.Time
}

var (
	mu     sync.Mutex
	codes  = map[string]pendingCode{}
	tokens = map[string]fakeUser{} // access token -> user (userinfo)
	signer *rsa.PrivateKey
)

const kid = "fakeidp-rs256-1"

// baseURL is the address a browser can reach. The default keeps local dev/E2E
// unchanged; remote deployments set BASTIO_FAKEIDP_PUBLIC_URL so redirects do
// not point at localhost.
func baseURL() string {
	if v := strings.TrimRight(os.Getenv("BASTIO_FAKEIDP_PUBLIC_URL"), "/"); v != "" {
		return v
	}
	return "http://localhost:8089"
}

func issuer() string { return baseURL() }

func clientID() string {
	if v := os.Getenv("BASTIO_FAKEIDP_CLIENT_ID"); v != "" {
		return v
	}
	return "bastio"
}

func clientSecret() string {
	if v := os.Getenv("BASTIO_FAKEIDP_CLIENT_SECRET"); v != "" {
		return v
	}
	return "fake-client-secret"
}

// isPublic reports whether the browser-facing URL is reachable from the
// public internet. Loopback, private/link-local addresses and single-label
// names (docker services, CI bridges such as the dataplane netns) are local.
// A public fakeidp hands out identities to whoever can reach it, so it must be
// gated (see startupError) and must not default to an admin.
func isPublic() bool {
	u, err := url.Parse(baseURL())
	if err != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
	}
	return strings.Contains(host, ".")
}

func approveSecret() string { return os.Getenv("BASTIO_FAKEIDP_APPROVE_SECRET") }

// startupError refuses to boot a public fakeidp without an approve secret: the
// authorization endpoint is the "login form" and would otherwise sign in
// anyone as the default user.
func startupError() error {
	if isPublic() && approveSecret() == "" {
		return fmt.Errorf("BASTIO_FAKEIDP_PUBLIC_URL %q is not localhost: set BASTIO_FAKEIDP_APPROVE_SECRET "+
			"(the authorization endpoint requires it via basic-auth password or X-Approve-Secret header)", baseURL())
	}
	return nil
}

// defaultUser is who /authorize signs in when ?user= is absent. Local dev/E2E
// keeps alice (admin) for convenience; a public fakeidp defaults to the
// non-admin bob unless BASTIO_FAKEIDP_DEFAULT_USER says otherwise.
func defaultUser() fakeUser {
	if v := os.Getenv("BASTIO_FAKEIDP_DEFAULT_USER"); v == "alice" || v == "bob" {
		user, _ := userByName(v)
		return user
	}
	if isPublic() {
		return bob
	}
	return alice
}

func userByName(name string) (fakeUser, bool) {
	switch name {
	case "alice":
		return alice, true
	case "bob":
		return bob, true
	}
	return fakeUser{}, false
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

func randomHex(bytes int) string {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("random: %v", err)
	}
	return hex.EncodeToString(b)
}

func main() {
	if err := startupError(); err != nil {
		log.Fatalf("fakeidp: %v", err)
	}
	var err error
	signer, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("generate signing key: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", discovery)
	mux.HandleFunc("/authorize", authorize)
	mux.HandleFunc("/token", token)
	mux.HandleFunc("/jwks", jwks)
	mux.HandleFunc("/userinfo", userinfo)
	log.Printf("fake OIDC provider listening on :8089 (issuer %s)", issuer())
	log.Fatal(http.ListenAndServe(":8089", mux))
}

func discovery(w http.ResponseWriter, _ *http.Request) {
	write(w, http.StatusOK, map[string]any{
		"issuer":                                issuer(),
		"authorization_endpoint":                issuer() + "/authorize",
		"token_endpoint":                        issuer() + "/token",
		"jwks_uri":                              issuer() + "/jwks",
		"userinfo_endpoint":                     issuer() + "/userinfo",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

// authorize validates the client, redirect URI, state and PKCE, then redirects
// straight back with a code: there is no consent page by design.
func authorize(w http.ResponseWriter, r *http.Request) {
	if !authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="fakeidp authorize"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	if q.Get("response_type") != "code" {
		http.Error(w, "unsupported response_type", http.StatusBadRequest)
		return
	}
	if q.Get("client_id") != clientID() {
		http.Error(w, "unknown client_id", http.StatusBadRequest)
		return
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || (redirect.Scheme != "http" && redirect.Scheme != "https") || redirect.Host == "" {
		http.Error(w, "redirect_uri must be an absolute http(s) URL", http.StatusBadRequest)
		return
	}
	state := q.Get("state")
	if state == "" {
		http.Error(w, "state is required", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "PKCE with S256 is required", http.StatusBadRequest)
		return
	}
	user := defaultUser()
	if name := q.Get("user"); name != "" {
		u, ok := userByName(name)
		if !ok {
			http.Error(w, "unknown user", http.StatusBadRequest)
			return
		}
		user = u
	}
	code := randomHex(16)
	mu.Lock()
	codes[code] = pendingCode{
		user: user, challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"),
		nonce: q.Get("nonce"), expires: time.Now().Add(5 * time.Minute),
	}
	mu.Unlock()

	redirectQuery := redirect.Query()
	redirectQuery.Set("code", code)
	redirectQuery.Set("state", state)
	redirect.RawQuery = redirectQuery.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// token verifies the code, client credentials and PKCE verifier, then returns
// a signed RS256 ID token plus an access token for /userinfo.
func token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Form.Get("grant_type") != "authorization_code" {
		write(w, http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
		return
	}
	if r.Form.Get("client_id") != clientID() ||
		subtle.ConstantTimeCompare([]byte(r.Form.Get("client_secret")), []byte(clientSecret())) != 1 {
		write(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
		return
	}
	code := r.Form.Get("code")
	mu.Lock()
	pending, ok := codes[code]
	if ok {
		delete(codes, code) // single use, also on a failed PKCE check
	}
	mu.Unlock()
	if !ok || time.Now().After(pending.expires) {
		write(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	if pending.redirect != r.Form.Get("redirect_uri") {
		write(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(pending.challenge)) != 1 {
		write(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}

	now := time.Now()
	claims := map[string]any{
		"iss":            issuer(),
		"sub":            pending.user.Sub,
		"aud":            clientID(),
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
		"nonce":          pending.nonce,
		"email":          pending.user.Email,
		"email_verified": true,
		"name":           pending.user.Name,
	}
	idToken, err := signJWT(claims)
	if err != nil {
		http.Error(w, "sign id_token: "+err.Error(), http.StatusInternalServerError)
		return
	}
	access := randomHex(24)
	mu.Lock()
	tokens[access] = pending.user
	mu.Unlock()
	write(w, http.StatusOK, map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idToken,
		"scope":        strings.Join(strings.Fields(r.Form.Get("scope")), " "),
	})
}

func signJWT(claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func jwks(w http.ResponseWriter, _ *http.Request) {
	pub := signer.PublicKey
	e := big.NewInt(int64(pub.E)).Bytes()
	write(w, http.StatusOK, map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}},
	})
}

func userinfo(w http.ResponseWriter, r *http.Request) {
	access := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	mu.Lock()
	user, ok := tokens[access]
	mu.Unlock()
	if !ok {
		write(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	write(w, http.StatusOK, map[string]any{
		"sub": user.Sub, "email": user.Email, "email_verified": true, "name": user.Name,
	})
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
