package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// ensureSigner initialises the process-wide signing key the handlers use.
func ensureSigner(t *testing.T) {
	t.Helper()
	if signer != nil {
		return
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer = key
}

func TestBaseURLAndDiscovery(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "http://203.0.113.5:8089/")
	rr := httptest.NewRecorder()
	discovery(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var body struct {
		Issuer        string `json:"issuer"`
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
		JWKS          string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Issuer != "http://203.0.113.5:8089" {
		t.Fatalf("issuer = %q", body.Issuer)
	}
	for got, want := range map[string]string{
		body.Authorization: "/authorize", body.Token: "/token", body.JWKS: "/jwks",
	} {
		if !strings.HasPrefix(got, body.Issuer) || !strings.HasSuffix(got, want) {
			t.Errorf("endpoint %q does not belong to issuer %q (want suffix %q)", got, body.Issuer, want)
		}
	}

	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "")
	if got := baseURL(); got != "http://localhost:8089" {
		t.Fatalf("default base = %q", got)
	}
}

func authorizeReq(t *testing.T, query string, mod func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+query, nil)
	if mod != nil {
		mod(req)
	}
	authorize(rr, req)
	return rr
}

func pkcePair() (verifier, challenge string) {
	verifier = strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// issueCode runs /authorize and returns the code the fake redirected with.
func issueCode(t *testing.T, user string) (code, verifier string) {
	t.Helper()
	ensureSigner(t)
	verifier, challenge := pkcePair()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID())
	q.Set("redirect_uri", "http://bastio.test/auth/google/callback")
	q.Set("state", "state-1")
	q.Set("nonce", "nonce-1")
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if user != "" {
		q.Set("user", user)
	}
	rr := authorizeReq(t, q.Encode(), nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("authorize = %d: %s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Query().Get("state") != "state-1" {
		t.Fatalf("state not echoed: %s", loc)
	}
	code = loc.Query().Get("code")
	if code == "" {
		t.Fatal("authorize redirect has no code")
	}
	return code, verifier
}

func exchange(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	token(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func tokenForm(code, verifier string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID()},
		"client_secret": {clientSecret()},
		"redirect_uri":  {"http://bastio.test/auth/google/callback"},
		"code":          {code},
		"code_verifier": {verifier},
	}
}

func decodeIDToken(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func verifySignature(t *testing.T, tok string) {
	t.Helper()
	parts := strings.Split(tok, ".")
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(&signer.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("ID token signature does not verify: %v", err)
	}
}

func TestAuthorizeValidatesRequest(t *testing.T) {
	ensureSigner(t)
	base := url.Values{}
	base.Set("response_type", "code")
	base.Set("client_id", clientID())
	base.Set("redirect_uri", "http://bastio.test/auth/google/callback")
	base.Set("state", "s")
	base.Set("code_challenge", "abc")
	base.Set("code_challenge_method", "S256")

	for name, mutate := range map[string]func(url.Values){
		"wrong client":        func(q url.Values) { q.Set("client_id", "someone-else") },
		"missing state":       func(q url.Values) { q.Del("state") },
		"missing PKCE":        func(q url.Values) { q.Del("code_challenge") },
		"plain PKCE":          func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"relative redirect":   func(q url.Values) { q.Set("redirect_uri", "/callback") },
		"wrong response type": func(q url.Values) { q.Set("response_type", "token") },
		"unknown user":        func(q url.Values) { q.Set("user", "mallory") },
	} {
		q := url.Values{}
		for k, v := range base {
			q[k] = append([]string(nil), v...)
		}
		mutate(q)
		if rr := authorizeReq(t, q.Encode(), nil); rr.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, rr.Code)
		}
	}
}

func TestTokenExchangeAndUserSelection(t *testing.T) {
	for _, tc := range []struct {
		user  string
		email string
		sub   string
	}{
		{"", "alice@example.com", "user-1"},
		{"alice", "alice@example.com", "user-1"},
		{"bob", "bob@example.com", "user-2"},
	} {
		t.Run("user="+tc.user, func(t *testing.T) {
			code, verifier := issueCode(t, tc.user)
			status, out := exchange(t, tokenForm(code, verifier))
			if status != http.StatusOK {
				t.Fatalf("token = %d: %v", status, out)
			}
			idToken, _ := out["id_token"].(string)
			if idToken == "" {
				t.Fatal("no id_token")
			}
			verifySignature(t, idToken)
			claims := decodeIDToken(t, idToken)
			if claims["iss"] != issuer() || claims["aud"] != clientID() ||
				claims["email"] != tc.email || claims["sub"] != tc.sub ||
				claims["nonce"] != "nonce-1" || claims["email_verified"] != true {
				t.Fatalf("unexpected claims: %v", claims)
			}
			if exp := claims["exp"].(float64); exp <= claims["iat"].(float64) {
				t.Fatalf("exp not after iat: %v", claims)
			}
			// The access token works at /userinfo.
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+out["access_token"].(string))
			userinfo(rr, req)
			if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), tc.email) {
				t.Fatalf("userinfo = %d %s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestTokenRejectsBadSecretPKCEAndReplay(t *testing.T) {
	code, verifier := issueCode(t, "")

	bad := tokenForm(code, verifier)
	bad.Set("client_secret", "wrong")
	if status, out := exchange(t, bad); status != http.StatusUnauthorized || out["error"] != "invalid_client" {
		t.Fatalf("wrong secret = %d %v", status, out)
	}

	bad = tokenForm(code, "not-the-verifier")
	if status, out := exchange(t, bad); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier = %d %v", status, out)
	}

	// The failed PKCE attempt consumed the code: a replay can never succeed.
	if status, out := exchange(t, tokenForm(code, verifier)); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("replayed code = %d %v", status, out)
	}

	code, verifier = issueCode(t, "")
	if status, _ := exchange(t, tokenForm(code, verifier)); status != http.StatusOK {
		t.Fatalf("fresh code = %d", status)
	}
	if status, _ := exchange(t, tokenForm(code, verifier)); status != http.StatusBadRequest {
		t.Fatalf("second exchange of a used code = %d", status)
	}
}

func TestTokenRejectsUnknownGrantAndCode(t *testing.T) {
	for _, form := range []url.Values{
		{"grant_type": {"password"}, "username": {"a"}, "password": {"b"}},
		{"grant_type": {"refresh_token"}, "refresh_token": {"r"}},
		{},
	} {
		if status, out := exchange(t, form); status != http.StatusBadRequest || out["access_token"] != nil {
			t.Fatalf("grant %v: %d %v", form, status, out)
		}
	}
	form := tokenForm("never-issued", strings.Repeat("v", 43))
	if status, out := exchange(t, form); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("unissued code: %d %v", status, out)
	}
}

func TestAuthorizeRequiresSecretWhenPublic(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "https://v.example.net")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "s3cret-value")
	ensureSigner(t)
	_, challenge := pkcePair()
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID()},
		"redirect_uri": {"https://v.example.net/auth/google/callback"}, "state": {"s"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	if rr := authorizeReq(t, q.Encode(), nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("no secret: %d, want 401", rr.Code)
	}
	if rr := authorizeReq(t, q.Encode(), func(r *http.Request) { r.SetBasicAuth("x", "wrong") }); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d, want 401", rr.Code)
	}
	if rr := authorizeReq(t, q.Encode(), func(r *http.Request) { r.Header.Set("X-Approve-Secret", "s3cret-value") }); rr.Code != http.StatusFound {
		t.Fatalf("header secret: %d, want 302", rr.Code)
	}
}

func TestPublicDefaultUserIsNotAdmin(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "https://v.example.net")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "s3cret-value")
	t.Setenv("BASTIO_FAKEIDP_DEFAULT_USER", "")
	ensureSigner(t)
	verifier, challenge := pkcePair()
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID()},
		"redirect_uri": {"https://v.example.net/cb"}, "state": {"s"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	rr := authorizeReq(t, q.Encode(), func(r *http.Request) { r.Header.Set("X-Approve-Secret", "s3cret-value") })
	loc, _ := url.Parse(rr.Header().Get("Location"))
	code := loc.Query().Get("code")
	form := tokenForm(code, verifier)
	form.Set("redirect_uri", "https://v.example.net/cb")
	if status, out := exchange(t, form); status != http.StatusOK {
		t.Fatalf("public exchange = %d %v", status, out)
	} else if email := decodeIDToken(t, out["id_token"].(string))["email"]; email != "bob@example.com" {
		t.Fatalf("public default signed in %v, want bob", email)
	}

	// Local default stays alice so E2E keeps working.
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "")
	code, verifier = issueCode(t, "")
	localStatus, localOut := exchange(t, tokenForm(code, verifier))
	if localStatus != http.StatusOK {
		t.Fatalf("local exchange = %d %v", localStatus, localOut)
	}
	if email := decodeIDToken(t, localOut["id_token"].(string))["email"]; email != "alice@example.com" {
		t.Fatalf("local default = %v, want alice", email)
	}
}

func TestStartupRefusesPublicWithoutSecret(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "https://v.example.net")
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "")
	if startupError() == nil {
		t.Fatal("public fakeidp without secret must refuse to start")
	}
	t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "x")
	if err := startupError(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"", "http://localhost:8089", "http://127.0.0.1:8089", "http://[::1]:8089",
		// private addresses and single-label names are not public (docker/CI)
		"http://10.99.0.1:8089", "http://172.18.0.5:8089", "http://fakeidp:8089",
	} {
		t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", u)
		t.Setenv("BASTIO_FAKEIDP_APPROVE_SECRET", "")
		if err := startupError(); err != nil {
			t.Fatalf("%q should be allowed without secret: %v", u, err)
		}
	}
}

func TestCodesAreRandomAndGuessingFails(t *testing.T) {
	t.Setenv("BASTIO_FAKEIDP_PUBLIC_URL", "")
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		code, _ := issueCode(t, "alice")
		if seen[code] || len(code) < 32 {
			t.Fatalf("weak or repeated code %q", code)
		}
		seen[code] = true
	}
}

func TestJWKSContainsSigningKey(t *testing.T) {
	ensureSigner(t)
	rr := httptest.NewRecorder()
	jwks(rr, httptest.NewRequest(http.MethodGet, "/jwks", nil))
	var doc struct {
		Keys []struct {
			Kty, Kid, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 1 || doc.Keys[0].Kty != "RSA" || doc.Keys[0].Kid != kid ||
		doc.Keys[0].N == "" || doc.Keys[0].E == "" {
		t.Fatalf("unexpected JWKS: %s", rr.Body.String())
	}
}
