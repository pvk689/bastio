package auth

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pvk689/bastio/internal/config"
	"github.com/redis/go-redis/v9"
)

const (
	testClientID     = "bastio-e2e.apps.googleusercontent.com"
	testSecret       = "google-client-secret-do-not-log"
	testServerURL    = "http://bastio.test"
	testRedirectPath = "/auth/google/callback"
)

// fakeCode is an authorization code issued by the fake issuer.
type fakeCode struct {
	challenge string
	nonce     string
	user      fakeClaims
}

// fakeClaims is the identity the fake issuer signs.
type fakeClaims struct {
	Sub   string
	Email string
	Name  string
}

// fakeOIDC is a minimal OIDC provider: discovery, authorize, token, jwks. It
// signs real RS256 ID tokens so the control plane's verification runs for real.
type fakeOIDC struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey
	// otherKey signs a token whose signature must not verify.
	otherKey *rsa.PrivateKey

	mu            sync.Mutex
	codes         map[string]fakeCode
	lastTokenForm url.Values
	tokenCalls    int

	tokenStatus   int
	tokenErrCode  string
	omitIDToken   bool
	claimsExtra   map[string]any
	claimsReplace map[string]any
	signWith      *rsa.PrivateKey
	algOverride   string
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{t: t, key: key, otherKey: other, codes: map[string]fakeCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/authorize", f.authorize)
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/jwks", f.jwks)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOIDC) issuer() string { return f.srv.URL }

func (f *fakeOIDC) discovery(w http.ResponseWriter, _ *http.Request) {
	writeTestJSON(w, http.StatusOK, map[string]any{
		"issuer":                 f.issuer(),
		"authorization_endpoint": f.issuer() + "/authorize",
		"token_endpoint":         f.issuer() + "/token",
		"jwks_uri":               f.issuer() + "/jwks",
		"userinfo_endpoint":      f.issuer() + "/userinfo",
	})
}

// authorize issues a code immediately: the fake has no login page.
func (f *fakeOIDC) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != testClientID || q.Get("state") == "" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Host == "" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	code := "code-" + strings.Repeat("x", 8) + fmt.Sprint(len(f.codes))
	f.mu.Lock()
	f.codes[code] = fakeCode{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"),
		user: fakeClaims{Sub: "google-sub-1", Email: "alice@example.com", Name: "Alice Example"}}
	f.mu.Unlock()
	rq := redirect.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	redirect.RawQuery = rq.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (f *fakeOIDC) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	f.tokenCalls++
	f.lastTokenForm = r.Form
	status := f.tokenStatus
	errCode := f.tokenErrCode
	omitID := f.omitIDToken
	extra := f.claimsExtra
	replace := f.claimsReplace
	signWith := f.signWith
	alg := f.algOverride
	f.mu.Unlock()

	if status != 0 {
		writeTestJSON(w, status, map[string]any{"error": errCode})
		return
	}
	if r.Form.Get("grant_type") != "authorization_code" ||
		r.Form.Get("client_id") != testClientID ||
		r.Form.Get("client_secret") != testSecret ||
		r.Form.Get("code_verifier") == "" {
		writeTestJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	f.mu.Lock()
	issued, ok := f.codes[r.Form.Get("code")]
	delete(f.codes, r.Form.Get("code"))
	f.mu.Unlock()
	if !ok {
		writeTestJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != issued.challenge {
		writeTestJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	if omitID {
		writeTestJSON(w, http.StatusOK, map[string]any{"access_token": "upstream-access"})
		return
	}
	now := time.Now()
	claims := map[string]any{
		"iss": f.issuer(), "sub": issued.user.Sub, "aud": testClientID,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": issued.nonce,
		"email": issued.user.Email, "email_verified": true, "name": issued.user.Name,
	}
	for k, v := range extra {
		claims[k] = v
	}
	for k, v := range replace {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	key := f.key
	if signWith != nil {
		key = signWith
	}
	idToken, err := signTestJWT(key, claims, alg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"access_token": "upstream-access-token", "id_token": idToken, "expires_in": 3600,
	})
}

func (f *fakeOIDC) jwks(w http.ResponseWriter, _ *http.Request) {
	e := big.NewInt(int64(f.key.PublicKey.E)).Bytes()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key-1",
			"n": base64.RawURLEncoding.EncodeToString(f.key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}},
	})
}

func signTestJWT(key *rsa.PrivateKey, claims map[string]any, alg string) (string, error) {
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "test-key-1"}
	if alg != "" {
		header["alg"] = alg
	}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	if alg == "none" {
		return unsigned + ".", nil
	}
	if alg == "HS256" {
		// A symmetric token must never be accepted even if an attacker signs it
		// with a key derived from the public JWKS material.
		mac := hmacSHA256([]byte("shared-secret"), []byte(unsigned))
		return unsigned + "." + base64.RawURLEncoding.EncodeToString(mac), nil
	}
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

func writeTestJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fakeStore is an in-memory implementation of Store for tests.
type fakeStore struct {
	mu          sync.Mutex
	usersByID   map[string]*memUser
	usersBySub  map[string]*memUser
	sessions    map[string]*memSession
	nextSession int
}

type memUser struct {
	disabled             bool
	id, sub, email, name string
	groups               []string
	posture              map[string]string
}

type memSession struct {
	id        string
	userID    string
	tokenHash string
	expiresAt time.Time
	revoked   bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		usersByID:  make(map[string]*memUser),
		usersBySub: make(map[string]*memUser),
		sessions:   make(map[string]*memSession),
	}
}

func (f *fakeStore) UpsertUser(_ context.Context, sub, email, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.usersBySub[sub]; ok {
		u.email, u.name = email, name
		return u.id, nil
	}
	id := "user-" + sub
	u := &memUser{id: id, sub: sub, email: email, name: name}
	f.usersBySub[sub] = u
	f.usersByID[id] = u
	return id, nil
}

func (f *fakeStore) CreateSessionIfActive(_ context.Context, userID string, expiresAt time.Time, hash string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.usersByID[userID]
	if u == nil || u.disabled {
		return "", ErrUserDisabled
	}
	f.nextSession++
	id := fmt.Sprintf("session-%d", f.nextSession)
	f.sessions[id] = &memSession{id: id, userID: userID, expiresAt: expiresAt, tokenHash: hash}
	return id, nil
}

func (f *fakeStore) UpdateTokenHash(_ context.Context, sessionID, hash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sessions[sessionID]; ok {
		s.tokenHash = hash
	}
	return nil
}

func (f *fakeStore) TokenHashBySessionID(_ context.Context, sessionID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sessions[sessionID]; ok {
		return s.tokenHash, nil
	}
	return "", fmt.Errorf("no session %q", sessionID)
}

func (f *fakeStore) GetSession(_ context.Context, sessionID string) (string, time.Time, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[sessionID]
	if !ok {
		return "", time.Time{}, false, fmt.Errorf("no session %q", sessionID)
	}
	return s.userID, s.expiresAt, s.revoked, nil
}

func (f *fakeStore) RevokeSession(_ context.Context, sessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sessions[sessionID]; ok {
		s.revoked = true
	}
	return nil
}

func (f *fakeStore) RevokeAllSessions(_ context.Context, userID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.sessions {
		if s.userID == userID {
			s.revoked = true
		}
	}
	return nil
}

func (f *fakeStore) Identity(_ context.Context, userID string) (*Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.usersByID[userID]
	if !ok {
		return nil, fmt.Errorf("no user %q", userID)
	}
	posture := make(map[string]string, len(u.posture))
	for k, v := range u.posture {
		posture[k] = v
	}
	return &Identity{
		UserID:        u.id,
		Email:         u.email,
		DisplayName:   u.name,
		Groups:        append([]string(nil), u.groups...),
		DevicePosture: posture,
	}, nil
}

func (f *fakeStore) UserStatus(_ context.Context, userID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.usersByID[userID]
	if !ok {
		return "", fmt.Errorf("no user %q", userID)
	}
	if u.disabled {
		return "disabled", nil
	}
	return "active", nil
}

func (f *fakeStore) ExtendSession(_ context.Context, sessionID string, expiresAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[sessionID]
	if !ok || s.revoked {
		return ErrInvalidToken
	}
	s.expiresAt = expiresAt
	return nil
}

func (f *fakeStore) setDisabled(userID string, disabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.usersByID[userID].disabled = disabled
}

func (f *fakeStore) anySessionRevoked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.sessions {
		if s.revoked {
			return true
		}
	}
	return false
}

func (f *fakeStore) allSessionsRevoked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sessions) == 0 {
		return false
	}
	for _, s := range f.sessions {
		if !s.revoked {
			return false
		}
	}
	return true
}

func newTestService(t *testing.T) (*Service, *fakeStore, *fakeOIDC, *redis.Client) {
	t.Helper()
	idp := newFakeOIDC(t)

	// miniredis.RunT registers its own cleanup with t.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := config.Config{
		Server: config.ServerConfig{PublicURL: testServerURL},
		OIDC: config.OIDCConfig{
			Issuer:       idp.issuer(),
			ClientID:     testClientID,
			ClientSecret: testSecret,
			Scopes:       []string{"openid", "email", "profile"},
		},
		Policy: config.PolicyConfig{
			SessionTTL: time.Hour,
			RefreshTTL: 24 * time.Hour,
		},
	}
	store := newFakeStore()
	svc, err := NewWithStore(cfg, store, rdb, idp.srv.Client())
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	return svc, store, idp, rdb
}

// beginLogin runs StartLogin and follows the redirect to the fake issuer,
// returning the server state and the authorization code the issuer issued.
func beginLogin(t *testing.T, svc *Service, idp *fakeOIDC, loginContext LoginContext) (state, code string) {
	t.Helper()
	ctx := context.Background()
	raw, err := svc.StartLogin(ctx, loginContext)
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	state = parsed.Query().Get("state")
	if state == "" || parsed.Query().Get("code_challenge") == "" {
		t.Fatalf("authorization URL lacks state/PKCE: %s", raw)
	}
	// Fetch the authorize URL without following its redirect: the callback
	// address is the control plane, which this unit test does not run.
	hc := idp.srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(raw)
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc == nil {
		t.Fatal("authorize did not redirect")
	}
	if got := loc.Query().Get("state"); got != state {
		t.Fatalf("redirect state = %q, want %q", got, state)
	}
	if !strings.HasSuffix(loc.Path, testRedirectPath) {
		t.Fatalf("redirect URI = %q, want %q", loc.Path, testRedirectPath)
	}
	code = loc.Query().Get("code")
	if code == "" {
		t.Fatal("authorize redirect has no code")
	}
	return state, code
}

func login(t *testing.T, svc *Service, idp *fakeOIDC) *Tokens {
	t.Helper()
	state, code := beginLogin(t, svc, idp, ContextCLI)
	result, err := svc.FinishLogin(context.Background(), state, code)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	tokens, err := svc.Login(context.Background(), result.Code)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	return tokens
}

func TestLoginFlowSuccess(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, rdb := newTestService(t)
	state, code := beginLogin(t, svc, idp, ContextCLI)

	result, err := svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if result.Context != ContextCLI || result.Code == "" {
		t.Fatalf("unexpected login result: %+v", result)
	}
	if result.User == nil || result.User.Email != "alice@example.com" || result.User.DisplayName != "Alice Example" {
		t.Fatalf("unexpected identity: %+v", result.User)
	}
	if !strings.Contains(result.Code, "-") || len(result.Code) != 9 {
		t.Fatalf("login code %q is not in XXXX-XXXX form", result.Code)
	}

	form := idp.lastTokenForm
	if form.Get("client_secret") != testSecret || form.Get("code_verifier") == "" ||
		form.Get("redirect_uri") != testServerURL+testRedirectPath {
		t.Fatalf("token exchange form missing PKCE/secret/redirect: %v", form)
	}

	tokens, err := svc.Login(ctx, strings.ToLower(result.Code)) // pasted codes are forgiving
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatal("empty tokens")
	}
	if strings.Contains(tokens.AccessToken, "upstream") || strings.Contains(tokens.RefreshToken, "upstream") {
		t.Fatalf("returned upstream tokens: %+v", tokens)
	}
	if tokens.ExpiresIn != 3600 {
		t.Errorf("ExpiresIn = %d, want 3600", tokens.ExpiresIn)
	}
	if tokens.User == nil || tokens.User.Email != "alice@example.com" {
		t.Fatalf("unexpected identity: %+v", tokens.User)
	}
	if len(tokens.User.Groups) != 0 {
		t.Fatalf("a new Google user must start with no groups, got %v", tokens.User.Groups)
	}

	identity, err := svc.Validate(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if identity.UserID != tokens.User.UserID {
		t.Errorf("validated user %q, want %q", identity.UserID, tokens.User.UserID)
	}

	sessionID, err := rdb.Get(ctx, accessKey(hashToken(tokens.AccessToken))).Result()
	if err != nil {
		t.Fatalf("access token not indexed: %v", err)
	}
	if ttl := rdb.TTL(ctx, accessKey(hashToken(tokens.AccessToken))).Val(); ttl <= 0 || ttl > time.Hour {
		t.Errorf("access token TTL = %v", ttl)
	}
	if _, _, revoked, err := store.GetSession(ctx, sessionID); err != nil || revoked {
		t.Errorf("session %q revoked=%v err=%v", sessionID, revoked, err)
	}
	if ttl := rdb.TTL(ctx, refreshKey(hashToken(tokens.RefreshToken))).Val(); ttl <= 0 || ttl > 24*time.Hour {
		t.Errorf("refresh token TTL = %v", ttl)
	}
}

func TestLoginCodeIsSingleUse(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	state, code := beginLogin(t, svc, idp, ContextCLI)
	result, err := svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(ctx, result.Code); err != nil {
		t.Fatalf("first redemption: %v", err)
	}
	sessions := len(store.sessions)
	if _, err := svc.Login(ctx, result.Code); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("second redemption = %v, want ErrInvalidLoginCode", err)
	}
	if len(store.sessions) != sessions {
		t.Fatal("a replayed login code created a second session")
	}
	if _, err := svc.Login(ctx, "not-a-code"); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("unknown code = %v, want ErrInvalidLoginCode", err)
	}
}

func TestLoginStateIsSingleUse(t *testing.T) {
	ctx := context.Background()
	svc, _, idp, _ := newTestService(t)
	state, code := beginLogin(t, svc, idp, ContextCLI)
	if _, err := svc.FinishLogin(ctx, state, code); err != nil {
		t.Fatal(err)
	}
	// A replayed callback (browser refresh, stolen URL) must find no state.
	if _, err := svc.FinishLogin(ctx, state, code); !errors.Is(err, ErrInvalidLoginState) {
		t.Fatalf("replayed callback = %v, want ErrInvalidLoginState", err)
	}
	if _, err := svc.FinishLogin(ctx, "", code); !errors.Is(err, ErrInvalidLoginState) {
		t.Fatalf("empty state = %v, want ErrInvalidLoginState", err)
	}
}

func TestLoginStateExpires(t *testing.T) {
	ctx := context.Background()
	svc, _, idp, rdb := newTestService(t)
	state, code := beginLogin(t, svc, idp, ContextCLI)
	// A state that is not in Redis (e.g. evicted) is invalid before the issuer
	// is even contacted: no token exchange for an unbound code.
	if err := rdb.Del(ctx, stateKey(state)).Err(); err != nil {
		t.Fatal(err)
	}
	idp.mu.Lock()
	calls := idp.tokenCalls
	idp.mu.Unlock()
	if _, err := svc.FinishLogin(ctx, state, code); !errors.Is(err, ErrInvalidLoginState) {
		t.Fatalf("expired state = %v, want ErrInvalidLoginState", err)
	}
	idp.mu.Lock()
	defer idp.mu.Unlock()
	if idp.tokenCalls != calls {
		t.Fatal("an invalid state was exchanged with the issuer")
	}
}

func TestFinishLoginRejectsBadIDTokens(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*fakeOIDC)
	}{
		{"wrong signing key", func(f *fakeOIDC) { f.signWith = f.otherKey }},
		{"alg none", func(f *fakeOIDC) { f.algOverride = "none" }},
		{"alg HS256", func(f *fakeOIDC) { f.algOverride = "HS256" }},
		{"wrong issuer", func(f *fakeOIDC) { f.claimsExtra = map[string]any{"iss": "https://evil.example"} }},
		{"wrong audience", func(f *fakeOIDC) { f.claimsExtra = map[string]any{"aud": "someone-else"} }},
		{"expired", func(f *fakeOIDC) { f.claimsExtra = map[string]any{"exp": time.Now().Add(-time.Hour).Unix()} }},
		{"issued in the future", func(f *fakeOIDC) { f.claimsExtra = map[string]any{"iat": time.Now().Add(time.Hour).Unix()} }},
		{"missing nonce", func(f *fakeOIDC) { f.claimsReplace = map[string]any{"nonce": nil} }},
		{"wrong nonce", func(f *fakeOIDC) { f.claimsExtra = map[string]any{"nonce": "another-nonce"} }},
		{"missing email", func(f *fakeOIDC) { f.claimsReplace = map[string]any{"email": nil} }},
		{"unverified email", func(f *fakeOIDC) { f.claimsExtra = map[string]any{"email_verified": false} }},
		{"missing email verification", func(f *fakeOIDC) { f.claimsReplace = map[string]any{"email_verified": nil} }},
		{"issued-at after expiry", func(f *fakeOIDC) {
			f.claimsExtra = map[string]any{"iat": time.Now().Add(time.Hour).Unix(), "exp": time.Now().Add(2 * time.Minute).Unix()}
		}},
		{"no id_token", func(f *fakeOIDC) { f.omitIDToken = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, idp, _ := newTestService(t)
			tc.mutate(idp)
			state, code := beginLogin(t, svc, idp, ContextCLI)
			if _, err := svc.FinishLogin(context.Background(), state, code); !errors.Is(err, ErrIdentityProvider) {
				t.Fatalf("FinishLogin = %v, want ErrIdentityProvider", err)
			}
			store.mu.Lock()
			defer store.mu.Unlock()
			if len(store.usersByID) != 0 {
				t.Fatal("a rejected ID token created a user")
			}
		})
	}
}

func TestFinishLoginProxiesIssuerFailure(t *testing.T) {
	svc, _, idp, _ := newTestService(t)
	idp.tokenStatus = http.StatusBadRequest
	idp.tokenErrCode = "invalid_grant"
	state, code := beginLogin(t, svc, idp, ContextCLI)
	if _, err := svc.FinishLogin(context.Background(), state, code); !errors.Is(err, ErrIdentityProvider) {
		t.Fatalf("issuer error = %v, want ErrIdentityProvider", err)
	}
}

func TestLoginContextIsBoundToCode(t *testing.T) {
	ctx := context.Background()
	svc, _, idp, _ := newTestService(t)

	state, code := beginLogin(t, svc, idp, ContextUI)
	result, err := svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if result.Context != ContextUI {
		t.Fatalf("context = %q, want ui", result.Context)
	}
	id, gotContext, err := svc.ConsumeLoginCode(ctx, result.Code)
	if err != nil {
		t.Fatalf("ConsumeLoginCode: %v", err)
	}
	if gotContext != ContextUI || id.Email != "alice@example.com" {
		t.Fatalf("consumed identity/context = %+v/%q", id, gotContext)
	}

	// A CLI code must be marked as such so /admin/login can refuse it.
	state, code = beginLogin(t, svc, idp, ContextCLI)
	cliResult, err := svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if _, gotContext, err := svc.ConsumeLoginCode(ctx, cliResult.Code); err != nil || gotContext != ContextCLI {
		t.Fatalf("CLI context = %q, %v", gotContext, err)
	}
}

func TestDisabledUserGetsNoSession(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	store.setDisabled(first.User.UserID, true)

	// The browser flow still completes (Google does not know about Bastio's
	// disabled flag), but redeeming the code must not create a session.
	state, code := beginLogin(t, svc, idp, ContextCLI)
	result, err := svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatalf("FinishLogin for a disabled user: %v", err)
	}
	sessions := len(store.sessions)
	if _, err := svc.Login(ctx, result.Code); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("login for a disabled user = %v, want ErrUserDisabled", err)
	}
	if len(store.sessions) != sessions {
		t.Fatal("a disabled user got a new session")
	}
	// /admin/login consumes the code without a session and must refuse too.
	state, code = beginLogin(t, svc, idp, ContextUI)
	result, err = svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ConsumeLoginCode(ctx, result.Code); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("admin code for a disabled user = %v, want ErrUserDisabled", err)
	}
}

func TestDisableThenReenableDoesNotReviveOldAccessToken(t *testing.T) {
	ctx := context.Background()
	svc, st, idp, _ := newTestService(t)
	tokens := login(t, svc, idp)
	st.setDisabled(tokens.User.UserID, true)
	if _, err := svc.Validate(ctx, tokens.AccessToken); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("Validate while disabled = %v", err)
	}
	if err := st.RevokeAllSessions(ctx, tokens.User.UserID); err != nil {
		t.Fatal(err)
	}
	st.setDisabled(tokens.User.UserID, false)
	if _, err := svc.Validate(ctx, tokens.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old token after re-enable = %v", err)
	}
}

func TestNewRequiresClientCredentials(t *testing.T) {
	store := newFakeStore()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	for name, mutate := range map[string]func(*config.Config){
		"no issuer": func(c *config.Config) { c.OIDC.Issuer = "" },
		"no client": func(c *config.Config) { c.OIDC.ClientID = "" },
		"no secret": func(c *config.Config) { c.OIDC.ClientSecret = "" },
	} {
		cfg := config.Config{OIDC: config.OIDCConfig{Issuer: "https://accounts.google.com",
			ClientID: "id", ClientSecret: "secret"}}
		mutate(&cfg)
		if _, err := NewWithStore(cfg, store, rdb, nil); err == nil {
			t.Errorf("%s: constructor accepted an incomplete OIDC config", name)
		}
	}
}

func TestIDTokenAudienceArrayAndAzp(t *testing.T) {
	// Google sends aud as a string, but other OIDC providers use an array. Both
	// must work, while a mismatched azp is rejected.
	svc, _, idp, _ := newTestService(t)
	idp.claimsExtra = map[string]any{"aud": []string{"other-client", testClientID}}
	state, code := beginLogin(t, svc, idp, ContextCLI)
	if _, err := svc.FinishLogin(context.Background(), state, code); err != nil {
		t.Fatalf("aud array rejected: %v", err)
	}

	svc, _, idp, _ = newTestService(t)
	idp.claimsExtra = map[string]any{"azp": "another-client"}
	state, code = beginLogin(t, svc, idp, ContextCLI)
	if _, err := svc.FinishLogin(context.Background(), state, code); !errors.Is(err, ErrIdentityProvider) {
		t.Fatalf("wrong azp = %v, want ErrIdentityProvider", err)
	}
}

func TestPKCEChallengeIsS256(t *testing.T) {
	svc, _, idp, _ := newTestService(t)
	raw, err := svc.StartLogin(context.Background(), ContextCLI)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != testClientID ||
		q.Get("redirect_uri") != testServerURL+testRedirectPath ||
		q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" ||
		q.Get("prompt") != "select_account" {
		t.Fatalf("authorization URL parameters wrong: %s", raw)
	}
	if !strings.Contains(q.Get("scope"), "openid") || !strings.Contains(q.Get("scope"), "email") {
		t.Fatalf("scope = %q", q.Get("scope"))
	}
	_ = idp
}

func TestNormalizeLoginCode(t *testing.T) {
	for in, want := range map[string]string{
		"ABCD-EFGH": "ABCD-EFGH", "abcdefgh": "ABCD-EFGH", "ABCDEFGH": "ABCD-EFGH",
		"  abcd-efgh\n": "ABCD-EFGH", "": "", "abc": "ABC",
	} {
		if got := normalizeLoginCode(in); got != want {
			t.Errorf("normalizeLoginCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRefreshRotation(t *testing.T) {
	ctx := context.Background()
	svc, _, idp, rdb := newTestService(t)
	first := login(t, svc, idp)

	second, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if second.AccessToken == first.AccessToken || second.RefreshToken == first.RefreshToken {
		t.Fatal("refresh did not rotate tokens")
	}
	if second.User == nil || second.User.UserID != first.User.UserID {
		t.Fatalf("identity mismatch after refresh: %+v", second.User)
	}
	if second.ExpiresIn != 3600 {
		t.Errorf("ExpiresIn = %d", second.ExpiresIn)
	}
	if _, err := svc.Validate(ctx, second.AccessToken); err != nil {
		t.Fatalf("Validate rotated access token: %v", err)
	}
	if oldHash := hashToken(first.RefreshToken); true {
		if _, err := rdb.Get(ctx, refreshKey(oldHash)).Result(); !errors.Is(err, redis.Nil) {
			t.Errorf("old refresh key still present: %v", err)
		}
		if _, err := rdb.Get(ctx, usedKey(oldHash)).Result(); err != nil {
			t.Errorf("rotation marker missing: %v", err)
		}
	}
}

func TestRefreshReuseDetection(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	second, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, err := svc.Refresh(ctx, first.RefreshToken); !errors.Is(err, ErrReuseDetected) {
		t.Fatalf("reuse error = %v, want ErrReuseDetected", err)
	}
	if !store.allSessionsRevoked() {
		t.Error("reuse did not revoke all sessions of the user")
	}
	if _, err := svc.Validate(ctx, second.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Validate after reuse = %v, want ErrInvalidToken", err)
	}
}

func TestRevoke(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	tokens := login(t, svc, idp)

	if err := svc.Revoke(ctx, tokens.AccessToken); err != nil {
		t.Fatalf("Revoke access: %v", err)
	}
	if _, err := svc.Validate(ctx, tokens.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Validate after revoke = %v, want ErrInvalidToken", err)
	}
	if _, err := svc.Refresh(ctx, tokens.RefreshToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Refresh after revoke = %v, want ErrInvalidToken", err)
	}
	if !store.allSessionsRevoked() {
		t.Error("session not marked revoked")
	}

	// Revoking by refresh token must work as well.
	other := login(t, svc, idp)
	if err := svc.Revoke(ctx, other.RefreshToken); err != nil {
		t.Fatalf("Revoke refresh: %v", err)
	}
	if _, err := svc.Validate(ctx, other.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Validate after refresh revoke = %v, want ErrInvalidToken", err)
	}
	if err := svc.Revoke(ctx, "not-a-token"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Revoke unknown token = %v, want ErrInvalidToken", err)
	}
}

func TestLocalGroupsSurviveLogin(t *testing.T) {
	// Group membership is admin-managed; a new login must not wipe or add any.
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	store.mu.Lock()
	store.usersByID[first.User.UserID].groups = []string{"engineering"}
	store.mu.Unlock()

	again := login(t, svc, idp)
	if !reflect.DeepEqual(again.User.Groups, []string{"engineering"}) {
		t.Fatalf("groups after a second login = %v, want [engineering]", again.User.Groups)
	}
}

func TestLegacyPostureIsStillReadable(t *testing.T) {
	// Posture rules are no longer accepted, but users whose device_posture was
	// written before the migration keep it so old rules keep evaluating.
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	store.mu.Lock()
	store.usersByID[first.User.UserID].posture = map[string]string{"managed": "true"}
	store.mu.Unlock()
	identity, err := svc.Validate(ctx, first.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if identity.DevicePosture["managed"] != "true" {
		t.Fatalf("legacy posture lost: %+v", identity.DevicePosture)
	}
}

func TestValidateRejectsRotatedAccessToken(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, rdb := newTestService(t)
	first := login(t, svc, idp)
	second, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	// The old token's Redis index may survive a rotation; the session's
	// current token hash must still decide whether it is usable.
	if _, err := rdb.Get(ctx, accessKey(hashToken(first.AccessToken))).Result(); err != nil {
		t.Fatalf("test setup: old access key missing: %v", err)
	}
	if _, err := svc.Validate(ctx, first.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("stale token Validate = %v, want ErrInvalidToken", err)
	}
	if _, err := svc.Validate(ctx, second.AccessToken); err != nil {
		t.Fatalf("current token Validate: %v", err)
	}
	sessionID, err := rdb.Get(ctx, accessKey(hashToken(second.AccessToken))).Result()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := store.TokenHashBySessionID(ctx, sessionID)
	if err != nil || hash != hashToken(second.AccessToken) {
		t.Fatalf("session token hash = %q, err %v", hash, err)
	}
}

func TestConcurrentRefreshConsumesTokenOnce(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)

	const callers = 8
	start := make(chan struct{})
	results := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, results[i] = svc.Refresh(ctx, first.RefreshToken)
		}(i)
	}
	close(start)
	wg.Wait()

	// The token is consumed exactly once. A concurrent presentation is
	// indistinguishable from theft, so reuse detection revokes every session;
	// at most one caller may ever receive tokens, and none may remain usable.
	wins := 0
	for _, err := range results {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrReuseDetected), errors.Is(err, ErrInvalidToken):
		default:
			t.Errorf("Refresh error = %v, want nil, ErrReuseDetected or ErrInvalidToken", err)
		}
	}
	if wins > 1 {
		t.Fatalf("successful refreshes = %d, want at most 1", wins)
	}
	if !store.allSessionsRevoked() {
		t.Error("concurrent reuse did not revoke all sessions")
	}
}

func TestErrorsDoNotLeakSecrets(t *testing.T) {
	ctx := context.Background()
	svc, _, idp, _ := newTestService(t)
	idp.tokenStatus = http.StatusBadRequest
	idp.tokenErrCode = "invalid_grant"
	state, code := beginLogin(t, svc, idp, ContextCLI)
	_, providerErr := svc.FinishLogin(ctx, state, code)
	if providerErr == nil {
		t.Fatal("expected an issuer error")
	}
	_, invalidErr := svc.Validate(ctx, "bogus-token")
	_, reuseErr := svc.Refresh(ctx, "bogus-refresh")
	for _, err := range []error{providerErr, invalidErr, reuseErr, ErrInvalidLoginState, ErrInvalidLoginCode} {
		for _, secret := range []string{testSecret, "code_verifier", "upstream-access-token"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q leaks secret %q", err, secret)
			}
		}
	}
}
