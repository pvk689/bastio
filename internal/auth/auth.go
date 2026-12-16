// Package auth implements OIDC authorization-code login (Google, or any
// standards-compliant issuer) and issues opaque internal tokens backed by
// PostgreSQL sessions and Redis token indexes.
//
// The browser half of the flow lives on the control plane: GET /auth/google/start
// stores state + PKCE in Redis and redirects to the issuer, the issuer returns to
// GET /auth/google/callback, and the callback mints a one-time login code that the
// CLI (or the admin UI) exchanges for a Bastio session at POST /auth/login. This is
// the paste-back pattern Firezone uses: no localhost listener, no device flow.
package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pvk689/bastio/internal/config"
	"github.com/redis/go-redis/v9"
)

var (
	// ErrReuseDetected means a rotated refresh token was presented again.
	ErrReuseDetected = errors.New("auth: refresh token reuse detected")
	// ErrInvalidToken means an internal token does not map to a valid session.
	ErrInvalidToken = errors.New("auth: invalid token")
	// ErrUserDisabled means the account was disabled by an administrator: no
	// new session may be created and no token may be refreshed.
	ErrUserDisabled = errors.New("auth: user disabled")
	// ErrInvalidLoginState means the OIDC state is unknown, expired or already
	// consumed (a replayed callback).
	ErrInvalidLoginState = errors.New("auth: invalid or expired login state")
	// ErrInvalidLoginCode means the one-time code is unknown, expired or already
	// used.
	ErrInvalidLoginCode = errors.New("auth: invalid or expired login code")
	// ErrIdentityProvider means the issuer could not be reached or returned an
	// unusable response. Details are logged, never returned to clients.
	ErrIdentityProvider = errors.New("auth: identity provider error")
)

// Identity is the user mapped from the OIDC claims. DevicePosture is read-only
// and only populated for users created before device posture was removed: no
// current IdP issues posture claims, so new logins never set it.
type Identity struct {
	UserID        string            `json:"user_id"`
	Email         string            `json:"email"`
	DisplayName   string            `json:"display_name"`
	Groups        []string          `json:"groups"`
	DevicePosture map[string]string `json:"device_posture,omitempty"`
}

// Tokens are the opaque tokens issued to the Bastio client. Upstream Google
// tokens are never returned to callers.
type Tokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresIn    int       `json:"expires_in"`
	User         *Identity `json:"user"`
}

// Store persists users, group memberships and sessions.
//
// The pgStore implementation in this package also reads the token hash from
// the context in CreateSession; callers outside this package may ignore it.
// Identity loads the user name, email and group memberships for a user ID
// and must return an error when the user does not exist.
type Store interface {
	UpsertUser(ctx context.Context, sub, email, name string) (string, error)
	CreateSessionIfActive(ctx context.Context, userID string, expiresAt time.Time, hash string) (string, error)
	GetSession(ctx context.Context, sessionID string) (userID string, expiresAt time.Time, revoked bool, err error)
	RevokeSession(ctx context.Context, sessionID string) error
	RevokeAllSessions(ctx context.Context, userID string) error
	Identity(ctx context.Context, userID string) (*Identity, error)
	UpdateTokenHash(ctx context.Context, sessionID, hash string) error
	// TokenHashBySessionID returns the hash of the session's current access
	// token so Validate can reject stale, rotated tokens.
	TokenHashBySessionID(ctx context.Context, sessionID string) (string, error)
	// UserStatus returns "active" or "disabled".
	UserStatus(ctx context.Context, userID string) (string, error)
	// ExtendSession moves the expiry of a live (unrevoked) session.
	ExtendSession(ctx context.Context, sessionID string, expiresAt time.Time) error
}

// LoginContext is where the one-time code is going to be consumed: the CLI
// paste-back prompt or the admin UI. The callback binds the code to it so a CLI
// code cannot silently become an admin login.
type LoginContext string

const (
	ContextCLI LoginContext = "cli"
	ContextUI  LoginContext = "ui"
)

// LoginResult is what the browser callback needs to finish: the identity that
// signed in and the one-time code to show (cli) or pass to the UI.
type LoginResult struct {
	User    *Identity
	Context LoginContext
	Code    string
}

// loginStateTTL bounds how long the browser may take to sign in before the
// authorization request expires; loginCodeTTL bounds how long the CLI/UI may
// wait before redeeming the code.
const (
	loginStateTTL = 10 * time.Minute
	loginCodeTTL  = 5 * time.Minute
	// clockSkew is the tolerance for iat/exp of the issuer's ID token.
	clockSkew = 2 * time.Minute
	// discoveryTTL and jwksTTL keep the issuer's metadata cached; a rotated
	// signing key is picked up by a forced refetch on an unknown kid.
	discoveryTTL = time.Hour
	jwksTTL      = 15 * time.Minute
)

// Service serves the authentication operations.
type Service struct {
	cfg    config.Config
	store  Store
	rdb    *redis.Client
	hc     *http.Client
	issuer string
	// clientID/clientSecret identify Bastio's confidential web client at the
	// issuer. redirectURI is {public_url}/auth/google/callback.
	clientID     string
	clientSecret string
	scopes       []string
	redirectURI  string
	sessionTTL   time.Duration
	refreshTTL   time.Duration

	// now is overridable in tests.
	now func() time.Time

	mu     sync.Mutex
	meta   *providerMetadata
	metaAt time.Time
	jwks   map[string]*rsa.PublicKey
	jwksAt time.Time

	// onRevokeAll is called after a confirmed refresh-token reuse revoked every
	// session of a user, so the caller can tear down their peers too.
	onRevokeAll func(ctx context.Context, userID string)
}

// SetRevokeHook registers a callback run after refresh-token reuse revoked all
// of a user's sessions. Revoking the sessions alone leaves the peers up until
// the reaper runs; the hook lets the API remove the data plane immediately.
func (s *Service) SetRevokeHook(fn func(ctx context.Context, userID string)) { s.onRevokeAll = fn }

// New builds a Service backed by PostgreSQL and Redis. A nil http.Client
// gets a default client with a ten second timeout.
func New(cfg config.Config, db *pgxpool.Pool, rdb *redis.Client, hc *http.Client) (*Service, error) {
	if db == nil {
		return nil, errors.New("auth: nil postgres pool")
	}
	return NewWithStore(cfg, &pgStore{db: db}, rdb, hc)
}

// NewWithStore builds a Service with a caller-provided Store; it is primarily
// useful for tests and for alternative persistence backends.
func NewWithStore(cfg config.Config, store Store, rdb *redis.Client, hc *http.Client) (*Service, error) {
	if store == nil {
		return nil, errors.New("auth: nil store")
	}
	if rdb == nil {
		return nil, errors.New("auth: nil redis client")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	if strings.TrimSpace(cfg.OIDC.Issuer) == "" {
		return nil, errors.New("auth: oidc issuer is required")
	}
	if strings.TrimSpace(cfg.OIDC.ClientID) == "" || strings.TrimSpace(cfg.OIDC.ClientSecret) == "" {
		return nil, errors.New("auth: oidc client_id and client_secret are required")
	}
	cfg.Policy.SessionTTL = positiveDuration(cfg.Policy.SessionTTL, 8*time.Hour)
	cfg.Policy.RefreshTTL = positiveDuration(cfg.Policy.RefreshTTL, 30*24*time.Hour)
	if cfg.Policy.RefreshTTL < cfg.Policy.SessionTTL {
		cfg.Policy.RefreshTTL = cfg.Policy.SessionTTL
	}
	scopes := make([]string, 0, len(cfg.OIDC.Scopes))
	for _, scope := range cfg.OIDC.Scopes {
		if scope = strings.TrimSpace(scope); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		scopes = append(scopes, config.DefaultOIDCScopes...)
	}
	issuer := strings.TrimRight(strings.TrimSpace(cfg.OIDC.Issuer), "/")
	redirect := strings.TrimRight(strings.TrimSpace(cfg.Server.PublicURL), "/") + "/auth/google/callback"

	return &Service{
		cfg:          cfg,
		store:        store,
		rdb:          rdb,
		hc:           hc,
		issuer:       issuer,
		clientID:     cfg.OIDC.ClientID,
		clientSecret: cfg.OIDC.ClientSecret,
		scopes:       scopes,
		redirectURI:  redirect,
		sessionTTL:   cfg.Policy.SessionTTL,
		refreshTTL:   cfg.Policy.RefreshTTL,
		now:          time.Now,
	}, nil
}

func positiveDuration(d, fallback time.Duration) time.Duration {
	if d <= 0 {
		return fallback
	}
	return d
}

// providerMetadata is the subset of the issuer's discovery document the flow
// needs. Endpoints are taken from the document rather than guessed, because
// Google's token endpoint lives on a different host than the issuer.
type providerMetadata struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	JWKS          string `json:"jwks_uri"`
	Userinfo      string `json:"userinfo_endpoint"`
}

// metadata returns the cached discovery document, fetching it on first use.
func (s *Service) metadata(ctx context.Context) (*providerMetadata, error) {
	s.mu.Lock()
	if s.meta != nil && s.now().Sub(s.metaAt) < discoveryTTL {
		meta := s.meta
		s.mu.Unlock()
		return meta, nil
	}
	s.mu.Unlock()

	endpoint := s.issuer + "/.well-known/openid-configuration"
	var meta providerMetadata
	if err := s.getJSON(ctx, endpoint, &meta); err != nil {
		return nil, err
	}
	if meta.Authorization == "" || meta.Token == "" || meta.JWKS == "" {
		return nil, fmt.Errorf("%w: discovery document is missing an endpoint", ErrIdentityProvider)
	}
	// The discovery document must describe the issuer we were configured with;
	// otherwise a redirect or DNS answer could point the flow at another party.
	if got := strings.TrimRight(meta.Issuer, "/"); got != "" && got != s.issuer {
		return nil, fmt.Errorf("%w: discovery issuer %q does not match the configured issuer %q", ErrIdentityProvider, meta.Issuer, s.issuer)
	}
	s.mu.Lock()
	s.meta, s.metaAt = &meta, s.now()
	s.mu.Unlock()
	return &meta, nil
}

// StartLogin creates the state + PKCE verifier, stores them in Redis and returns
// the issuer URL the browser must open.
func (s *Service) StartLogin(ctx context.Context, loginContext LoginContext) (string, error) {
	if loginContext != ContextCLI && loginContext != ContextUI {
		loginContext = ContextCLI
	}
	meta, err := s.metadata(ctx)
	if err != nil {
		return "", err
	}
	state, err := randomToken()
	if err != nil {
		return "", err
	}
	verifier, err := randomToken()
	if err != nil {
		return "", err
	}
	nonce, err := randomToken()
	if err != nil {
		return "", err
	}
	st := loginState{Context: string(loginContext), Verifier: verifier, Nonce: nonce}
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("auth: encode login state: %w", err)
	}
	if err := s.rdb.Set(ctx, stateKey(state), raw, loginStateTTL).Err(); err != nil {
		return "", fmt.Errorf("auth: store login state: %w", err)
	}

	challenge := pkceChallenge(verifier)
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", s.clientID)
	q.Set("redirect_uri", s.redirectURI)
	q.Set("scope", strings.Join(s.scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	// Google-specific, ignored by other issuers: let a shared browser pick the
	// account instead of silently reusing the last one.
	q.Set("prompt", "select_account")

	u, err := url.Parse(meta.Authorization)
	if err != nil {
		return "", fmt.Errorf("%w: authorization endpoint: %v", ErrIdentityProvider, err)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type loginState struct {
	Context  string `json:"context"`
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
}

type loginCodeState struct {
	UserID  string `json:"user_id"`
	Context string `json:"context"`
}

type refreshState struct {
	SessionID string `json:"session_id"`
	UserID    string `json:"user_id"`
	// FamilyExpires (unix seconds) is fixed at login: refresh rotation may
	// extend the session, but never past login + refresh TTL, so a stolen
	// refresh token cannot be kept alive forever.
	FamilyExpires int64 `json:"family_expires,omitempty"`
}

func stateKey(state string) string    { return "oidc:state:" + hashToken(state) }
func loginCodeKey(code string) string { return "oidc:logincode:" + hashToken(code) }
func accessKey(hash string) string    { return "access:" + hash }
func refreshKey(hash string) string   { return "refresh:" + hash }
func usedKey(hash string) string      { return "refresh_used:" + hash }

// consumeRefreshLua consumes a refresh token exactly once. The marker is
// written in the same Redis operation as the delete, so two concurrent
// rotation requests can never both read the live token. Return values:
//   - a string: this caller won the rotation and got the refresh state;
//   - -1: the token was already consumed (reuse);
//   - 0: no live token (expired or revoked).
const consumeRefreshLua = `
local used = redis.call('GET', KEYS[2])
if used then
  return -1
end
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], raw, 'EX', ARGV[1])
return raw
`

// FinishLogin completes the browser callback: it verifies and consumes the
// single-use state, exchanges the authorization code (with PKCE and the client
// secret), verifies the ID token and mints a one-time login code bound to the
// user and the login context.
func (s *Service) FinishLogin(ctx context.Context, state, code string) (*LoginResult, error) {
	if strings.TrimSpace(state) == "" || strings.TrimSpace(code) == "" {
		return nil, ErrInvalidLoginState
	}
	// GETDEL is the single-use claim: a replayed callback finds no state.
	raw, err := s.rdb.GetDel(ctx, stateKey(state)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidLoginState
	}
	if err != nil {
		return nil, fmt.Errorf("auth: read login state: %w", err)
	}
	var st loginState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("auth: parse login state: %w", err)
	}
	loginContext := LoginContext(st.Context)
	if loginContext != ContextCLI && loginContext != ContextUI {
		return nil, ErrInvalidLoginState
	}

	meta, err := s.metadata(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.redirectURI)
	form.Set("client_id", s.clientID)
	form.Set("client_secret", s.clientSecret)
	form.Set("code_verifier", st.Verifier)
	body, status, err := s.postForm(ctx, meta.Token, form)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		var oauthErr struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &oauthErr)
		return nil, fmt.Errorf("%w: token endpoint returned HTTP %d (%s)", ErrIdentityProvider, status, oauthErr.Error)
	}
	var tokenResp struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("%w: parse token response: %v", ErrIdentityProvider, err)
	}
	if tokenResp.IDToken == "" {
		return nil, fmt.Errorf("%w: token response has no id_token", ErrIdentityProvider)
	}
	claims, err := s.verifyIDToken(ctx, tokenResp.IDToken, st.Nonce)
	if err != nil {
		return nil, err
	}
	sub := jsonString(claims["sub"])
	email := jsonString(claims["email"])
	name := jsonString(claims["name"])
	if sub == "" || email == "" {
		return nil, fmt.Errorf("%w: ID token is missing sub or email", ErrIdentityProvider)
	}
	// Google always verifies the address it returns in an ID token. If an
	// issuer says otherwise, never create an account for it.
	if raw, ok := claims["email_verified"]; !ok || !claimTrue(raw) {
		return nil, fmt.Errorf("%w: email %q is not verified", ErrIdentityProvider, email)
	}
	// The issuer is fixed by configuration, so sub alone is the stable key:
	// users.external_subject stores the OIDC subject of the one IdP this
	// deployment trusts.
	userID, err := s.store.UpsertUser(ctx, sub, email, name)
	if err != nil {
		return nil, fmt.Errorf("auth: upsert user: %w", err)
	}
	identity, err := s.store.Identity(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: load identity: %w", err)
	}

	loginCode, err := randomLoginCode()
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(loginCodeState{UserID: userID, Context: string(loginContext)})
	if err != nil {
		return nil, fmt.Errorf("auth: encode login code: %w", err)
	}
	if err := s.rdb.Set(ctx, loginCodeKey(loginCode), encoded, loginCodeTTL).Err(); err != nil {
		return nil, fmt.Errorf("auth: store login code: %w", err)
	}
	return &LoginResult{User: identity, Context: loginContext, Code: loginCode}, nil
}

// ConsumeLoginCode redeems a one-time code without creating a session. It is
// what /admin/login uses: the admin JWT is minted from the identity, and the
// context must be "ui" so a CLI code cannot be replayed against the admin API.
func (s *Service) ConsumeLoginCode(ctx context.Context, code string) (*Identity, LoginContext, error) {
	state, err := s.consumeLoginCode(ctx, code)
	if err != nil {
		return nil, "", err
	}
	identity, err := s.store.Identity(ctx, state.UserID)
	if err != nil {
		return nil, "", fmt.Errorf("auth: load identity: %w", err)
	}
	if status, err := s.store.UserStatus(ctx, state.UserID); err != nil {
		return nil, "", fmt.Errorf("auth: user status: %w", err)
	} else if status != "active" {
		return nil, "", ErrUserDisabled
	}
	return identity, LoginContext(state.Context), nil
}

// Login redeems a one-time code and creates a Bastio session. The code is
// consumed atomically (GETDEL) so it can be used exactly once; a disabled user
// gets no session.
func (s *Service) Login(ctx context.Context, code string) (*Tokens, error) {
	state, err := s.consumeLoginCode(ctx, code)
	if err != nil {
		return nil, err
	}
	identity, err := s.store.Identity(ctx, state.UserID)
	if err != nil {
		return nil, fmt.Errorf("auth: load identity: %w", err)
	}
	if status, err := s.store.UserStatus(ctx, state.UserID); err != nil {
		return nil, fmt.Errorf("auth: user status: %w", err)
	} else if status != "active" {
		return nil, ErrUserDisabled
	}
	// A disabled account can still complete the IdP flow. Never turn that
	// into a session or tokens.
	access, refresh, err := newTokenPair()
	if err != nil {
		return nil, err
	}
	expiresAt := s.now().Add(s.sessionTTL)
	sessionID, err := s.store.CreateSessionIfActive(ctx, state.UserID, expiresAt, hashToken(access))
	if err != nil {
		if errors.Is(err, ErrUserDisabled) {
			return nil, ErrUserDisabled
		}
		return nil, fmt.Errorf("auth: create session: %w", err)
	}
	tokens := &Tokens{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int(s.sessionTTL / time.Second),
		User:         identity,
	}
	family := s.now().Add(s.refreshTTL)
	if err := s.storeTokens(ctx, sessionID, state.UserID, access, refresh, family); err != nil {
		return nil, err
	}
	return tokens, nil
}

func (s *Service) consumeLoginCode(ctx context.Context, code string) (*loginCodeState, error) {
	code = normalizeLoginCode(code)
	if code == "" {
		return nil, ErrInvalidLoginCode
	}
	raw, err := s.rdb.GetDel(ctx, loginCodeKey(code)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidLoginCode
	}
	if err != nil {
		return nil, fmt.Errorf("auth: read login code: %w", err)
	}
	var state loginCodeState
	if err := json.Unmarshal(raw, &state); err != nil || state.UserID == "" {
		return nil, ErrInvalidLoginCode
	}
	if state.Context != string(ContextCLI) && state.Context != string(ContextUI) {
		return nil, ErrInvalidLoginCode
	}
	return &state, nil
}

// normalizeLoginCode makes a pasted code forgiving: browsers and terminals
// like to add spaces, the code is case-insensitive in practice (the alphabet
// has no lowercase) and people often drop the separator. None of that changes
// the entropy: the server still hashes the exact canonical form.
func normalizeLoginCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(code)) {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '-' {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) == 8 {
		return out[:4] + "-" + out[4:]
	}
	return out
}

// verifyIDToken checks the RS256 signature against the issuer JWKS and the
// claims that bind the token to this login: iss, aud, nonce, iat and exp.
func (s *Service) verifyIDToken(ctx context.Context, token, nonce string) (map[string]json.RawMessage, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed ID token", ErrIdentityProvider)
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: bad ID token header", ErrIdentityProvider)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return nil, fmt.Errorf("%w: bad ID token header", ErrIdentityProvider)
	}
	// Never accept "none" or a symmetric algorithm: the JWKS holds RSA keys,
	// and pinning RS256 blocks algorithm-confusion attacks.
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("%w: unsupported ID token algorithm %q", ErrIdentityProvider, header.Alg)
	}
	key, err := s.signingKey(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: bad ID token signature", ErrIdentityProvider)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, h.Sum(nil), sig); err != nil {
		return nil, fmt.Errorf("%w: ID token signature does not verify", ErrIdentityProvider)
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: bad ID token claims", ErrIdentityProvider)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		return nil, fmt.Errorf("%w: bad ID token claims", ErrIdentityProvider)
	}
	if got := strings.TrimRight(jsonString(claims["iss"]), "/"); got != s.issuer {
		return nil, fmt.Errorf("%w: ID token issuer %q does not match %q", ErrIdentityProvider, got, s.issuer)
	}
	if !audienceContains(claims["aud"], s.clientID) {
		return nil, fmt.Errorf("%w: ID token audience does not include the client id", ErrIdentityProvider)
	}
	if azp := jsonString(claims["azp"]); azp != "" && azp != s.clientID {
		return nil, fmt.Errorf("%w: ID token authorized party %q is not the client id", ErrIdentityProvider, azp)
	}
	if got := jsonString(claims["nonce"]); got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, fmt.Errorf("%w: ID token nonce does not match the login state", ErrIdentityProvider)
	}
	now := s.now()
	exp := claimUnix(claims["exp"])
	if exp == 0 || !now.Before(time.Unix(exp, 0).Add(clockSkew)) {
		return nil, fmt.Errorf("%w: ID token is expired", ErrIdentityProvider)
	}
	iat := claimUnix(claims["iat"])
	issuedAt := time.Unix(iat, 0)
	if iat == 0 || issuedAt.After(now.Add(clockSkew)) {
		return nil, fmt.Errorf("%w: ID token was issued in the future", ErrIdentityProvider)
	}
	if !issuedAt.Before(time.Unix(exp, 0)) {
		return nil, fmt.Errorf("%w: ID token issued-at must precede expiry", ErrIdentityProvider)
	}
	return claims, nil
}

// signingKey resolves a kid from the issuer JWKS. An unknown kid triggers one
// forced refetch, so a key rotation does not need a restart or a cache expiry.
func (s *Service) signingKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	s.mu.Lock()
	if key, ok := s.jwks[kid]; ok && s.now().Sub(s.jwksAt) < jwksTTL {
		s.mu.Unlock()
		return key, nil
	}
	s.mu.Unlock()

	keys, err := s.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.jwks, s.jwksAt = keys, s.now()
	key, ok := keys[kid]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: no signing key with kid %q", ErrIdentityProvider, kid)
	}
	return key, nil
}

func (s *Service) fetchJWKS(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	meta, err := s.metadata(ctx)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := s.getJSON(ctx, meta.JWKS, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		exponent := 0
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		if exponent < 3 {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: JWKS has no usable RSA signing key", ErrIdentityProvider)
	}
	return out, nil
}

func (s *Service) getJSON(ctx context.Context, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("%w: create request: %v", ErrIdentityProvider, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: get %s: %v", ErrIdentityProvider, endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrIdentityProvider, endpoint, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: %s returned HTTP %d", ErrIdentityProvider, endpoint, resp.StatusCode)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%w: parse %s: %v", ErrIdentityProvider, endpoint, err)
	}
	return nil
}

// Refresh rotates a refresh token and extends the session. A reused token
// revokes all sessions of the associated user and returns ErrReuseDetected; a
// token that was never issued (or has expired) is simply ErrInvalidToken and
// does NOT revoke anybody (an attacker guessing tokens must not be able to log
// users out).
//
// Rotation renews the session: its expiry moves to now + session TTL, capped at
// the family limit fixed at login (login + refresh TTL), so the documented
// 8h session / 30d rotating refresh really lets an active user stay connected
// for up to 30 days. A session already revoked (admin, logout, reaper) cannot
// be refreshed.
func (s *Service) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	h := hashToken(refreshToken)
	key := refreshKey(h)
	markerKey := usedKey(h)
	ttlSeconds := int64(s.refreshTTL / time.Second)
	if ttlSeconds < 1 {
		ttlSeconds = 1
	}
	result, err := s.rdb.Eval(ctx, consumeRefreshLua, []string{key, markerKey}, ttlSeconds).Result()
	if err != nil {
		return nil, fmt.Errorf("auth: consume refresh token: %w", err)
	}
	var raw []byte
	switch v := result.(type) {
	case string:
		raw = []byte(v)
	case int64:
		if v != -1 {
			// 0: no live token and no used marker - unknown or expired.
			return nil, ErrInvalidToken
		}
		// -1: the token was already consumed: a real reuse. Revoke every
		// session of the user named by the marker.
		if marker, merr := s.rdb.Get(ctx, markerKey).Bytes(); merr == nil {
			var old refreshState
			if json.Unmarshal(marker, &old) == nil && old.UserID != "" {
				_ = s.store.RevokeAllSessions(ctx, old.UserID)
				if s.onRevokeAll != nil {
					s.onRevokeAll(ctx, old.UserID)
				}
			}
		}
		return nil, ErrReuseDetected
	default:
		return nil, ErrInvalidToken
	}
	var state refreshState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("auth: parse refresh state: %w", err)
	}
	if state.SessionID == "" || state.UserID == "" {
		return nil, ErrInvalidToken
	}
	now := s.now()
	family := time.Time{}
	if state.FamilyExpires > 0 {
		family = time.Unix(state.FamilyExpires, 0)
		if !now.Before(family) {
			return nil, ErrInvalidToken
		}
	}
	if _, _, revoked, err := s.store.GetSession(ctx, state.SessionID); err != nil {
		return nil, fmt.Errorf("auth: get session: %w", err)
	} else if revoked {
		return nil, ErrInvalidToken
	}
	if status, err := s.store.UserStatus(ctx, state.UserID); err != nil {
		return nil, fmt.Errorf("auth: user status: %w", err)
	} else if status == "disabled" {
		return nil, ErrUserDisabled
	}

	expiresAt := now.Add(s.sessionTTL)
	if !family.IsZero() && expiresAt.After(family) {
		expiresAt = family
	}
	identity, err := s.store.Identity(ctx, state.UserID)
	if err != nil {
		return nil, fmt.Errorf("auth: load identity: %w", err)
	}
	access, refresh, err := newTokenPair()
	if err != nil {
		return nil, err
	}
	if err := s.storeTokens(ctx, state.SessionID, state.UserID, access, refresh, family); err != nil {
		return nil, err
	}
	if err := s.store.ExtendSession(ctx, state.SessionID, expiresAt); err != nil {
		return nil, fmt.Errorf("auth: extend session: %w", err)
	}
	return &Tokens{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int(expiresAt.Sub(now) / time.Second),
		User:         identity,
	}, nil
}

// Validate resolves an internal access token to the current user identity.
func (s *Service) Validate(ctx context.Context, token string) (*Identity, error) {
	sessionID, err := s.rdb.Get(ctx, accessKey(hashToken(token))).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, fmt.Errorf("auth: read access token: %w", err)
	}
	userID, expiresAt, revoked, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if revoked || !s.now().Before(expiresAt) {
		return nil, ErrInvalidToken
	}
	// The access-token index can still hold a token from before a rotation.
	// Only the token matching the session's current hash is usable.
	currentHash, err := s.store.TokenHashBySessionID(ctx, sessionID)
	if err != nil || subtle.ConstantTimeCompare([]byte(currentHash), []byte(hashToken(token))) != 1 {
		return nil, ErrInvalidToken
	}
	identity, err := s.store.Identity(ctx, userID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	status, err := s.store.UserStatus(ctx, userID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if status != "active" {
		return nil, ErrUserDisabled
	}
	return identity, nil
}

// SessionForToken resolves the session an access token (the current one) or a
// live refresh token belongs to, without revoking anything. /logout needs it
// to find the peers to tear down: the CLI presents its refresh token there.
func (s *Service) SessionForToken(ctx context.Context, token string) (string, error) {
	h := hashToken(token)
	if sid, err := s.rdb.Get(ctx, accessKey(h)).Result(); err == nil {
		current, herr := s.store.TokenHashBySessionID(ctx, sid)
		if herr == nil && subtle.ConstantTimeCompare([]byte(current), []byte(h)) == 1 {
			return sid, nil
		}
	}
	var state refreshState
	if raw, err := s.rdb.Get(ctx, refreshKey(h)).Bytes(); err == nil && json.Unmarshal(raw, &state) == nil && state.SessionID != "" {
		return state.SessionID, nil
	}
	return "", ErrInvalidToken
}

// Revoke invalidates the token and marks its session revoked. The token may
// be either an access token or a refresh token. An access token only counts
// while it is the session's CURRENT one: after a rotation the previous access
// token is dead and must not be able to log the session out.
func (s *Service) Revoke(ctx context.Context, token string) error {
	h := hashToken(token)
	sessionID := ""
	if sid, err := s.rdb.Get(ctx, accessKey(h)).Result(); err == nil {
		current, herr := s.store.TokenHashBySessionID(ctx, sid)
		if herr == nil && subtle.ConstantTimeCompare([]byte(current), []byte(h)) == 1 {
			sessionID = sid
		}
	}
	var state refreshState
	if raw, err := s.rdb.Get(ctx, refreshKey(h)).Bytes(); err == nil && json.Unmarshal(raw, &state) == nil {
		if sessionID == "" {
			sessionID = state.SessionID
		}
	}
	if sessionID == "" {
		return ErrInvalidToken
	}
	_ = s.rdb.Del(ctx, accessKey(h), refreshKey(h)).Err()
	return s.store.RevokeSession(ctx, sessionID)
}

func (s *Service) storeTokens(ctx context.Context, sessionID, userID, access, refresh string, family time.Time) error {
	if err := s.rdb.Set(ctx, accessKey(hashToken(access)), sessionID, s.sessionTTL).Err(); err != nil {
		return fmt.Errorf("auth: store access token: %w", err)
	}
	st := refreshState{SessionID: sessionID, UserID: userID}
	refreshTTL := s.refreshTTL
	if !family.IsZero() {
		st.FamilyExpires = family.Unix()
		if remaining := family.Sub(s.now()); remaining < refreshTTL {
			refreshTTL = remaining
		}
	}
	if refreshTTL < time.Second {
		refreshTTL = time.Second
	}
	state, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("auth: encode refresh state: %w", err)
	}
	if err := s.rdb.Set(ctx, refreshKey(hashToken(refresh)), state, refreshTTL).Err(); err != nil {
		return fmt.Errorf("auth: store refresh token: %w", err)
	}
	if err := s.store.UpdateTokenHash(ctx, sessionID, hashToken(access)); err != nil {
		return fmt.Errorf("auth: update session token hash: %w", err)
	}
	return nil
}

func (s *Service) postForm(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, fmt.Errorf("auth: create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: post %s: %v", ErrIdentityProvider, endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("auth: read response: %v", err)
	}
	return body, resp.StatusCode, nil
}

func jsonString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return v
}

// claimTrue accepts the JSON forms an issuer may use for a boolean claim.
func claimTrue(raw json.RawMessage) bool {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && strings.EqualFold(s, "true")
}

// claimUnix reads a NumericDate claim. Some issuers encode it as a string.
func claimUnix(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		if v, err := n.Int64(); err == nil {
			return v
		}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		var v int64
		if _, err := fmt.Sscanf(s, "%d", &v); err == nil {
			return v
		}
	}
	return 0
}

// audienceContains accepts both the single-string and array forms of "aud".
func audienceContains(raw json.RawMessage, clientID string) bool {
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, aud := range list {
			if aud == clientID {
				return true
			}
		}
		return false
	}
	return jsonString(raw) == clientID
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newTokenPair() (access, refresh string, err error) {
	access, err = randomToken()
	if err != nil {
		return "", "", err
	}
	refresh, err = randomToken()
	if err != nil {
		return "", "", err
	}
	return access, refresh, nil
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// loginCodeAlphabet leaves out the characters people confuse when retyping a
// code (0/O, 1/I/L).
const loginCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// randomLoginCode returns a short, human-typable code. Security comes from the
// 5 minute TTL, single use and the fact that only the hash is stored; 8 chars
// of a 31-symbol alphabet is about 39.6 bits, enough for an online-only guess
// against one Redis lookup under the /auth/login rate limit.
func randomLoginCode() (string, error) {
	// Rejection sampling keeps the symbols uniform: 248 is the largest
	// multiple of the alphabet size below 256.
	const limit = 256 - (256 % len(loginCodeAlphabet))
	out := make([]byte, 0, 8)
	for len(out) < 8 {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("auth: generate login code: %w", err)
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, loginCodeAlphabet[int(b)%len(loginCodeAlphabet)])
			if len(out) == 8 {
				break
			}
		}
	}
	// Group as XXXX-XXXX: easier to read and paste.
	return string(out[:4]) + "-" + string(out[4:]), nil
}
