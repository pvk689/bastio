// Package auth implements Keycloak OIDC Device Flow login and issues opaque
// internal tokens backed by PostgreSQL sessions and Redis token indexes.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pvk689/bastio/internal/config"
	"github.com/redis/go-redis/v9"
)

var (
	// ErrPending means the user has not completed the device authorization yet.
	ErrPending = errors.New("auth: authorization pending")
	// ErrExpired means the device code, session or token is no longer valid.
	ErrExpired = errors.New("auth: expired")
	// ErrDenied means the user rejected the device authorization request.
	ErrDenied = errors.New("auth: access denied")
	// ErrReuseDetected means a rotated refresh token was presented again.
	ErrReuseDetected = errors.New("auth: refresh token reuse detected")
	// ErrInvalidToken means an internal token does not map to a valid session.
	ErrInvalidToken = errors.New("auth: invalid token")
	// ErrUserDisabled means the account was disabled by an administrator: no
	// new session may be created and no token may be refreshed.
	ErrUserDisabled = errors.New("auth: user disabled")
)

// Identity is the user mapped from the IdP claims. DevicePosture comes from
// trusted userinfo claims (never from client-supplied HTTP headers).
type Identity struct {
	UserID        string            `json:"user_id"`
	Email         string            `json:"email"`
	DisplayName   string            `json:"display_name"`
	Groups        []string          `json:"groups"`
	DevicePosture map[string]string `json:"device_posture,omitempty"`
}

// Tokens are the opaque tokens issued to the Bastio client. Upstream Keycloak
// tokens are never returned to callers.
type Tokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresIn    int       `json:"expires_in"`
	User         *Identity `json:"user"`
}

// DeviceCode is the device authorization response returned to the CLI.
//
// VerificationURIComplete is the IdP's verification URI with the user code
// already filled in (RFC 8628). The CLI opens it in a browser when one is
// available; it is empty when the IdP does not provide it.
type DeviceCode struct {
	DeviceCode              string        `json:"device_code"`
	UserCode                string        `json:"user_code"`
	VerificationURI         string        `json:"verification_uri"`
	VerificationURIComplete string        `json:"verification_uri_complete"`
	Interval                time.Duration `json:"interval"`
	ExpiresIn               int           `json:"expires_in"`
}

// Store persists users, group memberships and sessions.
//
// The pgStore implementation in this package also reads the token hash from
// the context in CreateSession; callers outside this package may ignore it.
// Identity loads the user name, email and group memberships for a user ID
// and must return an error when the user does not exist.
type Store interface {
	UpsertUser(ctx context.Context, sub, email, name string, groups []string, posture map[string]string) (string, error)
	CreateSession(ctx context.Context, userID string, expiresAt time.Time) (string, error)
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

// Service serves the authentication operations.
type Service struct {
	cfg          config.Config
	store        Store
	rdb          *redis.Client
	hc           *http.Client
	deviceURL    string
	tokenURL     string
	userinfoURL  string
	pollInterval time.Duration
	codeTTL      time.Duration
	sessionTTL   time.Duration
	refreshTTL   time.Duration

	// onRevokeAll is called after a confirmed refresh-token reuse revoked every
	// session of a user, so the caller can tear down their peers too.
	onRevokeAll func(ctx context.Context, userID string)
}

// SetRevokeHook registers a callback run after refresh-token reuse revoked all
// of a user's sessions. Revoking the sessions alone leaves the peers up until
// the reaper runs; the hook lets the API remove the data plane immediately.
func (s *Service) SetRevokeHook(fn func(ctx context.Context, userID string)) { s.onRevokeAll = fn }

// New builds a Service backed by PostgreSQL and Redis. A nil http.Client
// gets a default client with a five second timeout.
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
		hc = &http.Client{Timeout: 5 * time.Second}
	}

	cfg.DeviceFlow.PollInterval = positiveDuration(cfg.DeviceFlow.PollInterval, 5*time.Second)
	cfg.DeviceFlow.CodeTTL = positiveDuration(cfg.DeviceFlow.CodeTTL, 10*time.Minute)
	cfg.Policy.SessionTTL = positiveDuration(cfg.Policy.SessionTTL, 8*time.Hour)
	cfg.Policy.RefreshTTL = positiveDuration(cfg.Policy.RefreshTTL, 30*24*time.Hour)
	if cfg.Policy.RefreshTTL < cfg.Policy.SessionTTL {
		cfg.Policy.RefreshTTL = cfg.Policy.SessionTTL
	}
	if cfg.OIDC.GroupsClaim == "" {
		cfg.OIDC.GroupsClaim = "groups"
	}
	if cfg.OIDC.ManagedClaim == "" {
		cfg.OIDC.ManagedClaim = "bastio_managed"
	}
	if cfg.OIDC.ClientVersionClaim == "" {
		cfg.OIDC.ClientVersionClaim = "bastio_client_version"
	}
	if cfg.OIDC.DeviceOSClaim == "" {
		cfg.OIDC.DeviceOSClaim = "bastio_device_os"
	}

	issuer := strings.TrimRight(cfg.OIDC.Issuer, "/")
	deviceURL := cfg.OIDC.DeviceAuthEndpoint
	if deviceURL == "" {
		if issuer == "" {
			return nil, errors.New("auth: oidc issuer is required to discover endpoints")
		}
		deviceURL = issuer + "/protocol/openid-connect/auth/device"
	}
	tokenURL := cfg.OIDC.TokenEndpoint
	if tokenURL == "" {
		if issuer == "" {
			return nil, errors.New("auth: oidc issuer is required to discover endpoints")
		}
		tokenURL = issuer + "/protocol/openid-connect/token"
	}
	userinfoURL := ""
	if issuer != "" {
		userinfoURL = issuer + "/protocol/openid-connect/userinfo"
	} else {
		// Best effort when only explicit endpoints were configured.
		userinfoURL = strings.TrimSuffix(tokenURL, "/token") + "/userinfo"
	}

	return &Service{
		cfg:          cfg,
		store:        store,
		rdb:          rdb,
		hc:           hc,
		deviceURL:    deviceURL,
		tokenURL:     tokenURL,
		userinfoURL:  userinfoURL,
		pollInterval: cfg.DeviceFlow.PollInterval,
		codeTTL:      cfg.DeviceFlow.CodeTTL,
		sessionTTL:   cfg.Policy.SessionTTL,
		refreshTTL:   cfg.Policy.RefreshTTL,
	}, nil
}

func positiveDuration(d, fallback time.Duration) time.Duration {
	if d <= 0 {
		return fallback
	}
	return d
}

type deviceState struct {
	DeviceCode      string        `json:"device_code"`
	UserCode        string        `json:"user_code"`
	VerificationURI string        `json:"verification_uri"`
	Interval        time.Duration `json:"interval"`
	ExpiresAt       int64         `json:"expires_at"` // unix nanoseconds
	LastPoll        int64         `json:"last_poll"`  // unix nanoseconds
}

type refreshState struct {
	SessionID string `json:"session_id"`
	UserID    string `json:"user_id"`
	// FamilyExpires (unix seconds) is fixed at login: refresh rotation may
	// extend the session, but never past login + refresh TTL, so a stolen
	// refresh token cannot be kept alive forever.
	FamilyExpires int64 `json:"family_expires,omitempty"`
}

func deviceKey(code string) string  { return "device:" + code }
func accessKey(hash string) string  { return "access:" + hash }
func refreshKey(hash string) string { return "refresh:" + hash }
func usedKey(hash string) string    { return "refresh_used:" + hash }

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

// StartDevice requests a device code from the IdP and stores the pending
// authorization state in Redis with a TTL.
func (s *Service) StartDevice(ctx context.Context) (*DeviceCode, error) {
	form := url.Values{}
	form.Set("client_id", s.cfg.OIDC.ClientID)
	form.Set("scope", strings.Join(s.cfg.OIDC.Scopes, " "))

	body, status, err := s.postForm(ctx, s.deviceURL, form)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("auth: device endpoint returned HTTP %d", status)
	}

	var resp struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		Interval                int    `json:"interval"`
		ExpiresIn               int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("auth: parse device response: %w", err)
	}
	if resp.DeviceCode == "" {
		return nil, errors.New("auth: device response has no device_code")
	}
	if resp.VerificationURI == "" {
		resp.VerificationURI = resp.VerificationURIComplete
	}
	interval := s.pollInterval
	if resp.Interval > 0 {
		interval = time.Duration(resp.Interval) * time.Second
	}
	st := deviceState{
		DeviceCode:      resp.DeviceCode,
		UserCode:        resp.UserCode,
		VerificationURI: resp.VerificationURI,
		Interval:        interval,
		ExpiresAt:       time.Now().Add(s.codeTTL).UnixNano(),
	}
	if err := s.saveDevice(ctx, &st); err != nil {
		return nil, err
	}
	return &DeviceCode{
		DeviceCode:              resp.DeviceCode,
		UserCode:                resp.UserCode,
		VerificationURI:         resp.VerificationURI,
		VerificationURIComplete: resp.VerificationURIComplete,
		Interval:                interval,
		ExpiresIn:               resp.ExpiresIn,
	}, nil
}

// PollDevice exchanges a device code for internal tokens once the user has
// authorized it at the verification URI.
func (s *Service) PollDevice(ctx context.Context, deviceCode string) (*Tokens, error) {
	st, err := s.loadDevice(ctx, deviceCode)
	if err != nil {
		return nil, err
	}

	now := time.Now().UnixNano()
	if st.LastPoll > 0 && now-st.LastPoll < int64(st.Interval) {
		return nil, ErrPending
	}
	// Record the poll before contacting the IdP so that callers cannot
	// busy-loop. Preserve the original code TTL while updating the state.
	st.LastPoll = now
	if err := s.saveDevice(ctx, st); err != nil {
		return nil, err
	}

	access, refresh, err := newTokenPair()
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	form.Set("device_code", deviceCode)
	form.Set("client_id", s.cfg.OIDC.ClientID)
	if s.cfg.OIDC.ClientSecret != "" {
		form.Set("client_secret", s.cfg.OIDC.ClientSecret)
	}
	body, status, err := s.postForm(ctx, s.tokenURL, form)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		var oauthErr struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &oauthErr)
		switch oauthErr.Error {
		case "authorization_pending":
			return nil, ErrPending
		case "slow_down":
			st.Interval += 5 * time.Second
			if err := s.saveDevice(ctx, st); err != nil {
				return nil, err
			}
			return nil, ErrPending
		case "expired_token":
			_ = s.rdb.Del(ctx, deviceKey(deviceCode)).Err()
			return nil, ErrExpired
		case "access_denied":
			_ = s.rdb.Del(ctx, deviceKey(deviceCode)).Err()
			return nil, ErrDenied
		default:
			return nil, fmt.Errorf("auth: token endpoint returned HTTP %d (%s)", status, oauthErr.Error)
		}
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("auth: parse token response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return nil, errors.New("auth: token response has no access_token")
	}

	identity, err := s.userinfo(ctx, tokenResp.AccessToken)
	if err != nil {
		return nil, err
	}
	userID, err := s.store.UpsertUser(ctx, identity.UserID, identity.Email, identity.DisplayName,
		identity.Groups, identity.DevicePosture)
	if err != nil {
		return nil, fmt.Errorf("auth: upsert user: %w", err)
	}
	identity.UserID = userID
	// A disabled account can still complete the IdP flow. Never turn that
	// into a session or tokens.
	if status, err := s.store.UserStatus(ctx, userID); err != nil {
		return nil, fmt.Errorf("auth: user status: %w", err)
	} else if status == "disabled" {
		_ = s.rdb.Del(ctx, deviceKey(deviceCode)).Err()
		return nil, ErrUserDisabled
	}

	expiresAt := time.Now().Add(s.sessionTTL)
	sessionID, err := s.store.CreateSession(withTokenHash(ctx, hashToken(access)), userID, expiresAt)
	if err != nil {
		return nil, fmt.Errorf("auth: create session: %w", err)
	}

	tokens := &Tokens{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int(s.sessionTTL / time.Second),
		User:         identity,
	}
	family := time.Now().Add(s.refreshTTL)
	if err := s.storeTokens(ctx, sessionID, userID, access, refresh, family); err != nil {
		return nil, err
	}
	_ = s.rdb.Del(ctx, deviceKey(deviceCode)).Err()
	return tokens, nil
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
	now := time.Now()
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
	if revoked || !time.Now().Before(expiresAt) {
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
		if remaining := time.Until(family); remaining < refreshTTL {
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

func (s *Service) loadDevice(ctx context.Context, code string) (*deviceState, error) {
	raw, err := s.rdb.Get(ctx, deviceKey(code)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrExpired
	}
	if err != nil {
		return nil, fmt.Errorf("auth: read device state: %w", err)
	}
	var st deviceState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("auth: parse device state: %w", err)
	}
	if st.Interval <= 0 {
		st.Interval = s.pollInterval
	}
	if st.ExpiresAt <= time.Now().UnixNano() {
		_ = s.rdb.Del(ctx, deviceKey(code)).Err()
		return nil, ErrExpired
	}
	return &st, nil
}

func (s *Service) saveDevice(ctx context.Context, st *deviceState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("auth: encode device state: %w", err)
	}
	ttl := time.Until(time.Unix(0, st.ExpiresAt))
	if ttl <= 0 {
		return ErrExpired
	}
	if err := s.rdb.Set(ctx, deviceKey(st.DeviceCode), raw, ttl).Err(); err != nil {
		return fmt.Errorf("auth: store device state: %w", err)
	}
	return nil
}

func (s *Service) postForm(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, fmt.Errorf("auth: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("auth: post %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("auth: read response: %w", err)
	}
	return body, resp.StatusCode, nil
}

func (s *Service) userinfo(ctx context.Context, accessToken string) (*Identity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.userinfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("auth: create userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("auth: userinfo request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("auth: read userinfo: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("auth: userinfo returned HTTP %d", resp.StatusCode)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, fmt.Errorf("auth: parse userinfo: %w", err)
	}
	sub := jsonString(claims["sub"])
	if sub == "" {
		return nil, errors.New("auth: userinfo response has no sub claim")
	}
	posture := make(map[string]string)
	for key, claim := range map[string]string{
		"managed":        s.cfg.OIDC.ManagedClaim,
		"client_version": s.cfg.OIDC.ClientVersionClaim,
		"os":             s.cfg.OIDC.DeviceOSClaim,
	} {
		if claim == "" {
			continue
		}
		if value := claimString(claimValue(claims, claim)); value != "" {
			posture[key] = value
		}
	}
	return &Identity{
		UserID:        sub,
		Email:         jsonString(claims["email"]),
		DisplayName:   jsonString(claims["name"]),
		Groups:        parseGroups(claimValue(claims, s.cfg.OIDC.GroupsClaim)),
		DevicePosture: posture,
	}, nil
}

// claimString normalises string, boolean and numeric claims to a string.
func claimString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if value := jsonString(raw); value != "" {
		return value
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return strconv.FormatBool(b)
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String()
	}
	return ""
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

// claimValue supports both flat claim names and dotted paths into nested
// claim objects (for example realm_access.groups).
func claimValue(claims map[string]json.RawMessage, path string) json.RawMessage {
	if path == "" {
		path = "groups"
	}
	if raw, ok := claims[path]; ok {
		return raw
	}
	parts := strings.Split(path, ".")
	current := claims
	for i, part := range parts {
		raw, ok := current[part]
		if !ok {
			return nil
		}
		if i == len(parts)-1 {
			return raw
		}
		if err := json.Unmarshal(raw, &current); err != nil {
			return nil
		}
	}
	return nil
}

func parseGroups(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}
	}
	return nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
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
