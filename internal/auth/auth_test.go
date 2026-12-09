package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	testDeviceCode = "device-code-abc"
	testClientID   = "bastio-cli"
	testSecret     = "keycloak-secret-do-not-log"
)

// fakeKeycloak implements the device, token and userinfo endpoints.
type fakeKeycloak struct {
	mu            sync.Mutex
	modes         map[string]string
	sub           string
	email         string
	name          string
	groups        []string
	groupsValue   any // overrides "groups" in userinfo when set
	posture       map[string]any
	tokenCalls    int
	lastTokenForm url.Values
	// omitComplete models an IdP that does not return
	// verification_uri_complete (RFC 8628 makes it optional).
	omitComplete bool
}

func newFakeKeycloak() *fakeKeycloak {
	return &fakeKeycloak{
		modes:  make(map[string]string),
		sub:    "kc-sub-123",
		email:  "alice@example.com",
		name:   "Alice Example",
		groups: []string{"bastio-users", "admins"},
		posture: map[string]any{
			"bastio_managed":        true,
			"bastio_client_version": "1.2.3",
			"bastio_device_os":      "linux",
		},
	}
}

func (f *fakeKeycloak) setMode(deviceCode, mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.modes[deviceCode] = mode
}

func (f *fakeKeycloak) setOmitComplete(omit bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.omitComplete = omit
}

func (f *fakeKeycloak) form() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastTokenForm
}

func (f *fakeKeycloak) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, "/auth/device"):
		if r.Method != http.MethodPost {
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_id") != testClientID {
			http.Error(w, "bad client", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		omitComplete := f.omitComplete
		f.mu.Unlock()
		body := map[string]any{
			"device_code":      testDeviceCode,
			"user_code":        "ABCD-EFGH",
			"verification_uri": "http://example.com/device",
			"interval":         0,
			"expires_in":       600,
		}
		if !omitComplete {
			body["verification_uri_complete"] = "http://example.com/device?code=ABCD-EFGH"
		}
		_ = json.NewEncoder(w).Encode(body)
	case strings.HasSuffix(r.URL.Path, "/token"):
		if r.Method != http.MethodPost {
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.Form.Get("device_code")
		f.mu.Lock()
		f.tokenCalls++
		f.lastTokenForm = r.Form
		mode := f.modes[code]
		f.mu.Unlock()
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || code == "" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		if mode != "ok" {
			codeMap := map[string]string{
				"pending":   "authorization_pending",
				"slow_down": "slow_down",
				"denied":    "access_denied",
				"expired":   "expired_token",
			}
			errCode, ok := codeMap[mode]
			if !ok {
				errCode = "invalid_grant"
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": errCode})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "kc-access-" + code,
			"refresh_token": "kc-refresh-" + code,
			"expires_in":    300,
		})
	case strings.HasSuffix(r.URL.Path, "/userinfo"):
		if r.Method != http.MethodGet {
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer kc-access-") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		groups := any(f.groups)
		if f.groupsValue != nil {
			groups = f.groupsValue
		}
		claims := map[string]any{
			"sub":    f.sub,
			"email":  f.email,
			"name":   f.name,
			"groups": groups,
		}
		for key, value := range f.posture {
			claims[key] = value
		}
		_ = json.NewEncoder(w).Encode(claims)
	default:
		http.NotFound(w, r)
	}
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

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		usersByID:  make(map[string]*memUser),
		usersBySub: make(map[string]*memUser),
		sessions:   make(map[string]*memSession),
	}
}

func (f *fakeStore) UpsertUser(_ context.Context, sub, email, name string, groups []string, posture map[string]string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.usersBySub[sub]; ok {
		u.email, u.name, u.groups = email, name, append([]string(nil), groups...)
		u.posture = copyMap(posture)
		return u.id, nil
	}
	id := "user-" + sub
	u := &memUser{id: id, sub: sub, email: email, name: name,
		groups: append([]string(nil), groups...), posture: copyMap(posture)}
	f.usersBySub[sub] = u
	f.usersByID[id] = u
	return id, nil
}

func (f *fakeStore) CreateSession(ctx context.Context, userID string, expiresAt time.Time) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextSession++
	id := fmt.Sprintf("session-%d", f.nextSession)
	f.sessions[id] = &memSession{id: id, userID: userID, expiresAt: expiresAt,
		tokenHash: tokenHashFromContext(ctx)}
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
	return &Identity{
		UserID:        u.id,
		Email:         u.email,
		DisplayName:   u.name,
		Groups:        append([]string(nil), u.groups...),
		DevicePosture: copyMap(u.posture),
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

func newTestService(t *testing.T) (*Service, *fakeStore, *fakeKeycloak, *redis.Client) {
	t.Helper()
	kc := newFakeKeycloak()
	srv := httptest.NewServer(http.HandlerFunc(kc.handler))
	t.Cleanup(srv.Close)

	// miniredis.RunT registers its own cleanup with t.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := config.Config{
		OIDC: config.OIDCConfig{
			Issuer:       srv.URL + "/realms/bastio",
			ClientID:     testClientID,
			ClientSecret: testSecret,
			Scopes:       []string{"openid", "profile", "email", "groups"},
			GroupsClaim:  "groups",
		},
		DeviceFlow: config.DeviceFlowConfig{
			PollInterval: 10 * time.Second,
			CodeTTL:      5 * time.Minute,
		},
		Policy: config.PolicyConfig{
			SessionTTL: time.Hour,
			RefreshTTL: 24 * time.Hour,
		},
	}
	store := newFakeStore()
	svc, err := NewWithStore(cfg, store, rdb, srv.Client())
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	return svc, store, kc, rdb
}

func login(t *testing.T, svc *Service, kc *fakeKeycloak) *Tokens {
	t.Helper()
	ctx := context.Background()
	if _, err := svc.StartDevice(ctx); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	kc.setMode(testDeviceCode, "ok")
	tokens, err := svc.PollDevice(ctx, testDeviceCode)
	if err != nil {
		t.Fatalf("PollDevice: %v", err)
	}
	return tokens
}

func resetLastPoll(t *testing.T, rdb *redis.Client, deviceCode string) {
	t.Helper()
	ctx := context.Background()
	key := deviceKey(deviceCode)
	raw, err := rdb.Get(ctx, key).Bytes()
	if err != nil {
		t.Fatalf("read device state: %v", err)
	}
	var st deviceState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("parse device state: %v", err)
	}
	st.LastPoll = 0
	raw, err = json.Marshal(st)
	if err != nil {
		t.Fatalf("encode device state: %v", err)
	}
	if err := rdb.Set(ctx, key, raw, time.Minute).Err(); err != nil {
		t.Fatalf("write device state: %v", err)
	}
}

func TestStartDeviceWithoutVerificationURIComplete(t *testing.T) {
	svc, _, kc, _ := newTestService(t)
	kc.setOmitComplete(true)

	dc, err := svc.StartDevice(context.Background())
	if err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	if dc.VerificationURI != "http://example.com/device" {
		t.Errorf("verification URI = %q", dc.VerificationURI)
	}
	if dc.VerificationURIComplete != "" {
		t.Errorf("verification_uri_complete = %q, want empty when the IdP omits it", dc.VerificationURIComplete)
	}
}

func TestDeviceFlowSuccess(t *testing.T) {
	ctx := context.Background()
	svc, store, kc, rdb := newTestService(t)

	dc, err := svc.StartDevice(ctx)
	if err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	if dc.DeviceCode != testDeviceCode || dc.UserCode != "ABCD-EFGH" {
		t.Errorf("device code = %q/%q", dc.DeviceCode, dc.UserCode)
	}
	if dc.VerificationURI != "http://example.com/device" {
		t.Errorf("verification URI = %q", dc.VerificationURI)
	}
	if dc.VerificationURIComplete != "http://example.com/device?code=ABCD-EFGH" {
		t.Errorf("verification_uri_complete = %q", dc.VerificationURIComplete)
	}
	if dc.Interval != 10*time.Second || dc.ExpiresIn != 600 {
		t.Errorf("interval/expires = %v/%d", dc.Interval, dc.ExpiresIn)
	}
	if _, err := rdb.Get(ctx, deviceKey(dc.DeviceCode)).Result(); err != nil {
		t.Fatalf("device state not stored: %v", err)
	}

	kc.setMode(testDeviceCode, "ok")
	tokens, err := svc.PollDevice(ctx, dc.DeviceCode)
	if err != nil {
		t.Fatalf("PollDevice: %v", err)
	}
	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatal("empty tokens")
	}
	if strings.HasPrefix(tokens.AccessToken, "kc-") || strings.HasPrefix(tokens.RefreshToken, "kc-") {
		t.Fatalf("returned upstream Keycloak tokens: %+v", tokens)
	}
	if tokens.ExpiresIn != 3600 {
		t.Errorf("ExpiresIn = %d, want 3600", tokens.ExpiresIn)
	}
	if tokens.User == nil || tokens.User.Email != "alice@example.com" || tokens.User.DisplayName != "Alice Example" {
		t.Errorf("unexpected identity: %+v", tokens.User)
	}
	if !reflect.DeepEqual(tokens.User.Groups, []string{"bastio-users", "admins"}) {
		t.Errorf("groups = %v", tokens.User.Groups)
	}
	form := kc.form()
	if form.Get("client_secret") != testSecret {
		t.Errorf("token request did not carry client_secret: %v", form)
	}

	identity, err := svc.Validate(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if identity.UserID != tokens.User.UserID {
		t.Errorf("validated user %q, want %q", identity.UserID, tokens.User.UserID)
	}
	if !reflect.DeepEqual(identity.Groups, tokens.User.Groups) {
		t.Errorf("validated groups = %v", identity.Groups)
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
	if _, err := rdb.Get(ctx, deviceKey(testDeviceCode)).Result(); !errors.Is(err, redis.Nil) {
		t.Errorf("device key was not deleted: %v", err)
	}
}

func TestPollPendingAndSlowDown(t *testing.T) {
	ctx := context.Background()
	svc, _, kc, rdb := newTestService(t)
	dc, err := svc.StartDevice(ctx)
	if err != nil {
		t.Fatalf("StartDevice: %v", err)
	}

	kc.setMode(dc.DeviceCode, "pending")
	if _, err := svc.PollDevice(ctx, dc.DeviceCode); !errors.Is(err, ErrPending) {
		t.Fatalf("pending poll error = %v, want ErrPending", err)
	}
	// A poll immediately afterwards is throttled even if the IdP is ready.
	kc.setMode(dc.DeviceCode, "ok")
	if _, err := svc.PollDevice(ctx, dc.DeviceCode); !errors.Is(err, ErrPending) {
		t.Fatalf("throttled poll error = %v, want ErrPending", err)
	}

	resetLastPoll(t, rdb, dc.DeviceCode)
	kc.setMode(dc.DeviceCode, "slow_down")
	if _, err := svc.PollDevice(ctx, dc.DeviceCode); !errors.Is(err, ErrPending) {
		t.Fatalf("slow_down poll error = %v, want ErrPending", err)
	}
	st, err := svc.loadDevice(ctx, dc.DeviceCode)
	if err != nil {
		t.Fatalf("load device state: %v", err)
	}
	if st.Interval != 15*time.Second {
		t.Errorf("interval after slow_down = %v, want 15s", st.Interval)
	}

	kc.setMode(dc.DeviceCode, "ok")
	resetLastPoll(t, rdb, dc.DeviceCode)
	if _, err := svc.PollDevice(ctx, dc.DeviceCode); err != nil {
		t.Fatalf("poll after slow_down: %v", err)
	}
}

func TestPollDenied(t *testing.T) {
	ctx := context.Background()
	svc, _, kc, rdb := newTestService(t)
	if _, err := svc.StartDevice(ctx); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	kc.setMode(testDeviceCode, "denied")
	if _, err := svc.PollDevice(ctx, testDeviceCode); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied poll error = %v, want ErrDenied", err)
	}
	if _, err := rdb.Get(ctx, deviceKey(testDeviceCode)).Result(); !errors.Is(err, redis.Nil) {
		t.Errorf("device key still present after denial: %v", err)
	}
}

func TestPollExpiredAndUnknownCode(t *testing.T) {
	ctx := context.Background()
	svc, _, kc, rdb := newTestService(t)
	if _, err := svc.StartDevice(ctx); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	kc.setMode(testDeviceCode, "expired")
	if _, err := svc.PollDevice(ctx, testDeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired poll error = %v, want ErrExpired", err)
	}
	if _, err := rdb.Get(ctx, deviceKey(testDeviceCode)).Result(); !errors.Is(err, redis.Nil) {
		t.Errorf("device key still present after expiry: %v", err)
	}
	if _, err := svc.PollDevice(ctx, "unknown-code"); !errors.Is(err, ErrExpired) {
		t.Fatalf("unknown code error = %v, want ErrExpired", err)
	}
}

func TestRefreshRotation(t *testing.T) {
	ctx := context.Background()
	svc, _, kc, rdb := newTestService(t)
	first := login(t, svc, kc)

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
	svc, store, kc, _ := newTestService(t)
	first := login(t, svc, kc)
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
	svc, store, kc, _ := newTestService(t)
	tokens := login(t, svc, kc)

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
	other := login(t, svc, kc)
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

func TestStringGroupsClaim(t *testing.T) {
	svc, _, kc, _ := newTestService(t)
	kc.groupsValue = "bastio-users"
	tokens := login(t, svc, kc)
	if !reflect.DeepEqual(tokens.User.Groups, []string{"bastio-users"}) {
		t.Errorf("groups from string claim = %v", tokens.User.Groups)
	}
}

func TestParseGroups(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{`["bastio-users","admins"]`, []string{"bastio-users", "admins"}},
		{`"bastio-users"`, []string{"bastio-users"}},
		{`null`, nil},
		{`123`, nil},
	} {
		got := parseGroups(json.RawMessage(tc.raw))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseGroups(%s) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestClaimValueDottedPath(t *testing.T) {
	var claims map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"groups":"flat","realm_access":{"groups":["nested"]}}`), &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if got := jsonString(claimValue(claims, "groups")); got != "flat" {
		t.Errorf("flat claim = %q", got)
	}
	got := parseGroups(claimValue(claims, "realm_access.groups"))
	if !reflect.DeepEqual(got, []string{"nested"}) {
		t.Errorf("nested claim = %v", got)
	}
	if claimValue(claims, "missing.path") != nil {
		t.Error("missing claim should return nil")
	}
}

func TestDevicePostureFromUserinfo(t *testing.T) {
	ctx := context.Background()
	svc, _, kc, _ := newTestService(t)
	tokens := login(t, svc, kc)
	want := map[string]string{"managed": "true", "client_version": "1.2.3", "os": "linux"}
	if !reflect.DeepEqual(tokens.User.DevicePosture, want) {
		t.Fatalf("posture in tokens = %v, want %v", tokens.User.DevicePosture, want)
	}
	identity, err := svc.Validate(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !reflect.DeepEqual(identity.DevicePosture, want) {
		t.Fatalf("persisted posture = %v, want %v", identity.DevicePosture, want)
	}
}

func TestValidateRejectsRotatedAccessToken(t *testing.T) {
	ctx := context.Background()
	svc, store, kc, rdb := newTestService(t)
	first := login(t, svc, kc)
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
	// A stale token must not be able to resolve the caller's session either.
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
	svc, store, kc, _ := newTestService(t)
	first := login(t, svc, kc)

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
	// the caller that consumed the token may still lose that race and fail with
	// ErrInvalidToken (its session was revoked under it). That is fail-closed
	// and the old flaky "exactly one winner" expectation is not a guarantee:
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
		t.Fatalf("successful refreshes = %d, want at most 1 (token consumed more than once)", wins)
	}
	if !store.allSessionsRevoked() {
		t.Error("concurrent reuse did not revoke all sessions")
	}
}

func TestErrorsDoNotLeakSecrets(t *testing.T) {
	ctx := context.Background()
	svc, _, kc, _ := newTestService(t)
	if _, err := svc.StartDevice(ctx); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	kc.setMode(testDeviceCode, "denied")
	_, deniedErr := svc.PollDevice(ctx, testDeviceCode)
	if deniedErr == nil {
		t.Fatal("expected denial error")
	}
	_, invalidErr := svc.Validate(ctx, "bogus-token")
	_, reuseErr := svc.Refresh(ctx, "bogus-refresh")
	for _, err := range []error{deniedErr, invalidErr, reuseErr, ErrPending, ErrExpired, ErrReuseDetected, ErrInvalidToken} {
		for _, secret := range []string{testSecret, "kc-access-" + testDeviceCode, "kc-refresh-" + testDeviceCode} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q leaks secret %q", err, secret)
			}
		}
	}
}
