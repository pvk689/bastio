package auth

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func sessionOf(t *testing.T, store *fakeStore, svc *Service, tokens *Tokens) *memSession {
	t.Helper()
	sid, err := svc.rdb.Get(context.Background(), accessKey(hashToken(tokens.AccessToken))).Result()
	if err != nil {
		t.Fatalf("no session for access token: %v", err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.sessions[sid]
}

// the documented "refresh 30d" must actually extend the session. Before,
// Refresh refused as soon as sessions.expires_at (8h, never extended) passed.
func TestRefreshExtendsSession(t *testing.T) {
	ctx := context.Background()
	svc, store, kc, _ := newTestService(t)
	first := login(t, svc, kc)
	sess := sessionOf(t, store, svc, first)
	// The session is about to expire (and, in the race window before the
	// reaper, may even have expired but not been revoked yet).
	store.mu.Lock()
	sess.expiresAt = time.Now().Add(-time.Minute)
	store.mu.Unlock()

	next, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh of an expired-but-live session: %v", err)
	}
	store.mu.Lock()
	extended := sess.expiresAt
	store.mu.Unlock()
	if want := time.Now().Add(time.Hour); extended.Before(want.Add(-time.Minute)) || extended.After(want.Add(time.Minute)) {
		t.Fatalf("session expires at %v, want about now + session TTL (%v)", extended, want)
	}
	if next.ExpiresIn < 3500 || next.ExpiresIn > 3600 {
		t.Fatalf("ExpiresIn = %d, want about the session TTL", next.ExpiresIn)
	}
	if _, err := svc.Validate(ctx, next.AccessToken); err != nil {
		t.Fatalf("the new access token must be valid after the extension: %v", err)
	}
}

// The extension never passes login + refresh TTL (the family limit), so a
// stolen refresh token cannot be kept alive for ever.
func TestRefreshExtensionIsCappedByFamilyLimit(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, rdb := newTestService(t)
	first := login(t, svc, idp)
	sess := sessionOf(t, store, svc, first)

	key := refreshKey(hashToken(first.RefreshToken))
	raw, err := rdb.Get(ctx, key).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var st refreshState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.FamilyExpires == 0 {
		t.Fatal("login must fix the family limit in the refresh state")
	}
	st.FamilyExpires = time.Now().Add(20 * time.Minute).Unix()
	raw, _ = json.Marshal(st)
	if err := rdb.Set(ctx, key, raw, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	next, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	extended := sess.expiresAt
	store.mu.Unlock()
	if extended.After(time.Now().Add(21 * time.Minute)) {
		t.Fatalf("session extended to %v, past the family limit", extended)
	}
	if next.ExpiresIn > 20*60 {
		t.Fatalf("ExpiresIn = %d exceeds the family limit", next.ExpiresIn)
	}
	// Once the family limit has passed the refresh token is dead.
	var nst refreshState
	nraw, err := rdb.Get(ctx, refreshKey(hashToken(next.RefreshToken))).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(nraw, &nst)
	nst.FamilyExpires = time.Now().Add(-time.Second).Unix()
	nraw, _ = json.Marshal(nst)
	rdb.Set(ctx, refreshKey(hashToken(next.RefreshToken)), nraw, time.Hour)
	if _, err := svc.Refresh(ctx, next.RefreshToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("refresh past the family limit = %v, want ErrInvalidToken", err)
	}
}

// A revoked session cannot be revived by refresh.
func TestRefreshRejectsRevokedSession(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	sess := sessionOf(t, store, svc, first)
	store.mu.Lock()
	sess.revoked = true
	store.mu.Unlock()
	if _, err := svc.Refresh(ctx, first.RefreshToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("refresh of a revoked session = %v, want ErrInvalidToken", err)
	}
}

// a refresh token that was never issued is NOT a reuse and must not
// revoke anyone's sessions; only a real replay does.
func TestRefreshUnknownTokenIsInvalidNotReuse(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	login(t, svc, idp)
	if _, err := svc.Refresh(ctx, "never-issued-token"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown refresh token = %v, want ErrInvalidToken", err)
	}
	if store.allSessionsRevoked() {
		t.Fatal("a guessed refresh token revoked a real user's sessions")
	}
}

// A real reuse revokes everything AND tears the peers down through the hook.
func TestRefreshReuseCallsRevokeHook(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	var hooked string
	svc.SetRevokeHook(func(_ context.Context, userID string) { hooked = userID })
	first := login(t, svc, idp)
	if _, err := svc.Refresh(ctx, first.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(ctx, first.RefreshToken); !errors.Is(err, ErrReuseDetected) {
		t.Fatalf("replay = %v, want ErrReuseDetected", err)
	}
	if hooked != first.User.UserID {
		t.Fatalf("revoke hook got %q, want %q", hooked, first.User.UserID)
	}
	if !store.allSessionsRevoked() {
		t.Fatal("reuse did not revoke the sessions")
	}
}

// a rotated (stale) access token must not be able to log the session
// out, only the current one.
func TestRevokeIgnoresRotatedAccessToken(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	next, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, first.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoke with the rotated access token = %v, want ErrInvalidToken", err)
	}
	if store.anySessionRevoked() {
		t.Fatal("a stale access token revoked the session")
	}
	if err := svc.Revoke(ctx, next.AccessToken); err != nil {
		t.Fatalf("revoke with the current access token: %v", err)
	}
	if !store.allSessionsRevoked() {
		t.Fatal("the current access token could not revoke the session")
	}
}

// an administratively disabled account gets no new session and cannot
// refresh.
func TestDisabledUserCannotLoginOrRefresh(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	store.setDisabled(first.User.UserID, true)

	if _, err := svc.Refresh(ctx, first.RefreshToken); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("refresh for a disabled user = %v, want ErrUserDisabled", err)
	}
	sessionsBefore := len(store.sessions)
	state, code := beginLogin(t, svc, idp, ContextCLI)
	result, err := svc.FinishLogin(ctx, state, code)
	if err != nil {
		t.Fatalf("FinishLogin for a disabled user: %v", err)
	}
	if _, err := svc.Login(ctx, result.Code); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("login for a disabled user = %v, want ErrUserDisabled", err)
	}
	if len(store.sessions) != sessionsBefore {
		t.Fatal("a disabled user got a new session")
	}
}

// /logout needs the session behind a refresh token (the CLI's bearer there)
// or the CURRENT access token; a rotated access token resolves to nothing.
func TestSessionForToken(t *testing.T) {
	ctx := context.Background()
	svc, store, idp, _ := newTestService(t)
	first := login(t, svc, idp)
	want := sessionOf(t, store, svc, first).id

	if got, err := svc.SessionForToken(ctx, first.AccessToken); err != nil || got != want {
		t.Fatalf("access token -> %q, %v; want %q", got, err, want)
	}
	if got, err := svc.SessionForToken(ctx, first.RefreshToken); err != nil || got != want {
		t.Fatalf("refresh token -> %q, %v; want %q", got, err, want)
	}
	next, err := svc.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionForToken(ctx, first.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("rotated access token must not resolve: %v", err)
	}
	if got, err := svc.SessionForToken(ctx, next.RefreshToken); err != nil || got != want {
		t.Fatalf("new refresh token -> %q, %v", got, err)
	}
	if _, err := svc.SessionForToken(ctx, "unknown"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown token: %v", err)
	}
}
