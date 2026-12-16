package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pvk689/bastio/internal/config"
	"github.com/pvk689/bastio/internal/store"
	"github.com/redis/go-redis/v9"
)

// pgTestPool is a scratch database on the server in BASTIO_TEST_PG_URL (skipped
// when unset, so `go test ./...` stays hermetic).
func pgTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	base := pgBaseURL(t)
	ctx := context.Background()
	admin, err := store.NewPostgres(ctx, base, 2)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	name := fmt.Sprintf("bastio_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		admin.Close()
		t.Fatalf("create database: %v", err)
	}
	u, _ := url.Parse(base)
	u.Path = "/" + name
	pool, err := store.NewPostgres(ctx, u.String(), 4)
	if err != nil {
		t.Fatalf("connect scratch db: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		admin.Close()
	})
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

type refreshBarrierStore struct {
	*pgStore
	checked chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (s *refreshBarrierStore) release() {
	s.once.Do(func() { close(s.resume) })
}

func (s *refreshBarrierStore) ExtendSession(ctx context.Context, id string, expires time.Time) error {
	close(s.checked)
	<-s.resume
	return s.pgStore.ExtendSession(ctx, id, expires)
}

func TestRefreshDisableReenableOrdering(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	base := &pgStore{db: pool}
	admin := store.NewPolicyStore(pool)
	uid, err := base.UpsertUser(ctx, "refresh-disable", "refresh-disable@example.com", "Refresh Disable")
	if err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cfg := config.Default()
	cfg.OIDC.ClientID = "test-client"
	cfg.OIDC.ClientSecret = "test-secret"
	cfg.Policy.SessionTTL = time.Hour
	cfg.Policy.RefreshTTL = 24 * time.Hour
	newService := func(st Store) *Service {
		s, e := NewWithStore(cfg, st, rdb, &http.Client{})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}

	// Refresh passes its session/status reads, then blocks before ExtendSession.
	barrier := &refreshBarrierStore{pgStore: base, checked: make(chan struct{}), resume: make(chan struct{})}
	t.Cleanup(barrier.release)
	svc := newService(barrier)
	access, refresh := "refresh-order-access", "refresh-order-token"
	sid, e := base.CreateSessionIfActive(ctx, uid, time.Now().Add(time.Hour), hashToken(access))
	if e != nil {
		t.Fatal(e)
	}
	family := time.Now().Add(24 * time.Hour)
	if e := svc.storeTokens(ctx, sid, uid, access, refresh, family); e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() { _, e := svc.Refresh(ctx, refresh); result <- e }()
	select {
	case <-barrier.checked:
	case err := <-result:
		t.Fatalf("refresh returned before ExtendSession barrier: %v", err)
	}
	if _, e := admin.SetUserStatusAndRevokeSessions(ctx, uid, "disabled"); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.SetUserStatusAndRevokeSessions(ctx, uid, "active"); e != nil {
		t.Fatal(e)
	}
	barrier.release()
	if e := <-result; !errors.Is(e, ErrInvalidToken) {
		t.Fatalf("refresh after committed disable/re-enable = %v, want ErrInvalidToken", e)
	}
	if _, e := svc.Validate(ctx, access); !errors.Is(e, ErrInvalidToken) {
		t.Fatalf("old access after re-enable = %v", e)
	}
	if _, e := svc.Refresh(ctx, refresh); !errors.Is(e, ErrReuseDetected) && !errors.Is(e, ErrInvalidToken) {
		t.Fatalf("old refresh after re-enable = %v", e)
	}

	// In the opposite order refresh is allowed to finish; disable then revokes
	// its session. Neither token returned by that refresh remains usable.
	uid2, e := base.UpsertUser(ctx, "refresh-wins", "refresh-wins@example.com", "Refresh Wins")
	if e != nil {
		t.Fatal(e)
	}
	svc2 := newService(base)
	oldAccess, oldRefresh := "refresh-wins-access", "refresh-wins-token"
	sid2, e := base.CreateSessionIfActive(ctx, uid2, time.Now().Add(time.Hour), hashToken(oldAccess))
	if e != nil {
		t.Fatal(e)
	}
	if e := svc2.storeTokens(ctx, sid2, uid2, oldAccess, oldRefresh, time.Now().Add(24*time.Hour)); e != nil {
		t.Fatal(e)
	}
	rotated, e := svc2.Refresh(ctx, oldRefresh)
	if e != nil {
		t.Fatalf("refresh winning before disable: %v", e)
	}
	if _, e := admin.SetUserStatusAndRevokeSessions(ctx, uid2, "disabled"); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.SetUserStatusAndRevokeSessions(ctx, uid2, "active"); e != nil {
		t.Fatal(e)
	}
	if _, e := svc2.Validate(ctx, oldAccess); !errors.Is(e, ErrInvalidToken) {
		t.Fatalf("original access after re-enable = %v", e)
	}
	if _, e := svc2.Refresh(ctx, oldRefresh); !errors.Is(e, ErrReuseDetected) && !errors.Is(e, ErrInvalidToken) {
		t.Fatalf("original refresh after re-enable = %v", e)
	}
	if _, e := svc2.Validate(ctx, rotated.AccessToken); !errors.Is(e, ErrInvalidToken) {
		t.Fatalf("rotated access after re-enable = %v", e)
	}
	if _, e := svc2.Refresh(ctx, rotated.RefreshToken); !errors.Is(e, ErrInvalidToken) && !errors.Is(e, ErrReuseDetected) {
		t.Fatalf("rotated refresh after re-enable = %v", e)
	}
}

func TestDisableRevokesSessionsAndSerializesConcurrentCreation(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := &pgStore{db: pool}
	uid, err := ps.UpsertUser(ctx, "disable-race", "disable@example.com", "Disable")
	if err != nil {
		t.Fatal(err)
	}
	const count = 4
	for i := 0; i < count; i++ {
		if _, err := ps.CreateSessionIfActive(ctx, uid, time.Now().Add(time.Hour), fmt.Sprintf("hash-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	adminStore := store.NewPolicyStore(pool)
	sessions, err := adminStore.SetUserStatusAndRevokeSessions(ctx, uid, "disabled")
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != count {
		t.Fatalf("returned sessions=%d, want %d", len(sessions), count)
	}
	var active int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1::uuid AND revoked_at IS NULL`, uid).Scan(&active); err != nil || active != 0 {
		t.Fatalf("active sessions=%d err=%v", active, err)
	}
	if _, err := ps.CreateSessionIfActive(ctx, uid, time.Now().Add(time.Hour), "late"); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("new session after disable=%v", err)
	}
	if _, err := adminStore.SetUserStatusAndRevokeSessions(ctx, uid, "active"); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.CreateSessionIfActive(ctx, uid, time.Now().Add(time.Hour), "new-after-enable"); err != nil {
		t.Fatalf("session after re-enable: %v", err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	var successes int
	var mu sync.Mutex
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, e := ps.CreateSessionIfActive(ctx, uid, time.Now().Add(time.Hour), fmt.Sprintf("race-%d", i))
			if e == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			} else if !errors.Is(e, ErrUserDisabled) {
				t.Errorf("concurrent create: %v", e)
			}
		}(i)
	}
	go func() {
		<-start
		_, e := adminStore.SetUserStatusAndRevokeSessions(ctx, uid, "disabled")
		if e != nil {
			t.Errorf("disable race: %v", e)
		}
	}()
	close(start)
	wg.Wait()
	var stillActive int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.id=$1::uuid AND u.status='disabled' AND s.revoked_at IS NULL`, uid).Scan(&stillActive); err != nil || stillActive != 0 {
		t.Fatalf("unrevoked sessions after disable race=%d err=%v creates=%d", stillActive, err, successes)
	}
}

// A login must only refresh the profile. Local groups are assigned by an admin
// and there are no IdP groups left to synchronize, so memberships survive.
func TestUpsertUserKeepsLocalGroups(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := &pgStore{db: pool}

	bob, err := ps.UpsertUser(ctx, "bob-sub", "bob@example.com", "Bob")
	if err != nil {
		t.Fatal(err)
	}
	var localID string
	if err := pool.QueryRow(ctx, `INSERT INTO "groups" (name, source) VALUES ('ops','local') RETURNING id::text`).Scan(&localID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_groups (user_id, group_id) VALUES ($1::uuid,$2::uuid)`, bob, localID); err != nil {
		t.Fatal(err)
	}

	// bob logs in again with a changed display name.
	if _, err := ps.UpsertUser(ctx, "bob-sub", "bob@example.com", "Bob Renamed"); err != nil {
		t.Fatal(err)
	}
	var src string
	if err := pool.QueryRow(ctx, `SELECT source FROM "groups" WHERE id=$1::uuid`, localID).Scan(&src); err != nil || src != "local" {
		t.Fatalf("group source = %q (%v), want local", src, err)
	}
	var members int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_groups WHERE user_id=$1::uuid`, bob).Scan(&members); err != nil {
		t.Fatal(err)
	}
	if members != 1 {
		t.Fatalf("memberships after login = %d, want 1", members)
	}
	var groups int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM "groups" WHERE source='idp'`).Scan(&groups); err != nil {
		t.Fatal(err)
	}
	if groups != 0 {
		t.Fatalf("login created %d IdP groups, want 0", groups)
	}
}

// Device posture is no longer populated by logins. A value written before the
// migration stays readable so rules created back then keep evaluating.
func TestUpsertUserDoesNotTouchDevicePosture(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := &pgStore{db: pool}

	alice, err := ps.UpsertUser(ctx, "alice-sub", "alice@example.com", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	var posture []byte
	if err := pool.QueryRow(ctx, `SELECT device_posture FROM users WHERE id=$1::uuid`, alice).Scan(&posture); err != nil {
		t.Fatal(err)
	}
	if string(posture) != "{}" {
		t.Fatalf("new user posture = %s, want {}", posture)
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET device_posture='{"managed":"true"}' WHERE id=$1::uuid`, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.UpsertUser(ctx, "alice-sub", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT device_posture FROM users WHERE id=$1::uuid`, alice).Scan(&posture); err != nil {
		t.Fatal(err)
	}
	if string(posture) != `{"managed": "true"}` && string(posture) != `{"managed":"true"}` {
		t.Fatalf("legacy posture was overwritten: %s", posture)
	}
	identity, err := ps.Identity(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	if identity.DevicePosture["managed"] != "true" {
		t.Fatalf("identity posture = %+v", identity.DevicePosture)
	}
}
