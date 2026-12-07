package store

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// pgTestPool returns a pool on a scratch database created from the server in
// BASTIO_TEST_PG_URL (for example postgres://bastio:bastio@localhost:5432/postgres?sslmode=disable)
// and drops it afterwards. The tests are skipped when the variable is unset so
// `go test ./...` stays hermetic; the maintainer runs them against the compose
// Postgres (see e2e/README.md).
func pgTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	base := pgBaseURL(t)
	ctx := context.Background()
	admin, err := NewPostgres(ctx, base, 2)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	name := fmt.Sprintf("bastio_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		admin.Close()
		t.Fatalf("create database: %v", err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := NewPostgres(ctx, u.String(), 8)
	if err != nil {
		t.Fatalf("connect scratch db: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		admin.Close()
	})
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

// two replicas reap the same expired sessions at once. Each peer must be
// torn down and have its lease released exactly once, and the unique
// (public_key, gateway) index must keep a key to one session.
func TestReaperTwoReplicasHandleEachPeerOnce(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	var userID string
	if err := pool.QueryRow(ctx,
		`INSERT INTO users (external_subject, email) VALUES ('u','u@example.com') RETURNING id::text`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	const sessions = 6
	for i := 0; i < sessions; i++ {
		var sid string
		if err := pool.QueryRow(ctx, `
			INSERT INTO sessions (user_id, token_hash, expires_at)
			VALUES ($1::uuid, $2, now() - interval '1 minute') RETURNING id::text`,
			userID, fmt.Sprintf("hash-%d", i)).Scan(&sid); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO peers (public_key, assigned_ip, session_id)
			VALUES ($1, $2::inet, $3::uuid)`,
			fmt.Sprintf("key-%d", i), fmt.Sprintf("10.42.0.%d", 10+i), sid); err != nil {
			t.Fatal(err)
		}
	}

	var mu sync.Mutex
	cleaned := map[string]int{}
	released := map[string]int{}
	var cleanups atomic.Int32
	SetReaperCleanup(func(_ context.Context, p ReapedPeer) error {
		mu.Lock()
		cleaned[p.IP]++
		mu.Unlock()
		cleanups.Add(1)
		return nil
	})
	t.Cleanup(func() { SetReaperCleanup(nil) })
	release := func(_ context.Context, p ReapedPeer) {
		mu.Lock()
		released[p.IP]++
		mu.Unlock()
	}

	var wg sync.WaitGroup
	var revoked atomic.Int32
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := ReapExpired(ctx, pool, release)
			if err != nil {
				t.Errorf("ReapExpired: %v", err)
			}
			revoked.Add(int32(n))
		}()
	}
	wg.Wait()

	if revoked.Load() != sessions {
		t.Fatalf("sessions revoked %d times in total, want %d", revoked.Load(), sessions)
	}
	if len(cleaned) != sessions || len(released) != sessions {
		t.Fatalf("cleaned=%v released=%v, want %d distinct peers", cleaned, released, sessions)
	}
	for ip, n := range cleaned {
		if n != 1 || released[ip] != 1 {
			t.Fatalf("%s cleaned %d times and released %d times, want exactly once each", ip, n, released[ip])
		}
	}
	var left int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM peers`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d peer rows left", left)
	}
}

// A teardown failure keeps the row (and therefore the lease) for the next pass.
func TestReaperKeepsRowWhenCleanupFails(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	var userID, sid string
	_ = pool.QueryRow(ctx, `INSERT INTO users (external_subject, email) VALUES ('u','u@example.com') RETURNING id::text`).Scan(&userID)
	_ = pool.QueryRow(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at)
		VALUES ($1::uuid,'h', now() - interval '1 minute') RETURNING id::text`, userID).Scan(&sid)
	if _, err := pool.Exec(ctx, `INSERT INTO peers (public_key, assigned_ip, session_id)
		VALUES ('k','10.42.0.7'::inet,$1::uuid)`, sid); err != nil {
		t.Fatal(err)
	}
	fail := true
	SetReaperCleanup(func(context.Context, ReapedPeer) error {
		if fail {
			return fmt.Errorf("gateway queue down")
		}
		return nil
	})
	t.Cleanup(func() { SetReaperCleanup(nil) })
	released := 0
	rel := func(context.Context, ReapedPeer) { released++ }

	if _, err := ReapExpired(ctx, pool, rel); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM peers`).Scan(&left)
	if left != 1 || released != 0 {
		t.Fatalf("failed teardown must keep row and lease: rows=%d released=%d", left, released)
	}
	fail = false
	if _, err := ReapExpired(ctx, pool, rel); err != nil {
		t.Fatal(err)
	}
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM peers`).Scan(&left)
	if left != 0 || released != 1 {
		t.Fatalf("retry must finish the job: rows=%d released=%d", left, released)
	}
}

// At the database: the same key cannot be registered by two sessions on one
// gateway, but one session may reuse it across gateways.
func TestPeerKeyUniquePerGateway(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	var userID, s1, s2 string
	_ = pool.QueryRow(ctx, `INSERT INTO users (external_subject, email) VALUES ('u','u@example.com') RETURNING id::text`).Scan(&userID)
	_ = pool.QueryRow(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1::uuid,'a', now() + interval '1h') RETURNING id::text`, userID).Scan(&s1)
	_ = pool.QueryRow(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1::uuid,'b', now() + interval '1h') RETURNING id::text`, userID).Scan(&s2)
	ps := NewPolicyStore(pool)
	if _, err := ps.InsertPeer(ctx, "same-key", "10.42.0.2", s1, "", 1); err != nil {
		t.Fatal(err)
	}
	_, err := ps.InsertPeer(ctx, "same-key", "10.42.0.3", s2, "", 1)
	if err == nil || !strings.Contains(err.Error(), "idx_peers_pubkey_gateway") {
		t.Fatalf("second session reusing a key must hit idx_peers_pubkey_gateway, got %v", err)
	}
	// DeletePeers is scoped to the session: it never removes another session's row.
	deleted, err := ps.DeletePeers(ctx, s2, []string{"10.42.0.2"})
	if err != nil || len(deleted) != 0 {
		t.Fatalf("DeletePeers crossed sessions: %v %v", deleted, err)
	}
	deleted, err = ps.DeletePeers(ctx, s1, []string{"10.42.0.2/32"})
	if err != nil || len(deleted) != 1 {
		t.Fatalf("DeletePeers own row: %v %v", deleted, err)
	}
}
