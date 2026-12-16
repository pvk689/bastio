package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newTestGateway(name, key string) Gateway {
	return Gateway{Name: name, Region: "r", Endpoint: name + ".example.com:51820", PublicKey: key,
		Subnet: "10.43.0.0/24", Interface: "wg0", Destinations: []string{"10.10.0.0/16"}}
}

// poison commands that the agent dead-letters leave the poll window.
func TestNackedCommandsLeaveThePollWindow(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	gs := NewGatewayStore(pool)
	g, err := gs.Register(ctx, "tok", newTestGateway("gw", "key1"), true, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 120; i++ {
		if err := gs.Enqueue(ctx, g.ID, "bogus", map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := gs.Enqueue(ctx, g.ID, "firewall_remove", map[string]string{"ip": "10.43.0.2"}); err != nil {
		t.Fatal(err)
	}
	first, _ := gs.Commands(ctx, g.ID, 0, 100)
	if len(first) != 100 {
		t.Fatalf("poll window = %d, want 100", len(first))
	}
	ids := make([]int64, 0, len(first))
	for _, c := range first {
		ids = append(ids, c.ID)
	}
	if err := gs.Nack(ctx, g.ID, ids, "poison", 0); err != nil {
		t.Fatal(err)
	}
	next, _ := gs.Commands(ctx, g.ID, 0, 100)
	if len(next) != 21 || next[len(next)-1].Kind != "firewall_remove" {
		t.Fatalf("after nacking the first window the real command must be reachable, got %d commands", len(next))
	}
	// A nack for another gateway's command is ignored.
	other, err := gs.Register(ctx, "tok2", newTestGateway("gw2", "key2"), true, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := gs.Nack(ctx, other.ID, []int64{next[0].ID}, "not yours", 5); err != nil {
		t.Fatal(err)
	}
	again, _ := gs.Commands(ctx, g.ID, 0, 100)
	if len(again) != 21 {
		t.Fatalf("a foreign nack dead-lettered %d commands", 21-len(again))
	}
	list, _ := gs.List(ctx)
	failed := map[string]int{}
	for _, gw := range list {
		failed[gw.Name] = gw.FailedCommands
	}
	if failed["gw"] != 100 || failed["gw2"] != 0 {
		t.Fatalf("FailedCommands = %v", failed)
	}
	page, err := gs.FailedCommands(ctx, g.ID, 0, 30)
	if err != nil || len(page) != 30 || page[0].ID < page[1].ID || page[0].FailedAt.IsZero() ||
		page[0].Kind != "bogus" || page[0].LastError != "poison" {
		t.Fatalf("failed page = %d err=%v %+v", len(page), err, page)
	}
	rest, _ := gs.FailedCommands(ctx, g.ID, page[len(page)-1].ID, 500)
	if len(rest) != 70 {
		t.Fatalf("keyset next page = %d, want 70", len(rest))
	}
	if none, _ := gs.FailedCommands(ctx, other.ID, 0, 10); len(none) != 0 {
		t.Fatalf("foreign gateway failed commands leaked: %d", len(none))
	}
}

// Auto connect is an admin decision: identity re-registration and a bootstrap
// rebind keep it, and an unknown id is reported as not found.
func TestAutoConnectSurvivesReRegistration(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	gs := NewGatewayStore(pool)
	g, err := gs.Register(ctx, "tok", newTestGateway("gw", "key1"), true, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if g.AutoConnect {
		t.Fatal("new gateways must default to auto_connect=false")
	}
	if err := gs.SetAutoConnect(ctx, g.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := gs.Register(ctx, "tok", newTestGateway("gw", "key1"), false, time.Minute); err != nil {
		t.Fatal(err)
	}
	reg, err := gs.VerifyToken(ctx, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if !reg.AutoConnect {
		t.Fatal("identity re-registration cleared auto_connect")
	}
	// Bootstrap rebind after token loss keeps the admin flag too.
	if err := gs.ArmRebind(ctx, g.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := gs.Register(ctx, "tok2", newTestGateway("gw", "key1"), true, time.Minute); err != nil {
		t.Fatal(err)
	}
	rebound, err := gs.VerifyToken(ctx, "tok2")
	if err != nil {
		t.Fatal(err)
	}
	if !rebound.AutoConnect {
		t.Fatal("bootstrap rebind cleared auto_connect")
	}
	if err := gs.SetAutoConnect(ctx, "00000000-0000-0000-0000-000000000000", true); !errors.Is(err, ErrGatewayNotFound) {
		t.Fatalf("unknown gateway auto_connect error = %v, want ErrGatewayNotFound", err)
	}
}

// the shared bootstrap token cannot take over a live gateway.
func TestBootstrapRebindNeedsArmOrStale(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	gs := NewGatewayStore(pool)
	g, err := gs.Register(ctx, "token-a", newTestGateway("gw", "key1"), true, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	attempt := func(token, key string, bootstrap bool) error {
		_, err := gs.Register(ctx, token, newTestGateway("gw", key), bootstrap, time.Minute)
		return err
	}
	if err := attempt("token-b", "key1", true); !errors.Is(err, ErrGatewayNameConflict) {
		t.Fatalf("online gateway taken over by the bootstrap token: %v", err)
	}
	if err := attempt("token-b", "key1", false); !errors.Is(err, ErrGatewayNameConflict) {
		t.Fatalf("identity-token rebind must stay refused: %v", err)
	}
	if err := gs.ArmRebind(ctx, g.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := attempt("token-b", "attacker-key", true); !errors.Is(err, ErrGatewayNameConflict) {
		t.Fatalf("an armed rebind with a different public key must be refused: %v", err)
	}
	if err := attempt("token-b", "key1", true); err != nil {
		t.Fatalf("armed rebind with the same key must succeed: %v", err)
	}
	if _, err := gs.VerifyToken(ctx, "token-b"); err != nil {
		t.Fatalf("the new identity token is not valid: %v", err)
	}
	if err := attempt("token-c", "key1", true); !errors.Is(err, ErrGatewayNameConflict) {
		t.Fatalf("a used rebind permission must be cleared: %v", err)
	}
	// A gateway that went silent may be rebound without an admin.
	if _, err := pool.Exec(ctx, `UPDATE gateways SET last_seen = now() - interval '1 hour' WHERE name='gw'`); err != nil {
		t.Fatal(err)
	}
	if err := attempt("token-c", "key1", true); err != nil {
		t.Fatalf("stale gateway rebind with the same key must succeed: %v", err)
	}
	if err := gs.ArmRebind(ctx, "00000000-0000-0000-0000-000000000000", time.Minute); !errors.Is(err, ErrGatewayNotFound) {
		t.Fatalf("arming an unknown gateway: %v", err)
	}
}

// The dead letter records the attempts the agent reported; an agent that does
// not report them keeps the legacy +1; absurd values are clamped.
func TestNackRecordsReportedAttempts(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	gs := NewGatewayStore(pool)
	g, err := gs.Register(ctx, "tok", newTestGateway("gw", "key1"), true, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := 0; i < 4; i++ {
		if err := gs.Enqueue(ctx, g.ID, "bogus", map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	cmds, _ := gs.Commands(ctx, g.ID, 0, 100)
	for _, c := range cmds {
		ids = append(ids, c.ID)
	}
	if len(ids) != 4 {
		t.Fatalf("commands = %d", len(ids))
	}
	for i, a := range []int{5, 0, 5000, -3} {
		if err := gs.Nack(ctx, g.ID, ids[i:i+1], "x", a); err != nil {
			t.Fatal(err)
		}
	}
	page, err := gs.FailedCommands(ctx, g.ID, 0, 10)
	if err != nil || len(page) != 4 {
		t.Fatalf("failed = %d err=%v", len(page), err)
	}
	got := map[int64]int{}
	for _, c := range page {
		got[c.ID] = c.Attempts
	}
	want := []int{5, 1, MaxNackAttempts, 1}
	for i, id := range ids {
		if got[id] != want[i] {
			t.Fatalf("attempts[%d] = %d, want %d (all: %v)", i, got[id], want[i], got)
		}
	}
	// A repeated nack of an already dead-lettered command changes nothing.
	if err := gs.Nack(ctx, g.ID, ids[:1], "again", 9); err != nil {
		t.Fatal(err)
	}
	page, _ = gs.FailedCommands(ctx, g.ID, 0, 10)
	for _, c := range page {
		if c.ID == ids[0] && c.Attempts != 5 {
			t.Fatalf("re-nack overwrote attempts: %d", c.Attempts)
		}
	}
}

// Gateway deletion and peer creation serialize through the gateway FK row
// lock: INSERT takes KEY SHARE, DELETE takes FOR UPDATE. Exercise both lock
// winners against PostgreSQL, including the ON DELETE SET NULL relationship.
func TestGatewayDeletePeerInsertRace(t *testing.T) {
	for _, deleteWins := range []bool{false, true} {
		t.Run(fmt.Sprintf("delete_wins_%t", deleteWins), func(t *testing.T) {
			pool := pgTestPool(t)
			ctx := context.Background()
			gs := NewGatewayStore(pool)
			g, err := gs.Register(ctx, "tok", newTestGateway("gw", "key1"), true, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			ps := NewPolicyStore(pool)
			var userID, sessionID string
			if err := pool.QueryRow(ctx, `INSERT INTO users (external_subject,email) VALUES ('u','u@example.com') RETURNING id::text`).Scan(&userID); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `INSERT INTO sessions (user_id,token_hash,expires_at) VALUES ($1::uuid,'h',now()+interval '1 hour') RETURNING id::text`, userID).Scan(&sessionID); err != nil {
				t.Fatal(err)
			}

			blocker, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Rollback(ctx)
			lock := `SELECT id FROM gateways WHERE id=$1::uuid FOR UPDATE`
			if !deleteWins {
				lock = `SELECT id FROM gateways WHERE id=$1::uuid FOR KEY SHARE`
			}
			if _, err := blocker.Exec(ctx, lock, g.ID); err != nil {
				t.Fatal(err)
			}

			deleteDone := make(chan error, 1)
			if deleteWins {
				go func() { deleteDone <- gs.Delete(ctx, g.ID) }()
				waitForGatewayLockWait(t, ctx, pool, `SELECT id::text FROM gateways WHERE id = $1::uuid FOR UPDATE`)
				insertDone := make(chan error, 1)
				go func() { _, err := ps.InsertPeer(ctx, "peer-key", "10.43.0.2", sessionID, g.ID, 1); insertDone <- err }()
				waitForGatewayLockWait(t, ctx, pool, `INSERT INTO peers (public_key, assigned_ip, gateway_id, session_id)`)
				if err := blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := receiveRaceResult(t, deleteDone); err != nil {
					t.Fatalf("delete: %v", err)
				}
				if err := receiveRaceResult(t, insertDone); err == nil {
					t.Fatal("peer insert succeeded after gateway deletion")
				}
				assertNoOrphanPeer(t, ctx, pool)
				return
			}

			insertDone := make(chan error, 1)
			go func() { _, err := ps.InsertPeer(ctx, "peer-key", "10.43.0.2", sessionID, g.ID, 1); insertDone <- err }()
			if err := receiveRaceResult(t, insertDone); err != nil {
				t.Fatalf("peer insert: %v", err)
			}
			deleteDone = make(chan error, 1)
			go func() { deleteDone <- gs.Delete(ctx, g.ID) }()
			waitForGatewayLockWait(t, ctx, pool, `SELECT id::text FROM gateways WHERE id = $1::uuid FOR UPDATE`)
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := receiveRaceResult(t, deleteDone); !errors.Is(err, ErrGatewayHasPeers) {
				t.Fatalf("delete = %v, want ErrGatewayHasPeers", err)
			}
			var gatewayID string
			if err := pool.QueryRow(ctx, `SELECT gateway_id::text FROM peers WHERE public_key='peer-key'`).Scan(&gatewayID); err != nil {
				t.Fatal(err)
			}
			if gatewayID != g.ID {
				t.Fatalf("peer gateway_id = %q, want %q", gatewayID, g.ID)
			}
		})
	}
}

func waitForGatewayLockWait(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		var pid int
		err := pool.QueryRow(waitCtx, `SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND pid <> pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%' || $1 || '%' LIMIT 1`, query).Scan(&pid)
		if err == nil && pid > 0 {
			return
		}
		if waitCtx.Err() != nil {
			t.Fatalf("timed out waiting for target query %q to block: %v", query, waitCtx.Err())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func receiveRaceResult(t *testing.T, result <-chan error) error {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-timer.C:
		t.Fatal("timed out waiting for concurrent database operation")
		return nil
	}
}

func assertNoOrphanPeer(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	var peers, embedded int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE gateway_id IS NULL) FROM peers`).Scan(&peers, &embedded); err != nil {
		t.Fatal(err)
	}
	if peers != 0 || embedded != 0 {
		t.Fatalf("peer rows after delete won: total=%d embedded=%d", peers, embedded)
	}
}
