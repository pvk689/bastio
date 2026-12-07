package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestShouldReap(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		expiresAt time.Time
		revoked   bool
		want      bool
	}{
		{"expired active session", now.Add(-time.Second), false, true},
		{"far expired session", now.Add(-24 * time.Hour), false, true},
		{"future session", now.Add(time.Second), false, false},
		{"expires exactly now", now, false, false},
		{"expired but already revoked", now.Add(-time.Hour), true, false},
		{"future revoked session", now.Add(time.Hour), true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldReap(tc.expiresAt, tc.revoked, now); got != tc.want {
				t.Fatalf("shouldReap(%v, %v, %v) = %v, want %v",
					tc.expiresAt, tc.revoked, now, got, tc.want)
			}
		})
	}
}

func TestReaperLockID(t *testing.T) {
	if reaperLockID == 0 {
		t.Fatal("reaper lock ID must be a non-zero constant")
	}
	if reaperLockID <= 0 {
		t.Fatalf("reaper lock ID should be a positive int64, got %d", reaperLockID)
	}
	if reaperLockID == migrationLockID {
		t.Fatal("reaper lock ID must differ from the migration lock ID")
	}
}

func TestReapExpiredSQL(t *testing.T) {
	// The lock must be taken before anything is read (two replicas must never
	// both see the same expired peers), expiry must only touch unrevoked
	// sessions, and peer rows are deleted by id after their teardown.
	if !strings.Contains(reaperLockSQL, "pg_advisory_xact_lock($1)") ||
		strings.Contains(reaperLockSQL, "pg_advisory_lock(") {
		t.Errorf("reaper must use a transaction-scoped advisory lock: %s", reaperLockSQL)
	}
	for _, want := range []string{"revoked_at IS NULL", "expires_at < now()", "RETURNING s.id"} {
		if !strings.Contains(expireSessionsSQL, want) {
			t.Errorf("expire SQL is missing %q:\n%s", want, expireSessionsSQL)
		}
	}
	if !strings.Contains(deleteReapedPeersSQL, "DELETE FROM peers WHERE id = ANY") ||
		!strings.Contains(deleteReapedPeersSQL, "RETURNING") {
		t.Errorf("delete must claim rows by id and return them:\n%s", deleteReapedPeersSQL)
	}
	for _, sql := range []string{reaperLockSQL, expireSessionsSQL, peersToReapSQL, deleteReapedPeersSQL} {
		if strings.Contains(strings.ToLower(sql), "token_hash") {
			t.Error("reaper SQL must not read token hashes")
		}
	}
}

func TestReaperReleasesLeases(t *testing.T) {
	// The reaper must hand both embedded (empty gateway ID) and remote peers
	// to the callbacks, with the owning session; otherwise deletion leaks
	// IPAM entries, and the peer rows are locked while their data plane is torn
	// down (FOR UPDATE) so a concurrent pass cannot act on them.
	for _, want := range []string{
		"p.assigned_ip::text",
		"COALESCE(p.gateway_id::text, '')",
		"p.public_key",
		"s.id::text",
		"s.revoked_at IS NOT NULL",
		"FOR UPDATE OF p",
	} {
		if !strings.Contains(peersToReapSQL, want) {
			t.Errorf("peer query missing %q:\n%s", want, peersToReapSQL)
		}
	}
	var release LeaseRelease = func(context.Context, ReapedPeer) {}
	if release == nil {
		t.Fatal("release callback must be usable")
	}
}

func TestReaperCleanupHook(t *testing.T) {
	called := false
	SetReaperCleanup(func(_ context.Context, p ReapedPeer) error {
		called = p.GatewayID == "gw-a" && p.IP == "10.43.0.2" && p.PublicKey == "cli-key"
		return nil
	})
	if reaperCleanup == nil {
		t.Fatal("SetReaperCleanup did not register the callback")
	}
	if err := reaperCleanup(context.Background(),
		ReapedPeer{GatewayID: "gw-a", IP: "10.43.0.2", PublicKey: "cli-key"}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("reaper cleanup callback received wrong arguments")
	}
	SetReaperCleanup(nil)
}

func TestReaperInterval(t *testing.T) {
	if got := reaperInterval(0); got != defaultReaperInterval {
		t.Fatalf("reaperInterval(0) = %v, want %v", got, defaultReaperInterval)
	}
	if got := reaperInterval(-time.Second); got != defaultReaperInterval {
		t.Fatalf("reaperInterval(-1s) = %v, want %v", got, defaultReaperInterval)
	}
	custom := 15 * time.Second
	if got := reaperInterval(custom); got != custom {
		t.Fatalf("reaperInterval(%v) = %v, want %v", custom, got, custom)
	}
}
