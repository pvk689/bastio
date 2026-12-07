package peer

import (
	"context"
	"testing"
	"time"
)

// Release was a plain DEL, so a second replica (or a retried cleanup)
// freed an address that had meanwhile been leased to another session.
func TestReleaseIgnoresNonOwner(t *testing.T) {
	ctx := context.Background()
	rdb := newTestRedis(t)
	ipam, err := NewRedisIPAM(rdb, "10.42.0.0/24", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := ipam.Lease(ctx, "session-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ipam.ReleaseOwned(ctx, ip, "session-b"); err != nil {
		t.Fatal(err)
	}
	if rdb.Get(ctx, leaseKeyPrefix+ip.String()).Val() != "session-a" {
		t.Fatal("a non-owner released someone else's lease")
	}
	if err := ipam.ReleaseOwned(ctx, ip, "session-a"); err != nil {
		t.Fatal(err)
	}
	if rdb.Exists(ctx, leaseKeyPrefix+ip.String()).Val() != 0 {
		t.Fatal("the owner could not release its lease")
	}
	// Idempotent: the second release (another replica) must not free a new owner.
	again, err := ipam.Lease(ctx, "session-c")
	if err != nil || !again.Equal(ip) {
		t.Fatalf("expected the freed address back, got %v %v", again, err)
	}
	if err := ipam.ReleaseOwned(ctx, ip, "session-a"); err != nil {
		t.Fatal(err)
	}
	if rdb.Get(ctx, leaseKeyPrefix+ip.String()).Val() != "session-c" {
		t.Fatal("double release freed the next owner's lease")
	}
}

// Redis lost the lease of a live peer; Ensure re-creates it, refreshes it
// for the owner and refuses to steal it from someone else.
func TestEnsureLeaseRepairsAndRefreshes(t *testing.T) {
	ctx := context.Background()
	rdb := newTestRedis(t)
	ipam, _ := NewRedisIPAM(rdb, "10.42.0.0/24", time.Minute)
	ip, _ := ipam.Lease(ctx, "s1")
	_ = rdb.Del(ctx, leaseKeyPrefix+ip.String())

	ok, err := ipam.Ensure(ctx, ip, "s1", time.Hour)
	if err != nil || !ok {
		t.Fatalf("Ensure after lease loss = %v, %v", ok, err)
	}
	if ttl := rdb.TTL(ctx, leaseKeyPrefix+ip.String()).Val(); ttl < 59*time.Minute {
		t.Fatalf("ttl = %v, want about an hour", ttl)
	}
	ok, err = ipam.Ensure(ctx, ip, "s2", time.Hour)
	if err != nil || ok {
		t.Fatalf("Ensure for a different owner = %v, %v; must report a conflict", ok, err)
	}
	if err := ipam.Reassign(ctx, ip, "s1", "s3", time.Hour); err != nil {
		t.Fatal(err)
	}
	if rdb.Get(ctx, leaseKeyPrefix+ip.String()).Val() != "s3" {
		t.Fatal("Reassign did not hand the lease over")
	}
	if err := ipam.Reassign(ctx, ip, "s1", "s4", time.Hour); err != nil {
		t.Fatal(err)
	}
	if rdb.Get(ctx, leaseKeyPrefix+ip.String()).Val() != "s3" {
		t.Fatal("Reassign from a non-owner must be a no-op")
	}
}
