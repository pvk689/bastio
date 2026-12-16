package store

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// reaperLockID is a transaction-scoped advisory lock shared by every
// control-plane replica. It is deliberately different from migrationLockID so
// a migration and a reaper never block each other. The value is the ASCII
// encoding of "BSTREAP1" and fits in a positive int64.
const reaperLockID int64 = 0x4253545245415031

const defaultReaperInterval = time.Minute

// The reaper takes the advisory lock FIRST, before reading anything, so two
// replicas can never both see (and both clean up) the same expired peers: the
// second one blocks until the first commits and then finds nothing left. The
// lock is held until the transaction ends.
const reaperLockSQL = `SELECT pg_advisory_xact_lock($1)`

// expireSessionsSQL revokes unrevoked, expired sessions and counts them.
// Tokens (or token hashes) are never read or logged.
const expireSessionsSQL = `
	UPDATE sessions s
	   SET revoked_at = now()
	 WHERE s.revoked_at IS NULL
	   AND s.expires_at < now()
	RETURNING s.id`

// peersToReapSQL selects the peers of every expired or revoked session, via
// either the peers.session_id or the sessions.peer_id link, and locks the
// rows. One session can own several peers (one per gateway profile); every
// one of them is returned so every lease and every remote cleanup command is
// handled.
const peersToReapSQL = `
	SELECT p.id::text, s.id::text, p.assigned_ip::text,
	       COALESCE(p.gateway_id::text, ''), p.public_key
	FROM peers p
	JOIN sessions s ON (p.session_id = s.id OR p.id = s.peer_id)
	WHERE s.revoked_at IS NOT NULL OR s.expires_at < now()
	ORDER BY p.created_at, p.id
	FOR UPDATE OF p`

// deleteReapedPeersSQL deletes exactly the peers whose data plane teardown
// succeeded, and returns them: a peer whose cleanup failed keeps its row and is
// retried on the next pass.
const deleteReapedPeersSQL = `
	DELETE FROM peers WHERE id = ANY($1::uuid[])
	RETURNING id::text`

// ReapedPeer identifies a peer removed (or about to be removed) by the reaper.
// GatewayID is empty for the embedded local gateway.
type ReapedPeer struct {
	ID        string
	SessionID string
	GatewayID string
	IP        string
	PublicKey string
}

// PeerCleanup tears down the data plane of a peer BEFORE its row is deleted:
// it enqueues peer_remove/firewall_remove to the owning gateway, or drops the
// embedded WireGuard peer and firewall client. A non-nil error keeps the row
// (and therefore the lease) so the next pass retries; nothing is orphaned by a
// crash between the steps. The order is: data plane, then row, then lease.
type PeerCleanup func(ctx context.Context, p ReapedPeer) error

// LeaseRelease releases the IP lease of a peer whose row the reaper deleted.
// The lease is owned by the session, so releasing is compare-and-delete.
type LeaseRelease func(ctx context.Context, p ReapedPeer)

var (
	reaperCleanupMu sync.Mutex
	reaperCleanup   PeerCleanup
	reaperFailures  atomic.Uint64
)

// ReaperFailures reports process-local failed reaper ticks; in HA these values
// must not be summed as a shared fleet counter.
func ReaperFailures() uint64 { return reaperFailures.Load() }

// SetReaperCleanup registers the reaper's data plane cleanup callback. It is
// registered once per process by the API server so ReapExpired can notify
// every gateway involved without depending on the HTTP layer (which would
// create an import cycle). The last registration in a process wins.
func SetReaperCleanup(fn PeerCleanup) {
	reaperCleanupMu.Lock()
	defer reaperCleanupMu.Unlock()
	reaperCleanup = fn
}

// shouldReap mirrors the session predicate in expireSessionsSQL. It is a pure
// helper so the expiry rule can be exercised without a live database.
func shouldReap(expiresAt time.Time, revoked bool, now time.Time) bool {
	return !revoked && expiresAt.Before(now)
}

func reaperInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		return defaultReaperInterval
	}
	return interval
}

// ReapExpired revokes expired sessions and removes their peers in the order
// data plane -> peer row -> lease. The advisory lock is taken first, so it is
// safe to call from several control-plane replicas at once: only one performs
// cleanup at a time, and each peer is cleaned up and its lease released by
// exactly one of them. The returned count is the number of sessions revoked by
// this particular call.
func ReapExpired(ctx context.Context, db *pgxpool.Pool, release ...LeaseRelease) (int, error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("reaper: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after a successful commit

	if _, err := tx.Exec(ctx, reaperLockSQL, reaperLockID); err != nil {
		return 0, fmt.Errorf("reaper: lock: %w", err)
	}
	expired, err := tx.Exec(ctx, expireSessionsSQL)
	if err != nil {
		return 0, fmt.Errorf("reaper: expire sessions: %w", err)
	}

	rows, err := tx.Query(ctx, peersToReapSQL)
	if err != nil {
		return 0, fmt.Errorf("reaper: list peers: %w", err)
	}
	var peers []ReapedPeer
	for rows.Next() {
		var p ReapedPeer
		if err := rows.Scan(&p.ID, &p.SessionID, &p.IP, &p.GatewayID, &p.PublicKey); err != nil {
			rows.Close()
			return 0, fmt.Errorf("reaper: scan peer: %w", err)
		}
		peers = append(peers, p)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return 0, fmt.Errorf("reaper: iterate peers: %w", rowsErr)
	}

	reaperCleanupMu.Lock()
	cleanup := reaperCleanup
	reaperCleanupMu.Unlock()

	// 1. data plane; a failure keeps the row for the next pass.
	var removable []string
	byID := make(map[string]ReapedPeer, len(peers))
	for _, p := range peers {
		byID[p.ID] = p
		if cleanup != nil {
			if err := cleanup(ctx, p); err != nil {
				log.Printf("store: reaper: peer cleanup failed (will retry): %v", err)
				continue
			}
		}
		removable = append(removable, p.ID)
	}

	// 2. rows.
	var deleted []ReapedPeer
	if len(removable) > 0 {
		drows, err := tx.Query(ctx, deleteReapedPeersSQL, removable)
		if err != nil {
			return 0, fmt.Errorf("reaper: delete peers: %w", err)
		}
		for drows.Next() {
			var id string
			if err := drows.Scan(&id); err != nil {
				drows.Close()
				return 0, fmt.Errorf("reaper: scan deleted peer: %w", err)
			}
			deleted = append(deleted, byID[id])
		}
		derr := drows.Err()
		drows.Close()
		if derr != nil {
			return 0, fmt.Errorf("reaper: iterate deleted peers: %w", derr)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("reaper: commit: %w", err)
	}

	// 3. leases, only for rows this call deleted.
	for _, fn := range release {
		if fn == nil {
			continue
		}
		for _, p := range deleted {
			fn(ctx, p)
		}
	}
	return int(expired.RowsAffected()), nil
}

// RunReaperLoop runs ReapExpired on every tick until ctx is done. A non-positive
// interval defaults to one minute. Only counts and errors are logged, never
// tokens, token hashes or session IDs.
func RunReaperLoop(ctx context.Context, db *pgxpool.Pool, interval time.Duration, release ...LeaseRelease) {
	interval = reaperInterval(interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	log.Printf("store: reaper started (interval=%s)", interval)
	defer log.Printf("store: reaper stopped")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := ReapExpired(ctx, db, release...)
			if err != nil {
				reaperFailures.Add(1)
				log.Printf("store: reaper failed: %v", err)
				continue
			}
			if n > 0 {
				log.Printf("store: reaper revoked %d expired session(s)", n)
			}
		}
	}
}
