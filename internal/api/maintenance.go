package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"time"

	"github.com/pvk689/bastio/internal/peer"
)

// reconcileOpts scopes one reconcile pass.
type reconcileOpts struct {
	// userID limits the pass to one user's peers (a login refreshed that
	// user's groups); empty means every live peer.
	userID string
	// force re-applies embedded firewall state even when no digest changed
	// (explicit admin triggers). The periodic pass only applies changes.
	force bool
}

// policyDigest identifies the enforcement state of one peer; reconcile only
// pushes a firewall_apply when it differs from the digest last recorded.
func policyDigest(cp peer.ClientPolicy) string {
	b, _ := json.Marshal(struct {
		Owner  string `json:"o"`
		Grants any    `json:"g"`
		Denies any    `json:"d"`
	}{cp.Owner, cp.Grants, cp.Denies})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// reconcile re-evaluates every live peer and re-applies what changed: one
// atomic ruleset for the embedded data plane, one firewall_apply command per
// changed remote peer. It returns the evaluated peers (the maintenance loop
// reuses them) and the number of failures. Triggers: rule change, group
// membership/rename/delete, user disable/enable, login (fresh profile) and
// the periodic pass that applies time windows.
func (s *Server) reconcile(ctx context.Context, opts reconcileOpts) ([]enforcedPeer, int) {
	ctx, cancel := s.detached(ctx)
	defer cancel()
	peers, err := s.evaluatePeers(ctx)
	if err != nil {
		s.metrics.maintenanceFailures.Add(1)
		logSafeError("policy reapply", err)
		return nil, 1
	}
	failed := 0
	var embedded []peer.ClientPolicy
	type pendingDigest struct{ ip, digest string }
	var embeddedDigests []pendingDigest
	embeddedDirty := false
	for _, ep := range peers {
		digest := policyDigest(ep.Client)
		changed := digest != ep.Peer.FwDigest
		inScope := opts.userID == "" || ep.Peer.UserID == opts.userID
		if ep.Peer.GatewayID == "" {
			embedded = append(embedded, ep.Client)
			if inScope && (changed || opts.force) {
				embeddedDirty = true
			}
			if changed {
				embeddedDigests = append(embeddedDigests, pendingDigest{ep.Peer.IP, digest})
			}
			continue
		}
		if !inScope || !changed || s.gateways == nil {
			continue
		}
		if err := s.gateways.Enqueue(ctx, ep.Peer.GatewayID, "firewall_apply",
			firewallPayload(ep.Peer.IP, ep.Peer.PublicKey, ep.Client)); err != nil {
			s.metrics.maintenanceFailures.Add(1)
			logSafeError("policy reapply enqueue", err)
			failed++
			continue
		}
		if err := s.store.SetPeerFirewallDigest(ctx, peerIPText(ep.Peer.IP), digest); err != nil {
			logSafeError("policy reapply record digest", err)
		}
	}
	if s.firewall != nil && embeddedDirty {
		if err := s.firewall.Sync(ctx, embedded); err != nil {
			s.metrics.maintenanceFailures.Add(1)
			logSafeError("policy reapply embedded firewall sync", err)
			failed++
		} else {
			for _, d := range embeddedDigests {
				if err := s.store.SetPeerFirewallDigest(ctx, peerIPText(d.ip), d.digest); err != nil {
					logSafeError("policy reapply record digest", err)
				}
			}
		}
	}
	return peers, failed
}

// leaseMargin keeps a lease alive a little past the session expiry so the
// reaper (not Redis) is what releases it.
const leaseMargin = 15 * time.Minute

// ensureLeases re-creates or refreshes the Redis lease of every live peer
// for its owning session, until the session expires. A lease lost to a Redis
// restart or eviction used to leave a peer row whose address could be handed
// to someone else, and a session extended by refresh outlived its lease.
func (s *Server) ensureLeases(ctx context.Context, peers []enforcedPeer) {
	conflicts := 0
	for _, ep := range peers {
		ip := parsePeerIP(ep.Peer.IP)
		if ip == nil || ep.Peer.SessionID == "" {
			continue
		}
		ipam := s.ipamForIP(ip)
		if ipam == nil {
			continue
		}
		ttl := time.Until(ep.Peer.ExpiresAt) + leaseMargin
		if ttl < leaseMargin {
			ttl = leaseMargin
		}
		ok, err := ipam.Ensure(ctx, ip, ep.Peer.SessionID, ttl)
		if err != nil {
			s.metrics.leaseFailures.Add(1)
			logSafeError("maintenance ensure lease", err)
			continue
		}
		if !ok {
			conflicts++
			s.metrics.leaseConflicts.Add(1)
		}
	}
	if conflicts > 0 {
		log.Printf("maintenance: %d lease(s) held by another owner than their peer row", conflicts)
	}
}

// maintenanceLockKey elects one replica per tick (SET NX with a TTL), so a
// fleet of replicas does not re-evaluate every peer N times per minute.
const maintenanceLockKey = "bastio:maintenance:lock"

// RunMaintenance periodically reconciles the data plane with the policy
// (time windows open and close without any admin action) and keeps the IP
// leases of live peers alive. One replica runs each tick.
func (s *Server) RunMaintenance(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	log.Printf("api: maintenance started (interval=%s)", interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.MaintenanceTick(ctx, interval)
		}
	}
}

// MaintenanceTick runs one maintenance pass if this replica wins the tick.
func (s *Server) MaintenanceTick(ctx context.Context, interval time.Duration) {
	if s.rdb != nil {
		ttl := interval * 8 / 10
		if ttl < 500*time.Millisecond {
			ttl = 500 * time.Millisecond
		}
		won, err := s.rdb.SetNX(ctx, maintenanceLockKey, "1", ttl).Result()
		if err != nil {
			s.metrics.maintenanceFailures.Add(1)
			return
		}
		if !won {
			return
		}
	}
	peers, failed := s.reconcile(ctx, reconcileOpts{})
	if failed > 0 {
		s.metrics.maintenanceFailures.Add(uint64(failed))
		log.Printf("maintenance: reconcile finished with %d failure(s)", failed)
	}
	s.ensureLeases(ctx, peers)
}
