package api

import (
	"context"
	"fmt"
	"net"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/store"
)

// maxLeaseAttempts bounds how many addresses a connect tries when peer rows
// already own the addresses Redis hands out (leases lost while rows survive).
const maxLeaseAttempts = 8

// ipamForIP finds the IPAM that owns an address without any database lookup.
// All pools share one `iplease:<ip>` keyspace, so any Redis IPAM can release
// any address; picking the pool by subnet only matters for test doubles and
// keeps the call independent of gateway rows (a gateway lookup failure used
// to leak the lease).
func (s *Server) ipamForIP(ip net.IP) peer.IPAM {
	if _, n, err := net.ParseCIDR(s.cfg.WireGuard.Subnet); err == nil && n.Contains(ip) && s.ipam != nil {
		return s.ipam
	}
	var found peer.IPAM
	s.ipams.Range(func(k, v any) bool {
		if _, n, err := net.ParseCIDR(k.(string)); err == nil && n.Contains(ip) {
			found = v.(peer.IPAM)
			return false
		}
		return true
	})
	if found != nil {
		return found
	}
	return s.ipam
}

// releaseLease releases the lease of address if (and only if) the session
// still owns it. Releasing is compare-and-delete, so a stale or repeated
// cleanup can never free an address that was leased to somebody else.
func (s *Server) releaseLease(ctx context.Context, sessionID, address string) {
	ip := parsePeerIP(address)
	if ip == nil {
		return
	}
	ipam := s.ipamForIP(ip)
	if ipam == nil {
		return
	}
	if err := ipam.ReleaseOwned(ctx, ip, sessionID); err != nil {
		logSafeError("release lease", err)
	}
}

// ReleaseReapedLease is the reaper's callback for a peer row it deleted.
func (s *Server) ReleaseReapedLease(ctx context.Context, p store.ReapedPeer) {
	s.releaseLease(ctx, p.SessionID, p.IP)
}

// reaperPeerCleanup tears down the data plane of a peer the reaper is about
// to delete. A non-nil error keeps the row so the next pass retries.
func (s *Server) reaperPeerCleanup(ctx context.Context, p store.ReapedPeer) error {
	return s.teardownDataPlane(ctx, p.GatewayID, p.IP, p.PublicKey, p.ID)
}

// teardownDataPlane removes one peer from its data plane: peer_remove and
// firewall_remove to the owning gateway, or the embedded WireGuard peer and
// firewall client. The firewall removal names the owner key, so if the address
// has been recycled meanwhile the removal does not touch the new client. A
// failure to enqueue (or to run nft) is returned: the caller must keep the
// peer row, and with it the lease, until the removal succeeds.
func (s *Server) teardownDataPlane(ctx context.Context, gatewayID, ip, publicKey string, peerIDs ...string) error {
	peerID := ""
	if len(peerIDs) > 0 {
		peerID = peerIDs[0]
	}
	if gatewayID != "" {
		if s.gateways == nil {
			return nil
		}
		if err := s.gateways.Enqueue(ctx, gatewayID, "peer_remove",
			store.PeerRemovePayload{PeerID: peerID, PublicKey: publicKey}); err != nil {
			return fmt.Errorf("enqueue peer_remove: %w", err)
		}
		if err := s.gateways.Enqueue(ctx, gatewayID, "firewall_remove",
			store.FirewallPayload{IP: peerIPText(ip), PublicKey: publicKey}); err != nil {
			return fmt.Errorf("enqueue firewall_remove: %w", err)
		}
		return nil
	}
	if s.manager != nil {
		// Removing a peer that is already gone is not a failure.
		var err error
		if remover, ok := s.manager.(peer.IdentifiedPeerRemover); ok && peerID != "" {
			err = remover.RemovePeerByID(ctx, publicKey, peerID)
		} else {
			err = s.manager.RemovePeer(ctx, publicKey)
		}
		if err != nil {
			logSafeError("remove embedded peer", err)
		}
	}
	if s.firewall != nil {
		if parsed := parsePeerIP(ip); parsed != nil {
			if err := s.firewall.RemoveOwned(ctx, parsed, publicKey); err != nil {
				return fmt.Errorf("remove embedded firewall client: %w", err)
			}
		}
	}
	return nil
}

// teardownPeers removes the given peers of one session in the only safe
// order: data plane first, then the peer rows, then the leases. The row
// delete is the claim: only the caller that actually deleted a row releases
// its lease, so two concurrent cleanups never both release. A peer whose
// data plane removal failed keeps its row and lease (the reaper retries it).
// It runs detached from the request context: a client that hangs up must not
// leave a peer half removed. The first error is returned; the rest of the
// peers are still processed.
func (s *Server) teardownPeers(ctx context.Context, sessionID string, peers []store.SessionPeer) error {
	if len(peers) == 0 {
		return nil
	}
	ctx, cancel := s.detached(ctx)
	defer cancel()
	var firstErr error
	note := func(err error) {
		logSafeError("peer teardown", err)
		if firstErr == nil {
			firstErr = err
		}
	}
	removable := make([]string, 0, len(peers))
	for _, p := range peers {
		if err := s.teardownDataPlane(ctx, p.GatewayID, p.IP, p.PublicKey, p.ID); err != nil {
			note(err)
			continue
		}
		if p.ID != "" {
			removable = append(removable, "id:"+p.ID)
		} else {
			removable = append(removable, peerIPText(p.IP))
		}
	}
	deleted, err := s.store.DeletePeers(ctx, sessionID, removable)
	if err != nil {
		note(fmt.Errorf("delete peer rows: %w", err))
		return firstErr
	}
	for _, p := range deleted {
		s.releaseLease(ctx, sessionID, p.IP)
	}
	return firstErr
}

// cleanupSessionPeer removes every peer of a session (every gateway profile).
// Used by disconnect, logout, admin revoke and user disable.
func (s *Server) cleanupSessionPeer(ctx context.Context, sessionID string) error {
	peers, err := s.store.PeersBySessionID(ctx, sessionID)
	if err != nil {
		logSafeError("list session peers", err)
		return err
	}
	return s.teardownPeers(ctx, sessionID, peers)
}

// repairStaleLease handles a connect that was handed an address a peer row
// already owns: Redis lost (or evicted) that lease while the row survived.
// The lease is handed over to the session that owns the row so it is
// protected again and can be released properly later; the connect then tries
// the next address. The stale peer is left untouched: previously the failed
// connect's rollback tore down the victim's firewall rule.
func (s *Server) repairStaleLease(ctx context.Context, ipam peer.IPAM, ip net.IP, ours string) {
	owner, err := s.store.PeerSessionByIP(ctx, ip.String())
	if err != nil || owner == "" || owner == ours {
		return
	}
	if err := ipam.Reassign(ctx, ip, ours, owner, s.cfg.Policy.SessionTTL); err != nil {
		logSafeError("repair lease", err)
	}
}
