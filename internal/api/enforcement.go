package api

import (
	"context"
	"fmt"
	"time"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
)

// clipGrants restricts per-rule grants/denies to the destinations one profile
// may enforce (see profileDestinations). Entries left with no destination are
// dropped: they cannot match anything on that gateway. Per-rule structure,
// ports and protocols are preserved, never merged.
func clipGrants(in []policy.Grant, dests []string) []policy.Grant {
	out := make([]policy.Grant, 0, len(in))
	for _, g := range in {
		clipped := peer.IntersectCIDRs(g.Destinations, dests)
		if len(clipped) == 0 {
			continue
		}
		g.Destinations = clipped
		out = append(out, g)
	}
	return out
}

// clientPolicy builds the enforcement state of one peer address from the
// aggregate decision, clipped to the destinations of its profile.
func clientPolicy(ip, publicKey string, d policy.FullDecision, dests []string) peer.ClientPolicy {
	cp := peer.ClientPolicy{IP: parsePeerIP(ip), Owner: publicKey}
	if d.Allowed {
		cp.Grants = clipGrants(d.Grants, dests)
		cp.Denies = clipGrants(d.Denies, dests)
	}
	return cp
}

// firewallPayload is the firewall_apply command body for a client policy.
func firewallPayload(ip, publicKey string, cp peer.ClientPolicy) store.FirewallPayload {
	grants, denies := cp.Grants, cp.Denies
	if grants == nil {
		grants = []policy.Grant{}
	}
	if denies == nil {
		denies = []policy.Grant{}
	}
	return store.FirewallPayload{
		IP: peerIPText(ip), PublicKey: publicKey,
		Grants: grants, Denies: denies, Version: store.FirewallPayloadVersion,
	}
}

// enforcedPeer is a live peer together with the policy its data plane must
// enforce right now.
type enforcedPeer struct {
	Peer     store.ActivePeer
	Decision policy.FullDecision
	Client   peer.ClientPolicy
}

// evaluatePeers re-evaluates the trusted identity (local groups, legacy device
// posture stored in the database) of every live peer against the current
// rules and returns the enforcement state for each. A peer whose user is no
// longer allowed gets an empty policy, which the firewall renders as "drop
// everything" - it is never skipped. It is the single source for rule/group
// reconcile, periodic reconcile, the embedded resync on start and GET
// /gateway/state.
func (s *Server) evaluatePeers(ctx context.Context) ([]enforcedPeer, error) {
	if s.store == nil {
		return nil, nil
	}
	peers, err := s.store.ActivePeers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list active peers: %w", err)
	}
	if len(peers) == 0 {
		return nil, nil
	}
	rules, err := s.rules(ctx)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	// Re-apply the same per-profile destination split used at connect time:
	// a gateway must not regain destinations it was never declared to reach.
	var gateways []store.Gateway
	if s.gateways != nil {
		gateways, err = s.gateways.List(ctx)
		if err != nil {
			return nil, fmt.Errorf("list gateways: %w", err)
		}
	}
	byID := make(map[string]store.Gateway, len(gateways))
	for _, g := range gateways {
		byID[g.ID] = g
	}
	now := s.now()
	out := make([]enforcedPeer, 0, len(peers))
	for _, p := range peers {
		decision, err := policy.Aggregate(policy.Input{
			UserID: p.UserID, Groups: p.Groups, Device: p.Posture, Now: now,
			Rules: rules, DefaultAction: s.cfg.Policy.DefaultAction,
		})
		if err != nil {
			// An evaluation error must not leave the old, wider policy in
			// force: enforce an empty one for this peer.
			decision = policy.FullDecision{}
		}
		var gw *store.Gateway
		if g, ok := byID[p.GatewayID]; ok && p.GatewayID != "" {
			gw = &g
		}
		dests, _ := profileDestinations(decision, gw, gateways)
		out = append(out, enforcedPeer{
			Peer: p, Decision: decision,
			Client: clientPolicy(p.IP, p.PublicKey, decision, dests),
		})
	}
	return out, nil
}

// now is the clock used for time-window evaluation; tests inject it.
func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}
