package api

import (
	"context"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
)

// SessionProfile is one WireGuard profile of a session. Profiles share the
// client's keypair but have a distinct IP lease and gateway; index 0 is the
// primary profile mirrored in the flat SessionConfig fields for backwards
// compatibility with older clients.
type SessionProfile struct {
	Index           int      `json:"index"`
	GatewayID       string   `json:"gateway_id"`
	GatewayName     string   `json:"gateway_name"`
	Interface       string   `json:"interface"`
	ServerPublicKey string   `json:"server_public_key"`
	Endpoint        string   `json:"endpoint"`
	AssignedIP      string   `json:"assigned_ip"`
	AssignedIPv6    string   `json:"assigned_ipv6"`
	AllowedIPs      []string `json:"allowed_ips"`
	DNS             string   `json:"dns"`
	MTU             int      `json:"mtu"`
}

// sessionResponse embeds SessionConfig so every legacy flat field stays at
// the top level; profiles[] and the selection capability marker are additive.
type sessionResponse struct {
	SessionConfig
	Profiles  []SessionProfile `json:"profiles"`
	Selection bool             `json:"selection"`
	Warnings  []string         `json:"warnings,omitempty"`
}

// profilePlan is a computed profile before any lease or command is issued.
type profilePlan struct {
	gateway    *store.Gateway // nil means the embedded local gateway
	dests      []string       // firewall destinations for this gateway
	allowedIPs []string       // client AllowedIPs for this profile
}

// profileDestinations clips policy destinations to what one profile may
// enforce. Remote gateways receive only the intersection with their declared
// destinations; the embedded profile receives the remainder no gateway
// covers. A gateway that declared nothing keeps the legacy behaviour and
// enforces the whole policy.
//
// Full tunnel is deliberately handled before any intersection: it must emit
// exactly ONE profile with the default routes, otherwise two profiles would
// install competing 0.0.0.0/0 routes on the client.
func profileDestinations(d policy.FullDecision, gw *store.Gateway, gateways []store.Gateway) (dests, allowed []string) {
	dests = policy.FirewallDestinations(d)
	if dests == nil {
		dests = []string{}
	}
	allowed = policy.ClientAllowedIPs(d)
	if d.FullTunnel {
		if len(dests) == 0 {
			dests = []string{"0.0.0.0/0"}
		}
		return dests, allowed
	}
	if gw == nil {
		if len(gateways) == 0 {
			return dests, allowed
		}
		var covered []string
		for _, g := range gateways {
			covered = append(covered, g.Destinations...)
		}
		remainder := peer.SubtractCIDRs(dests, covered)
		return remainder, remainder
	}
	if len(gw.Destinations) == 0 {
		return dests, allowed
	}
	intersection := peer.IntersectCIDRs(dests, gw.Destinations)
	return intersection, intersection
}

// healthyGateways lists the gateways eligible for new peers. Gateways with no
// declared destinations are skipped: they cannot claim any part of the
// policy, and a legacy gateway without declarations must not steal the whole
// policy from newer destination-aware gateways.
func (s *Server) healthyGateways(ctx context.Context) ([]store.Gateway, error) {
	if s.selector == nil {
		return nil, nil
	}
	all, err := s.selector.Healthy(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]store.Gateway, 0, len(all))
	for _, g := range all {
		if len(g.Destinations) > 0 {
			out = append(out, g)
		}
	}
	return out, nil
}

// buildProfilePlans computes every profile of a new session without taking a
// lease or touching a gateway. The first gateway that claims a CIDR owns it:
// overlapping declarations are resolved in healthy-gateway order, and the
// embedded profile gets exactly what remains.
func (s *Server) buildProfilePlans(ctx context.Context, d policy.FullDecision) ([]profilePlan, error) {
	if d.FullTunnel {
		// Single profile: use the existing selector (or the embedded gateway)
		// so a full-tunnel session cannot acquire a second default route.
		var gw *store.Gateway
		if s.selector != nil {
			selected, err := s.selector.Select(ctx)
			if err != nil {
				return nil, err
			}
			gw = selected
		}
		dests, allowed := profileDestinations(d, gw, nil)
		return []profilePlan{{gateway: gw, dests: dests, allowedIPs: allowed}}, nil
	}

	gateways, err := s.healthyGateways(ctx)
	if err != nil {
		return nil, err
	}
	var plans []profilePlan
	var covered []string
	for i := range gateways {
		g := &gateways[i]
		intersection, _ := profileDestinations(d, g, gateways)
		// Remove anything an earlier gateway already claimed.
		intersection = peer.SubtractCIDRs(intersection, covered)
		if len(intersection) == 0 {
			continue
		}
		covered = append(covered, intersection...)
		plans = append(plans, profilePlan{gateway: g, dests: intersection, allowedIPs: intersection})
	}
	remainder, _ := profileDestinations(d, nil, gateways)
	remainder = peer.SubtractCIDRs(remainder, covered)
	if len(remainder) > 0 {
		plans = append(plans, profilePlan{dests: remainder, allowedIPs: remainder})
	}
	if len(plans) == 0 {
		// Keep the current behaviour for a decision with no destinations
		// (e.g. a rule set that allowed access but listed no CIDRs): one
		// embedded profile with an empty enforcement set.
		plans = append(plans, profilePlan{dests: []string{}, allowedIPs: []string{}})
	}
	return plans, nil
}
