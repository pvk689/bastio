package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sort"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
)

// selectionError is a client-facing gateway selection failure. The HTTP status
// and error code are decided here so the same rules are used by POST /sessions
// and GET /sessions/gateways.
type selectionError struct {
	status  int
	code    string
	message string
}

func (e *selectionError) Error() string { return e.code + ": " + e.message }

func errUnknownGateway(name string) error {
	return &selectionError{status: http.StatusBadRequest, code: "unknown_gateway",
		message: fmt.Sprintf("unknown gateway %q", name)}
}

func errGatewayNotAllowed(name string) error {
	return &selectionError{status: http.StatusForbidden, code: "gateway_not_allowed",
		message: fmt.Sprintf("gateway %q does not serve any destination of the user's policy", name)}
}

func errNoAutoGateway() error {
	return &selectionError{status: http.StatusConflict, code: "no_auto_gateway",
		message: "no remote gateway with auto_connect serves this policy; run 'bastio gateways' or pass --gateway"}
}

func errNoSelectedGateway() error {
	return &selectionError{status: http.StatusServiceUnavailable, code: "no_gateway",
		message: "the selected gateways are not online and no embedded remainder is selected"}
}

// isEmbeddedGatewayName is the reserved client-facing name of the embedded
// gateway. Its gateway_id is always "".
func isEmbeddedGatewayName(name string) bool { return name == "embedded" }

// policyDestinations returns the CIDRs the selection logic filters. A full
// tunnel decision means the default routes are the destination set.
func policyDestinations(d policy.FullDecision) []string {
	dests := policy.FirewallDestinations(d)
	if dests == nil {
		return []string{}
	}
	return dests
}

// gatewayCovered returns the part of the user's policy a gateway declares it
// can carry. It is the intersection, not the exclusive allocation: the client
// can pick any one of several overlapping gateways. A full tunnel gateway can
// carry the whole default route.
func gatewayCovered(d policy.FullDecision, g store.Gateway) []string {
	dests := policyDestinations(d)
	if d.FullTunnel {
		return dests
	}
	return peer.IntersectCIDRs(dests, g.Destinations)
}

// declaredCoverage is the union of every registered gateway's declared
// destinations. Destinations in this set are never embedded-eligible, even
// when the gateway is offline or not selected: falling back to embedded would
// silently bypass an admin's routing decision. The embedded gateway only owns
// destinations no remote gateway declares.
func declaredCoverage(gateways []store.Gateway) []string {
	var out []string
	for _, g := range gateways {
		out = append(out, g.Destinations...)
	}
	return out
}

// validateSelection resolves the client-supplied gateway names. It returns the
// named remote gateways in request order plus whether "embedded" was selected.
// Names are matched against the gateway name, which is stable across
// re-registration.
func validateSelection(d policy.FullDecision, gateways []store.Gateway, names []string) ([]store.Gateway, bool, error) {
	byName := make(map[string]store.Gateway, len(gateways))
	for _, g := range gateways {
		byName[g.Name] = g
	}
	var selected []store.Gateway
	embedded := false
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		if isEmbeddedGatewayName(name) {
			embedded = true
			continue
		}
		g, ok := byName[name]
		if !ok {
			return nil, false, errUnknownGateway(name)
		}
		// Selection only narrows: the policy is evaluated first, and a
		// gateway that reaches no part of it cannot be used just because the
		// client named it.
		if !d.FullTunnel && len(gatewayCovered(d, g)) == 0 {
			return nil, false, errGatewayNotAllowed(name)
		}
		selected = append(selected, g)
	}
	if embedded {
		// The embedded gateway serves only the remainder no remote gateway
		// declares. Selecting it when there is no remainder is not allowed.
		remainder := peer.SubtractCIDRs(policyDestinations(d), declaredCoverage(gateways))
		if !d.FullTunnel && len(remainder) == 0 && len(policyDestinations(d)) > 0 {
			return nil, false, errGatewayNotAllowed("embedded")
		}
	}
	return selected, embedded, nil
}

// splitPlans computes the remote profiles for a split-tunnel session from an
// explicit allowed set. Overlapping declarations are allocated in healthy
// gateway order, so a selected gateway gets its whole policy share instead of
// losing it to an unselected gateway that happened to be planned first.
func (s *Server) splitPlans(ctx context.Context, d policy.FullDecision, include func(store.Gateway) bool) ([]profilePlan, error) {
	gateways, err := s.healthyGateways(ctx)
	if err != nil {
		return nil, err
	}
	dests := policyDestinations(d)
	var plans []profilePlan
	var covered []string
	for i := range gateways {
		g := &gateways[i]
		if include != nil && !include(*g) {
			continue
		}
		intersection := peer.IntersectCIDRs(dests, g.Destinations)
		intersection = peer.SubtractCIDRs(intersection, covered)
		if len(intersection) == 0 {
			continue
		}
		covered = append(covered, intersection...)
		plans = append(plans, profilePlan{gateway: g, dests: intersection, allowedIPs: intersection})
	}
	return plans, nil
}

// fullTunnelPlan validates and applies gateway selection to the single
// full-tunnel profile. A selection must still yield exactly one profile;
// without one the selector round-robins among auto_connect gateways only.
func (s *Server) fullTunnelPlan(ctx context.Context, d policy.FullDecision, gateways []store.Gateway, names []string) ([]profilePlan, error) {
	dests, allowed := profileDestinations(d, nil, nil)
	if len(names) > 0 {
		selected, embedded, err := validateSelection(d, gateways, names)
		if err != nil {
			return nil, err
		}
		healthy, err := s.healthyGateways(ctx)
		if err != nil {
			return nil, err
		}
		healthyByID := make(map[string]store.Gateway, len(healthy))
		for _, g := range healthy {
			healthyByID[g.ID] = g
		}
		// Respect the order the client named so a selection with several
		// gateways is deterministic. "embedded" is used only when no named
		// remote gateway is online.
		for _, name := range names {
			if isEmbeddedGatewayName(name) {
				if embedded {
					return []profilePlan{{dests: dests, allowedIPs: allowed}}, nil
				}
				continue
			}
			for _, g := range selected {
				if g.Name != name {
					continue
				}
				if h, ok := healthyByID[g.ID]; ok {
					dests, allowed = profileDestinations(d, &h, nil)
					return []profilePlan{{gateway: &h, dests: dests, allowedIPs: allowed}}, nil
				}
			}
		}
		if embedded {
			return []profilePlan{{dests: dests, allowedIPs: allowed}}, nil
		}
		return nil, errNoSelectedGateway()
	}

	var gw *store.Gateway
	if s.selector != nil {
		selected, err := s.selector.SelectAuto(ctx)
		if err != nil {
			return nil, err
		}
		gw = selected
	}
	dests, allowed = profileDestinations(d, gw, nil)
	return []profilePlan{{gateway: gw, dests: dests, allowedIPs: allowed}}, nil
}

// selectSessionPlans is the single entry point for gateway selection. It runs
// after policy evaluation and on top of the existing profile plans: selection
// can only remove destinations or gateways, never add policy that did not
// match. A request without a selection uses auto_connect gateways; an explicit
// selection uses exactly the named gateways (plus embedded when named).
func (s *Server) selectSessionPlans(ctx context.Context, d policy.FullDecision, names []string) ([]profilePlan, error) {
	if s.gateways == nil && len(names) == 0 {
		// No gateway support: preserve the original single/embedded planning.
		return s.buildProfilePlans(ctx, d)
	}
	var gateways []store.Gateway
	if s.gateways != nil {
		all, err := s.gateways.List(ctx)
		if err != nil {
			return nil, err
		}
		gateways = all
	}

	if d.FullTunnel {
		return s.fullTunnelPlan(ctx, d, gateways, names)
	}

	dests := policyDestinations(d)
	uncovered := peer.SubtractCIDRs(dests, declaredCoverage(gateways))

	if len(names) > 0 {
		selected, embedded, err := validateSelection(d, gateways, names)
		if err != nil {
			return nil, err
		}
		selectedIDs := make(map[string]bool, len(selected))
		for _, g := range selected {
			selectedIDs[g.ID] = true
		}
		plans, err := s.splitPlans(ctx, d, func(g store.Gateway) bool { return selectedIDs[g.ID] })
		if err != nil {
			return nil, err
		}
		if embedded {
			// The embedded profile owns only destinations no remote gateway
			// declares; destinations of unselected gateways are dropped.
			plans = append(plans, profilePlan{dests: uncovered, allowedIPs: uncovered})
		}
		if len(plans) == 0 && len(dests) == 0 && embedded {
			plans = append(plans, profilePlan{dests: []string{}, allowedIPs: []string{}})
		}
		if len(plans) == 0 {
			return nil, errNoSelectedGateway()
		}
		return plans, nil
	}

	var plans []profilePlan
	if s.selector != nil {
		autoPlans, err := s.splitPlans(ctx, d, func(g store.Gateway) bool { return g.AutoConnect })
		if err != nil {
			return nil, err
		}
		plans = autoPlans
	}
	// The embedded gateway is always eligible for the remainder no remote
	// gateway declares, and the auto_connect flag does not apply to it.
	if len(uncovered) > 0 {
		plans = append(plans, profilePlan{dests: uncovered, allowedIPs: uncovered})
	}
	if len(plans) == 0 {
		if len(dests) == 0 {
			return []profilePlan{{dests: []string{}, allowedIPs: []string{}}}, nil
		}
		return nil, errNoAutoGateway()
	}
	return plans, nil
}

// gatewayOption is one row of GET /sessions/gateways. It never includes a
// gateway the user's policy cannot reach.
type gatewayOption struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Region       string   `json:"region"`
	Status       string   `json:"status"`
	AutoConnect  bool     `json:"auto_connect"`
	Destinations []string `json:"destinations"`
	Covered      []string `json:"covered"`
}

// sessionGateways lists the gateways a client may use for its policy, plus the
// embedded remainder and the selection capability marker. It is authenticated
// with the same Bastio access token as POST /sessions.
func (s *Server) sessionGateways(w http.ResponseWriter, r *http.Request) {
	id, _, err := s.identity(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
		return
	}
	rules, err := s.rules(r.Context())
	if err != nil {
		log.Printf("api store_error: %v", err)
		writeErr(w, http.StatusInternalServerError, "store_error", "could not load policy")
		return
	}
	decision, err := policy.Aggregate(policy.Input{
		UserID: id.UserID, Groups: id.Groups, Device: s.device(id), Now: s.now(),
		Rules: rules, DefaultAction: s.cfg.Policy.DefaultAction,
	})
	if err != nil {
		log.Printf("api policy_error: %v", err)
		writeErr(w, http.StatusInternalServerError, "policy_error", "policy evaluation failed")
		return
	}
	if !decision.Allowed {
		writeErr(w, http.StatusForbidden, "forbidden", "no policy grants this user access")
		return
	}
	dests := policyDestinations(decision)
	var gateways []store.Gateway
	if s.gateways != nil {
		gateways, err = s.gateways.List(r.Context())
		if err != nil {
			log.Printf("api store_error: %v", err)
			writeErr(w, http.StatusInternalServerError, "store_error", "could not load gateways")
			return
		}
	}
	sortGatewaysByRegionName(gateways)
	options := make([]gatewayOption, 0, len(gateways)+1)
	for _, g := range gateways {
		covered := gatewayCovered(decision, g)
		if !decision.FullTunnel && len(covered) == 0 {
			continue
		}
		destsCopy := append([]string(nil), g.Destinations...)
		if destsCopy == nil {
			destsCopy = []string{}
		}
		options = append(options, gatewayOption{
			ID: g.ID, Name: g.Name, Region: g.Region, Status: g.Status,
			AutoConnect: g.AutoConnect, Destinations: destsCopy, Covered: covered,
		})
	}
	remainder := peer.SubtractCIDRs(dests, declaredCoverage(gateways))
	if remainder == nil {
		remainder = []string{}
	}
	options = append(options, gatewayOption{
		ID: "", Name: "embedded", Region: "", Status: "online",
		AutoConnect: false, Destinations: []string{}, Covered: remainder,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"gateways":  options,
		"selection": true,
	})
}

// sortGatewaysByRegionName keeps the API list deterministic regardless of the
// store implementation. The store already orders by region/name; tests use a
// map-backed fake, so apply the same order here.
func sortGatewaysByRegionName(gateways []store.Gateway) {
	sort.SliceStable(gateways, func(i, j int) bool {
		if gateways[i].Region != gateways[j].Region {
			return gateways[i].Region < gateways[j].Region
		}
		return gateways[i].Name < gateways[j].Name
	})
}
