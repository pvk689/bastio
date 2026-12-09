package policy

import (
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TimeWindow restricts a rule to a recurring daily interval. Start and End
// are "HH:MM" in 24-hour local time and End is inclusive. An End earlier than
// Start means the window crosses midnight. Days contains lowercase three
// letter day names ("mon" through "sun"); an empty list means every day.
type TimeWindow struct {
	Start string   `json:"start"`
	End   string   `json:"end"`
	Days  []string `json:"days"`
}

// Input is the full evaluation context. Now should be supplied in the local
// time used to evaluate time windows; its zero value is used as given. Device
// holds device posture values such as "os", "client_version" and "managed".
type Input struct {
	UserID        string
	Groups        []string
	Destination   string
	Port          int
	Protocol      string
	Device        map[string]string
	Now           time.Time
	Rules         []Rule
	DefaultAction string
}

// FullDecision is the policy result handed to the client and the firewall.
// Empty Ports/Protocols mean "any". Destinations holds split-tunnel CIDRs;
// when FullTunnel is set the client must use the default routes instead.
//
// Destinations/Ports/Protocols are the flat union used for display and for the
// client's routes. They MUST NOT drive firewall enforcement: merging several
// rules into three flat sets opens combinations no single rule grants (rule A
// 10.0.0.5:22 plus rule B 10.9.0.0/16:443 would open 10.9.x.x:22). The firewall
// is rendered from Grants and Denies instead, one entry per rule, evaluated
// highest priority first.
type FullDecision struct {
	Allowed      bool     `json:"allowed"`
	RuleID       string   `json:"rule_id"`
	Reason       string   `json:"reason"`
	Destinations []string `json:"destinations"`
	Ports        []int    `json:"ports"`
	Protocols    []string `json:"protocols"`
	DNS          string   `json:"dns"`
	FullTunnel   bool     `json:"full_tunnel"`
	Version      int      `json:"policy_version"`
	// Grants are the matching allow rules still in effect (one per rule) and
	// Denies the matching deny rules that do not deny everything. Both are
	// ordered by descending priority; with equal priority a deny comes first.
	Grants []Grant `json:"grants"`
	Denies []Grant `json:"denies"`
}

// Grant is the firewall view of one rule: traffic to Destinations (empty
// means any), restricted to Ports and Protocols (empty means any).
type Grant struct {
	RuleID       string   `json:"rule_id,omitempty"`
	Priority     int      `json:"priority"`
	Destinations []string `json:"destinations"`
	Ports        []int    `json:"ports,omitempty"`
	Protocols    []string `json:"protocols,omitempty"`
}

// allowedProtocols is the single allowlist shared by ValidateRule and the
// nftables renderer; a value outside it must never reach a ruleset.
var allowedProtocols = map[string]bool{
	"tcp": true, "udp": true, "icmp": true, "icmpv6": true,
	"igmp": true, "gre": true, "esp": true, "ah": true,
	"sctp": true, "dccp": true,
}

// ValidProtocol reports whether p (any case, surrounding space ignored) is a
// protocol name the firewall can enforce.
func ValidProtocol(p string) bool {
	return allowedProtocols[strings.ToLower(strings.TrimSpace(p))]
}

// NormalizeRule trims and lowercases the protocol names and trims the DNS
// list so stored rules have a single canonical spelling.
func NormalizeRule(rule Rule) Rule {
	if len(rule.Protocols) > 0 {
		protocols := make([]string, len(rule.Protocols))
		for i, p := range rule.Protocols {
			protocols[i] = strings.ToLower(strings.TrimSpace(p))
		}
		rule.Protocols = protocols
	}
	if rule.DNS != "" {
		parts := strings.Split(rule.DNS, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		rule.DNS = strings.Join(parts, ",")
	}
	return rule
}

// ValidateRuleStrict is what the admin API runs before storing a rule: it
// adds the checks that evaluation-time validation deliberately leaves out so
// an old stored rule cannot break every user's policy evaluation. Protocol
// names must be enforceable by the firewall and DNS must be a comma separated
// list of IP addresses (it is rendered into the client's wg.conf).
func ValidateRuleStrict(rule Rule) error {
	if err := validateRule(rule); err != nil {
		return err
	}
	// Device posture was dropped with the Keycloak migration: Google issues no
	// posture claims, so a rule that gates on posture could never match and
	// would silently deny traffic its author expected to allow. The evaluator
	// still honours stored posture rules for users whose device_posture row
	// predates the migration (validateRule above stays permissive).
	if len(rule.DevicePosture) > 0 {
		return fmt.Errorf("rule %s: device posture is not supported without an IdP that issues it", rule.ID)
	}
	for _, p := range rule.Protocols {
		if !ValidProtocol(p) {
			return fmt.Errorf("rule %s: invalid protocol %q", rule.ID, p)
		}
	}
	if strings.TrimSpace(rule.DNS) != "" {
		for _, part := range strings.Split(rule.DNS, ",") {
			part = strings.TrimSpace(part)
			if _, err := netip.ParseAddr(part); err != nil {
				return fmt.Errorf("rule %s: invalid dns entry %q: want comma separated IP addresses", rule.ID, part)
			}
		}
	}
	return nil
}

// ruleLess orders rules for evaluation: ascending priority, and for equal
// priority allow before deny, so the last (winning) rule of a tie is the deny.
func ruleLess(a, b Rule) bool {
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return a.Effect == "allow" && b.Effect == "deny"
}

var defaultRoutes = []string{"0.0.0.0/0", "::/0"}

// EvaluateFull evaluates rules for one connection (destination, port and
// protocol). Rules are considered in ascending priority; the last matching
// rule wins, so a higher-priority deny overrides a lower-priority allow.
func EvaluateFull(in Input) (FullDecision, error) {
	return evaluate(in, false)
}

// Aggregate evaluates rules for session establishment: subject, time window
// and device posture are checked, but Destination, Port and Protocol are
// ignored. Destinations from matching allow rules are unioned and matching
// higher-priority deny rules subtract their CIDRs. This yields the client's
// split-tunnel allowed_ips before a specific destination is known.
func Aggregate(in Input) (FullDecision, error) {
	return evaluate(in, true)
}

// ClientAllowedIPs returns the WireGuard AllowedIPs for a decision. A full
// tunnel decision always uses the IPv4 and IPv6 default routes; otherwise the
// decision's explicit destinations are returned (never nil).
func ClientAllowedIPs(d FullDecision) []string {
	if d.FullTunnel {
		return append([]string(nil), defaultRoutes...)
	}
	if len(d.Destinations) == 0 {
		return []string{}
	}
	return append([]string(nil), d.Destinations...)
}

// FirewallDestinations returns the destination set for server-side firewall
// enforcement. It follows the same rules as ClientAllowedIPs: default routes
// for a full tunnel, otherwise the explicit allowed destinations.
func FirewallDestinations(d FullDecision) []string {
	return ClientAllowedIPs(d)
}

// evaluate implements both evaluators. aggregate changes two things: the
// connection tuple is not matched, and a deny rule subtracts destinations
// instead of vetoing the whole decision.
func evaluate(in Input, aggregate bool) (FullDecision, error) {
	defaultAction := in.DefaultAction
	if defaultAction == "" {
		defaultAction = "deny"
	}
	if defaultAction != "allow" && defaultAction != "deny" {
		return FullDecision{}, fmt.Errorf("invalid default action %q", in.DefaultAction)
	}

	var ip net.IP
	if !aggregate {
		ip = net.ParseIP(in.Destination)
		if ip == nil {
			return FullDecision{}, fmt.Errorf("invalid destination IP %q", in.Destination)
		}
		if in.Port < 0 || in.Port > 65535 {
			return FullDecision{}, fmt.Errorf("invalid port %d", in.Port)
		}
	}

	ordered := make([]Rule, 0, len(in.Rules))
	for _, rule := range in.Rules {
		if !rule.Enabled {
			continue
		}
		if err := validateRule(rule); err != nil {
			return FullDecision{}, err
		}
		ordered = append(ordered, rule)
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ruleLess(ordered[i], ordered[j]) })

	state := newAggregateState()
	var winner, lastAllow, lastDeny *Rule
	catchAllDeny := false

	for i := range ordered {
		rule := &ordered[i]
		matched, err := ruleMatchesFull(*rule, ip, in.Port, in.Protocol, in, aggregate)
		if err != nil {
			return FullDecision{}, fmt.Errorf("rule %s: %w", rule.ID, err)
		}
		if !matched {
			continue
		}

		if rule.Effect == "allow" {
			if aggregate && catchAllDeny {
				// A later (higher priority) allow overrides a deny-all rule.
				state.clear()
				catchAllDeny = false
				lastDeny = nil
			}
			state.addAllow(*rule)
			lastAllow = rule
			if !aggregate {
				winner = rule
			}
			continue
		}

		if aggregate {
			if state.subtractDeny(*rule) {
				state.clear()
				catchAllDeny = true
				lastAllow = nil
				lastDeny = rule
			}
		} else {
			// A matching deny vetoes this connection; a later, higher
			// priority allow may still override it.
			state.clear()
			winner = rule
		}
	}

	decision := state.decision(defaultAction, policyVersion(in.Rules))
	if aggregate {
		switch {
		case catchAllDeny:
			decision.Allowed = false
			if lastDeny != nil {
				decision.RuleID = lastDeny.ID
				decision.Reason = "matched rule " + lastDeny.Name
			}
		case lastAllow != nil:
			decision.Allowed = true
			decision.RuleID = lastAllow.ID
			decision.Reason = "matched rule " + lastAllow.Name
		}
	} else if winner != nil {
		decision.Allowed = winner.Effect == "allow"
		decision.RuleID = winner.ID
		decision.Reason = "matched rule " + winner.Name
	}
	return decision, nil
}

// UserVersion is the version a client long-polls on (/policy/stream) and the
// session response reports. d.Version only hashes the rule rows, so a group
// membership change, which moves one user in or out of a rule without touching
// any rule, would never wake the stream. UserVersion folds the user's
// effective aggregate decision (what the firewall enforces) into the rule
// hash, so it changes whenever either changes.
func UserVersion(d FullDecision) int {
	hash := fnv.New32a()
	write := func(parts ...string) {
		for _, part := range parts {
			_, _ = hash.Write([]byte(part))
			_, _ = hash.Write([]byte{0})
		}
	}
	write(strconv.Itoa(d.Version), strconv.FormatBool(d.Allowed), strconv.FormatBool(d.FullTunnel), d.DNS,
		strings.Join(d.Destinations, ","), intsToCSV(d.Ports), strings.Join(d.Protocols, ","))
	for _, list := range [][]Grant{d.Grants, d.Denies} {
		write("--")
		for _, g := range list {
			write(g.RuleID, strconv.Itoa(g.Priority), strings.Join(g.Destinations, ","),
				intsToCSV(g.Ports), strings.Join(g.Protocols, ","))
		}
	}
	return int(hash.Sum32())
}

// ValidateRule checks a rule before it is persisted. The evaluators call the
// same checks at evaluation time, so malformed rules can never be stored via
// the admin API and then break evaluations for every user.
func ValidateRule(rule Rule) error {
	return ValidateRuleStrict(rule)
}

func validateRule(rule Rule) error {
	switch rule.Effect {
	case "allow", "deny":
	default:
		return fmt.Errorf("rule %s: invalid effect %q", rule.ID, rule.Effect)
	}
	for _, cidr := range rule.Destinations {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("rule %s: invalid destination CIDR %q: %w", rule.ID, cidr, err)
		}
	}
	for _, port := range rule.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("rule %s: invalid port %d", rule.ID, port)
		}
	}
	if rule.TimeWindow != nil {
		if err := validateTimeWindow(*rule.TimeWindow); err != nil {
			return fmt.Errorf("rule %s: %w", rule.ID, err)
		}
	}
	for key, want := range rule.DevicePosture {
		if key == "min_client_version" {
			if _, err := parseVersion(want); err != nil {
				return fmt.Errorf("rule %s: invalid min_client_version %q: %w", rule.ID, want, err)
			}
		}
	}
	return nil
}

func ruleMatchesFull(rule Rule, ip net.IP, port int, protocol string, in Input, aggregate bool) (bool, error) {
	if !subjectMatches(rule.Subjects, in.UserID, in.Groups) {
		return false, nil
	}

	if !aggregate {
		if len(rule.Destinations) > 0 {
			matched := false
			for _, cidr := range rule.Destinations {
				_, network, err := net.ParseCIDR(cidr)
				if err != nil {
					return false, fmt.Errorf("invalid destination CIDR %q: %w", cidr, err)
				}
				if network.Contains(ip) {
					matched = true
					break
				}
			}
			if !matched {
				return false, nil
			}
		}
		if len(rule.Ports) > 0 {
			matched := false
			for _, p := range rule.Ports {
				if p == port {
					matched = true
					break
				}
			}
			if !matched {
				return false, nil
			}
		}
		if len(rule.Protocols) > 0 {
			matched := false
			for _, p := range rule.Protocols {
				if strings.EqualFold(p, protocol) {
					matched = true
					break
				}
			}
			if !matched {
				return false, nil
			}
		}
	}

	if rule.TimeWindow != nil {
		ok, err := timeWindowMatches(*rule.TimeWindow, in.Now)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	if len(rule.DevicePosture) > 0 && !devicePostureMatches(rule.DevicePosture, in.Device) {
		return false, nil
	}
	return true, nil
}

var weekdayNames = [...]string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

func parseClock(s string) (int, error) {
	if len(s) != 5 || s[2] != ':' {
		return 0, fmt.Errorf("time %q must be HH:MM", s)
	}
	for _, i := range []int{0, 1, 3, 4} {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("time %q must be HH:MM", s)
		}
	}
	hour, err := strconv.Atoi(s[:2])
	if err != nil {
		return 0, fmt.Errorf("time %q must be HH:MM: %w", s, err)
	}
	minute, err := strconv.Atoi(s[3:])
	if err != nil {
		return 0, fmt.Errorf("time %q must be HH:MM: %w", s, err)
	}
	if hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, fmt.Errorf("time %q is out of range", s)
	}
	return hour*60 + minute, nil
}

func validateTimeWindow(tw TimeWindow) error {
	if _, err := parseClock(tw.Start); err != nil {
		return fmt.Errorf("invalid time window start: %w", err)
	}
	if _, err := parseClock(tw.End); err != nil {
		return fmt.Errorf("invalid time window end: %w", err)
	}
	for _, day := range tw.Days {
		valid := false
		for _, name := range weekdayNames {
			if day == name {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("invalid time window day %q: want lowercase mon, tue, wed, thu, fri, sat or sun", day)
		}
	}
	return nil
}

func timeWindowMatches(tw TimeWindow, now time.Time) (bool, error) {
	start, err := parseClock(tw.Start)
	if err != nil {
		return false, fmt.Errorf("invalid time window start: %w", err)
	}
	end, err := parseClock(tw.End)
	if err != nil {
		return false, fmt.Errorf("invalid time window end: %w", err)
	}
	if len(tw.Days) > 0 {
		today := strings.ToLower(now.Weekday().String()[:3])
		found := false
		for _, day := range tw.Days {
			if day == today {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	current := now.Hour()*60 + now.Minute()
	if start <= end {
		return current >= start && current <= end, nil
	}
	// Window crosses midnight.
	return current >= start || current <= end, nil
}

func devicePostureMatches(posture, device map[string]string) bool {
	for key, want := range posture {
		switch key {
		case "min_client_version":
			got, ok := device["client_version"]
			if !ok {
				return false
			}
			required, err := parseVersion(want)
			if err != nil {
				return false
			}
			actual, err := parseVersion(got)
			if err != nil {
				return false
			}
			if compareVersions(actual, required) < 0 {
				return false
			}
		case "managed":
			if !isTrue(want) || !isTrue(device[key]) {
				return false
			}
		default:
			if got, ok := device[key]; !ok || got != want {
				return false
			}
		}
	}
	return true
}

func isTrue(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "true")
}

// parseVersion accepts dot-separated non-negative numeric components, with
// optional pre-release/build suffixes which are ignored for the comparison.
func parseVersion(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty version")
	}
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return nil, fmt.Errorf("invalid version %q", s)
	}
	parts := strings.Split(s, ".")
	version := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid version component %q", part)
		}
		version[i] = n
	}
	return version, nil
}

func compareVersions(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// cidrSet stores canonical CIDR strings so duplicates collapse deterministically.
type cidrSet struct {
	networks map[string]*net.IPNet
}

func newCIDRSet() *cidrSet {
	return &cidrSet{networks: make(map[string]*net.IPNet)}
}

func (s *cidrSet) add(cidr string) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return // validated before matching
	}
	s.networks[network.String()] = network
}

func (s *cidrSet) clear() {
	s.networks = make(map[string]*net.IPNet)
}

// removeOverlapping subtracts a deny CIDR conservatively: any allowed CIDR
// that overlaps it is removed in full.
func (s *cidrSet) removeOverlapping(cidr string) {
	_, deny, err := net.ParseCIDR(cidr)
	if err != nil {
		return
	}
	for key, allowed := range s.networks {
		if allowed.Contains(deny.IP) || deny.Contains(allowed.IP) {
			delete(s.networks, key)
		}
	}
}

func (s *cidrSet) sorted() []string {
	out := make([]string, 0, len(s.networks))
	for cidr := range s.networks {
		out = append(out, cidr)
	}
	sort.Strings(out)
	return out
}

// aggregateState accumulates the effective result as rules are visited in
// priority order. A deny clears the state for a single connection, while for
// Aggregate it only subtracts destinations.
type aggregateState struct {
	dests        *cidrSet
	ports        map[int]struct{}
	portsAny     bool
	protocols    map[string]struct{}
	protocolsAny bool
	dns          string
	fullTunnel   bool
	grants       []Grant
	denies       []Grant
}

func newAggregateState() *aggregateState {
	return &aggregateState{
		dests:     newCIDRSet(),
		ports:     make(map[int]struct{}),
		protocols: make(map[string]struct{}),
	}
}

func (s *aggregateState) clear() {
	s.dests.clear()
	s.ports = make(map[int]struct{})
	s.portsAny = false
	s.protocols = make(map[string]struct{})
	s.protocolsAny = false
	s.dns = ""
	s.fullTunnel = false
	s.grants = nil
	s.denies = nil
}

// ruleGrant converts a rule into its firewall grant. An empty destination
// list means "any destination" and becomes both default routes.
func ruleGrant(rule Rule) Grant {
	g := Grant{RuleID: rule.ID, Priority: rule.Priority}
	// A full-tunnel allow routes everything through the VPN, so its grant covers
	// every destination (its own ports/protocols still apply); the destinations
	// it lists only describe the networks the operator had in mind.
	if len(rule.Destinations) == 0 || (rule.FullTunnel && rule.Effect == "allow") {
		g.Destinations = append([]string(nil), defaultRoutes...)
	} else {
		for _, cidr := range rule.Destinations {
			if _, n, err := net.ParseCIDR(cidr); err == nil {
				g.Destinations = append(g.Destinations, n.String())
			}
		}
	}
	g.Ports = append([]int(nil), rule.Ports...)
	for _, p := range rule.Protocols {
		g.Protocols = append(g.Protocols, strings.ToLower(strings.TrimSpace(p)))
	}
	return g
}

func (s *aggregateState) addAllow(rule Rule) {
	s.grants = append(s.grants, ruleGrant(rule))
	if len(rule.Destinations) == 0 {
		s.dests.add(defaultRoutes[0])
		s.dests.add(defaultRoutes[1])
	} else {
		for _, cidr := range rule.Destinations {
			s.dests.add(cidr)
		}
	}
	if len(rule.Ports) == 0 {
		s.portsAny = true
	} else {
		for _, port := range rule.Ports {
			s.ports[port] = struct{}{}
		}
	}
	if len(rule.Protocols) == 0 {
		s.protocolsAny = true
	} else {
		for _, protocol := range rule.Protocols {
			s.protocols[strings.ToLower(protocol)] = struct{}{}
		}
	}
	if s.dns == "" {
		s.dns = rule.DNS
	}
	if rule.FullTunnel {
		s.fullTunnel = true
	}
}

// subtractDeny records a deny rule and reports whether it denies everything.
// Only a deny with no destinations, ports and protocols is a deny-all; a deny
// that merely lists ports or protocols narrows traffic and never vetoes the
// whole session. Every other deny becomes a firewall drop entry, which keeps
// working for full tunnel where the flat destination set cannot shrink. A deny
// without port/protocol limits also conservatively shrinks the flat
// destination set used for client routes.
func (s *aggregateState) subtractDeny(rule Rule) bool {
	if len(rule.Destinations) == 0 && len(rule.Ports) == 0 && len(rule.Protocols) == 0 {
		return true
	}
	s.denies = append(s.denies, ruleGrant(rule))
	if len(rule.Ports) == 0 && len(rule.Protocols) == 0 {
		for _, cidr := range rule.Destinations {
			s.dests.removeOverlapping(cidr)
		}
	}
	return false
}

func (s *aggregateState) decision(defaultAction string, version int) FullDecision {
	d := FullDecision{
		Allowed:      defaultAction == "allow",
		Reason:       "default " + defaultAction,
		Destinations: s.dests.sorted(),
		Ports:        sortedInts(s.ports),
		Protocols:    sortedStrings(s.protocols),
		DNS:          s.dns,
		FullTunnel:   s.fullTunnel,
		Version:      version,
	}
	if s.portsAny {
		d.Ports = []int{}
	}
	if s.protocolsAny {
		d.Protocols = []string{}
	}
	d.Grants = orderGrants(s.grants)
	d.Denies = orderGrants(s.denies)
	return d
}

// orderGrants returns a copy ordered by descending priority; the stable sort
// keeps rule evaluation order for ties (see ruleLess), reversed so the entry
// that wins a tie comes first.
func orderGrants(in []Grant) []Grant {
	out := make([]Grant, len(in))
	for i := range in {
		out[len(in)-1-i] = in[i]
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority > out[j].Priority })
	return out
}

func sortedInts(set map[int]struct{}) []int {
	out := make([]int, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func sortedStrings(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// policyVersion hashes the whole rule set so callers can detect any change.
// Rules are represented by sorted strings, making the value independent of
// input order.
func policyVersion(rules []Rule) int {
	parts := make([]string, 0, len(rules))
	for _, rule := range rules {
		window := ""
		if rule.TimeWindow != nil {
			window = rule.TimeWindow.Start + "/" + rule.TimeWindow.End + "/" + strings.Join(rule.TimeWindow.Days, ",")
		}
		posture := make([]string, 0, len(rule.DevicePosture))
		for key, value := range rule.DevicePosture {
			posture = append(posture, key+"="+value)
		}
		sort.Strings(posture)
		users := append([]string(nil), rule.Subjects.Users...)
		groups := append([]string(nil), rule.Subjects.Groups...)
		sort.Strings(users)
		sort.Strings(groups)
		parts = append(parts, fmt.Sprintf("%q|%d|%q|%t|%q|%q|%q|%q|%q|%q|%q|%q|%t",
			rule.ID, rule.Priority, rule.Effect, rule.Enabled,
			strings.Join(users, ","), strings.Join(groups, ","),
			strings.Join(rule.Destinations, ","), intsToCSV(rule.Ports),
			strings.Join(rule.Protocols, ","), window,
			strings.Join(posture, ","), rule.DNS, rule.FullTunnel))
	}
	sort.Strings(parts)
	hash := fnv.New32a()
	for _, part := range parts {
		_, _ = hash.Write([]byte(part))
		_, _ = hash.Write([]byte{0})
	}
	return int(hash.Sum32())
}

func intsToCSV(values []int) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.Itoa(value)
	}
	return strings.Join(parts, ",")
}
