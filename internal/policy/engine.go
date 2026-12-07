// Package policy holds the rule model and its evaluators. Evaluate is the
// small single-destination evaluator; EvaluateFull and Aggregate provide the
// richer evaluation used when a session is established.
package policy

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Subjects lists the users and groups a rule applies to.
type Subjects struct {
	Users  []string `json:"users"`
	Groups []string `json:"groups"`
}

// Rule is one allow/deny entry. Empty destination/port/protocol lists mean "any".
// TimeWindow and DevicePosture are optional constraints: nil/empty means the
// rule is not restricted by time or device state.
type Rule struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Priority      int               `json:"priority"`
	Effect        string            `json:"effect"`
	Subjects      Subjects          `json:"subjects"`
	Destinations  []string          `json:"destinations"`
	Ports         []int             `json:"ports"`
	Protocols     []string          `json:"protocols"`
	Enabled       bool              `json:"enabled"`
	TimeWindow    *TimeWindow       `json:"time_window"`
	DevicePosture map[string]string `json:"device_posture"`
	DNS           string            `json:"dns"`
	FullTunnel    bool              `json:"full_tunnel"`
}

// Decision is the result of Evaluate for one user/destination pair.
type Decision struct {
	Allowed bool
	RuleID  string
	Reason  string
}

// Evaluate walks rules from lowest to highest priority; the last matching rule
// wins, so a higher priority rule can override a broader lower priority allow.
// With no match it returns the configured default (deny by design).
func Evaluate(userID string, groupIDs []string, rules []Rule, dest string, port int, protocol string, defaultAction string) (Decision, error) {
	ip := net.ParseIP(dest)
	if ip == nil {
		return Decision{}, fmt.Errorf("invalid destination IP %q", dest)
	}
	if defaultAction != "allow" && defaultAction != "deny" {
		return Decision{}, fmt.Errorf("invalid default action %q", defaultAction)
	}

	ordered := make([]Rule, len(rules))
	copy(ordered, rules)
	sort.SliceStable(ordered, func(i, j int) bool { return ruleLess(ordered[i], ordered[j]) })

	decision := Decision{
		Allowed: defaultAction == "allow",
		Reason:  "default " + defaultAction,
	}
	for _, rule := range ordered {
		if !rule.Enabled {
			continue
		}
		if rule.Effect != "allow" && rule.Effect != "deny" {
			return Decision{}, fmt.Errorf("rule %s: invalid effect %q", rule.ID, rule.Effect)
		}
		match, err := ruleMatches(rule, userID, groupIDs, ip, port, protocol)
		if err != nil {
			return Decision{}, fmt.Errorf("rule %s: %w", rule.ID, err)
		}
		if match {
			decision = Decision{
				Allowed: rule.Effect == "allow",
				RuleID:  rule.ID,
				Reason:  "matched rule " + rule.Name,
			}
		}
	}
	return decision, nil
}

func ruleMatches(rule Rule, userID string, groupIDs []string, ip net.IP, port int, protocol string) (bool, error) {
	if !subjectMatches(rule.Subjects, userID, groupIDs) {
		return false, nil
	}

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
	return true, nil
}

func subjectMatches(s Subjects, userID string, groupIDs []string) bool {
	for _, u := range s.Users {
		if u == userID || u == "*" {
			return true
		}
	}
	groupSet := make(map[string]struct{}, len(groupIDs))
	for _, g := range groupIDs {
		groupSet[g] = struct{}{}
	}
	for _, g := range s.Groups {
		if g == "*" {
			return true
		}
		if _, ok := groupSet[g]; ok {
			return true
		}
	}
	return false
}

// ParsePorts is a helper for the admin CLI (e.g. "80,443,8000-8080").
func ParsePorts(s string) ([]int, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if bounds := strings.SplitN(part, "-", 2); len(bounds) == 2 {
			lo, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", part, err)
			}
			hi, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", part, err)
			}
			if lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				out = append(out, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		out = append(out, p)
	}
	return out, nil
}
