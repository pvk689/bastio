package policy

import (
	"reflect"
	"strings"
	"testing"
)

func aggIn(rules ...Rule) Input {
	for i := range rules {
		rules[i].Enabled = true
		if rules[i].Subjects.Users == nil {
			rules[i].Subjects.Users = []string{"*"}
		}
		if rules[i].ID == "" {
			rules[i].ID = string(rune('a' + i))
		}
	}
	return Input{UserID: "u1", Rules: rules, DefaultAction: "deny"}
}

// a full-tunnel allow must not erase a higher-priority deny. The flat
// destination set cannot shrink for 0.0.0.0/0, so the deny has to survive as a
// separate entry the firewall renders as a drop in front of the accept.
func TestFullTunnelHonoursDeny(t *testing.T) {
	d, err := Aggregate(aggIn(
		Rule{Name: "all", Priority: 10, Effect: "allow", FullTunnel: true},
		Rule{Name: "no-hr", Priority: 100, Effect: "deny", Destinations: []string{"10.20.0.0/16"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || !d.FullTunnel {
		t.Fatalf("decision = %+v", d)
	}
	if len(d.Grants) != 1 || !reflect.DeepEqual(d.Grants[0].Destinations, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("grants = %+v", d.Grants)
	}
	if len(d.Denies) != 1 || !reflect.DeepEqual(d.Denies[0].Destinations, []string{"10.20.0.0/16"}) ||
		d.Denies[0].Priority != 100 {
		t.Fatalf("denies = %+v, want the 10.20.0.0/16 deny to survive full tunnel", d.Denies)
	}
}

// two rules must stay two grants. Merging them into flat sets would let
// 10.9.0.0/16 be reached on port 22 (rule "ssh" only grants 10.0.0.5).
func TestAggregateNoCrossProduct(t *testing.T) {
	d, err := Aggregate(aggIn(
		Rule{Name: "ssh", Priority: 10, Effect: "allow", Destinations: []string{"10.0.0.5/32"},
			Ports: []int{22}, Protocols: []string{"TCP"}},
		Rule{Name: "web", Priority: 10, Effect: "allow", Destinations: []string{"10.9.0.0/16"},
			Ports: []int{443}, Protocols: []string{"tcp"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Grants) != 2 {
		t.Fatalf("grants = %+v, want one per rule", d.Grants)
	}
	for _, g := range d.Grants {
		switch g.Destinations[0] {
		case "10.0.0.5/32":
			if !reflect.DeepEqual(g.Ports, []int{22}) || !reflect.DeepEqual(g.Protocols, []string{"tcp"}) {
				t.Fatalf("ssh grant = %+v", g)
			}
		case "10.9.0.0/16":
			if !reflect.DeepEqual(g.Ports, []int{443}) {
				t.Fatalf("web grant = %+v", g)
			}
		default:
			t.Fatalf("unexpected grant %+v", g)
		}
	}
}

func TestValidateRuleRejectsBadProtocolAndDNS(t *testing.T) {
	base := Rule{Name: "r", Effect: "allow", Enabled: true}
	for name, mut := range map[string]func(*Rule){
		"any protocol":  func(r *Rule) { r.Protocols = []string{"any"} },
		"injection":     func(r *Rule) { r.Protocols = []string{"tcp; drop"} },
		"dns newline":   func(r *Rule) { r.DNS = "10.0.0.53\nPostUp = reboot" },
		"dns hostname":  func(r *Rule) { r.DNS = "dns.example.com" },
		"dns empty one": func(r *Rule) { r.DNS = "10.0.0.53," },
	} {
		r := base
		mut(&r)
		if err := ValidateRule(r); err == nil {
			t.Errorf("%s: ValidateRule accepted %+v", name, r)
		}
	}
	good := base
	good.Protocols = []string{" TCP", "Udp "}
	good.DNS = "10.0.0.53, fd00::53"
	if err := ValidateRule(NormalizeRule(good)); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	n := NormalizeRule(good)
	if !reflect.DeepEqual(n.Protocols, []string{"tcp", "udp"}) || n.DNS != "10.0.0.53,fd00::53" {
		t.Fatalf("normalized = %+v", n)
	}
	// Evaluation must keep tolerating legacy stored rules: one odd protocol
	// must not fail every user's policy evaluation.
	legacy := base
	legacy.Protocols = []string{"any"}
	legacy.Subjects.Users = []string{"*"}
	if _, err := Aggregate(Input{UserID: "u1", Rules: []Rule{legacy}, DefaultAction: "deny"}); err != nil {
		t.Fatalf("legacy rule broke evaluation: %v", err)
	}
}

// at equal priority the deny wins, regardless of rule name or order.
func TestPriorityTieDenyWins(t *testing.T) {
	for _, order := range [][]string{{"allow", "deny"}, {"deny", "allow"}} {
		var rules []Rule
		for _, effect := range order {
			rules = append(rules, Rule{Name: effect, Priority: 50, Effect: effect,
				Destinations: []string{"10.0.0.0/8"}})
		}
		in := aggIn(rules...)
		in.Destination = "10.1.1.1"
		d, err := EvaluateFull(in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed {
			t.Fatalf("order %v: tie went to allow: %+v", order, d)
		}
		// The aggregate keeps the deny first on a tie so the firewall drops.
		agg, err := Aggregate(aggIn(rules...))
		if err != nil {
			t.Fatal(err)
		}
		if len(agg.Denies) != 1 || len(agg.Grants) != 1 {
			t.Fatalf("aggregate = %+v", agg)
		}
	}
}

// a deny that only lists ports is a narrowing, not a deny-all.
func TestPortOnlyDenyIsNotDenyAll(t *testing.T) {
	d, err := Aggregate(aggIn(
		Rule{Name: "all", Priority: 10, Effect: "allow", Destinations: []string{"10.0.0.0/8"}},
		Rule{Name: "no-ssh", Priority: 20, Effect: "deny", Ports: []int{22}, Protocols: []string{"tcp"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed {
		t.Fatalf("port-only deny vetoed the whole session: %+v", d)
	}
	if len(d.Denies) != 1 || !reflect.DeepEqual(d.Denies[0].Ports, []int{22}) ||
		!reflect.DeepEqual(d.Denies[0].Destinations, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("denies = %+v", d.Denies)
	}
	if !reflect.DeepEqual(d.Destinations, []string{"10.0.0.0/8"}) {
		t.Fatalf("port-only deny must not shrink routes: %v", d.Destinations)
	}
	// A true deny-all (nothing listed) still denies everything.
	all, err := Aggregate(aggIn(
		Rule{Name: "a", Priority: 10, Effect: "allow", Destinations: []string{"10.0.0.0/8"}},
		Rule{Name: "d", Priority: 20, Effect: "deny"},
	))
	if err != nil {
		t.Fatal(err)
	}
	if all.Allowed || len(all.Grants) != 0 {
		t.Fatalf("deny-all must clear grants: %+v", all)
	}
}

func TestGrantsOrderedByPriorityDescending(t *testing.T) {
	d, err := Aggregate(aggIn(
		Rule{Name: "low", Priority: 1, Effect: "allow", Destinations: []string{"10.1.0.0/16"}},
		Rule{Name: "high", Priority: 9, Effect: "allow", Destinations: []string{"10.2.0.0/16"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if d.Grants[0].Priority != 9 || d.Grants[1].Priority != 1 {
		t.Fatalf("grants not in descending priority: %+v", d.Grants)
	}
	if strings.Join(d.Destinations, ",") != "10.1.0.0/16,10.2.0.0/16" {
		t.Fatalf("flat destinations changed: %v", d.Destinations)
	}
}

// A full-tunnel rule that also lists destinations still grants every
// destination (subject to its own ports): the client routes 0.0.0.0/0 through
// the VPN and the gateway must forward it.
func TestFullTunnelGrantCoversEveryDestinationWithRulePorts(t *testing.T) {
	d, err := Aggregate(aggIn(
		Rule{Name: "full", Priority: 10, Effect: "allow", FullTunnel: true,
			Destinations: []string{"10.10.0.0/24"}, Ports: []int{44443}, Protocols: []string{"tcp"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Grants) != 1 || !reflect.DeepEqual(d.Grants[0].Destinations, []string{"0.0.0.0/0", "::/0"}) ||
		!reflect.DeepEqual(d.Grants[0].Ports, []int{44443}) {
		t.Fatalf("grants = %+v, want the default routes limited to the rule's ports", d.Grants)
	}
}
