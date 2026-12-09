package policy

import (
	"reflect"
	"testing"
	"time"
)

// testNow is Monday 2026-11-30 12:00 UTC.
func testNow() time.Time {
	return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
}

func TestEvaluateFullGroupCIDRPortProtocolAndDenyOverride(t *testing.T) {
	rules := []Rule{
		{ID: "allow-app", Name: "app", Priority: 10, Effect: "allow", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.10.0.0/16"}, Ports: []int{443}, Protocols: []string{"tcp"}},
		{ID: "deny-prod", Name: "block-prod", Priority: 20, Effect: "deny", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.10.99.0/24"}},
	}
	base := Input{
		UserID: "u1", Groups: []string{"engineering"}, Port: 443, Protocol: "TCP",
		Now: testNow(), Rules: rules, DefaultAction: "deny",
	}

	t.Run("allow", func(t *testing.T) {
		in := base
		in.Destination = "10.10.1.10"
		d, err := EvaluateFull(in)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Allowed || d.RuleID != "allow-app" {
			t.Fatalf("got %+v; want allow by allow-app", d)
		}
		if want := []string{"10.10.0.0/16"}; !reflect.DeepEqual(d.Destinations, want) {
			t.Fatalf("destinations = %v, want %v", d.Destinations, want)
		}
		if want := []int{443}; !reflect.DeepEqual(d.Ports, want) {
			t.Fatalf("ports = %v, want %v", d.Ports, want)
		}
		if want := []string{"tcp"}; !reflect.DeepEqual(d.Protocols, want) {
			t.Fatalf("protocols = %v, want %v", d.Protocols, want)
		}
	})

	t.Run("higher-priority-deny-overrides", func(t *testing.T) {
		in := base
		in.Destination = "10.10.99.10"
		d, err := EvaluateFull(in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed || d.RuleID != "deny-prod" {
			t.Fatalf("got %+v; want deny by deny-prod", d)
		}
		if len(d.Destinations) != 0 || len(d.Ports) != 0 || len(d.Protocols) != 0 {
			t.Fatalf("denied decision must not carry grants: %+v", d)
		}
	})

	t.Run("protocol-mismatch", func(t *testing.T) {
		in := base
		in.Destination = "10.10.1.10"
		in.Protocol = "udp"
		d, err := EvaluateFull(in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed || d.RuleID != "" {
			t.Fatalf("got %+v; want default deny", d)
		}
	})

	t.Run("group-mismatch", func(t *testing.T) {
		in := base
		in.Destination = "10.10.1.10"
		in.Groups = []string{"sales"}
		d, err := EvaluateFull(in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed || d.RuleID != "" {
			t.Fatalf("got %+v; want default deny", d)
		}
	})
}

func TestEvaluateFullTimeWindow(t *testing.T) {
	rule := Rule{
		ID: "hours", Name: "work hours", Priority: 10, Effect: "allow", Enabled: true,
		Subjects:     Subjects{Users: []string{"*"}},
		Destinations: []string{"10.0.0.0/8"},
		TimeWindow:   &TimeWindow{Start: "09:00", End: "17:00", Days: []string{"mon", "tue"}},
	}
	in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Rules: []Rule{rule}, DefaultAction: "deny"}

	cases := []struct {
		name    string
		now     time.Time
		allowed bool
	}{
		{"inside", time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC), true},
		{"at-end", time.Date(2026, 11, 30, 17, 0, 0, 0, time.UTC), true},
		{"after-end", time.Date(2026, 11, 30, 18, 0, 0, 0, time.UTC), false},
		{"before-start", time.Date(2026, 11, 30, 8, 30, 0, 0, time.UTC), false},
		{"included-day", time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), true},  // Tuesday
		{"excluded-day", time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), false}, // Wednesday
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			c := in
			c.Now = tt.now
			d, err := EvaluateFull(c)
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed != tt.allowed {
				t.Fatalf("allowed = %v, want %v (now=%v)", d.Allowed, tt.allowed, tt.now)
			}
		})
	}

	t.Run("crosses-midnight", func(t *testing.T) {
		cross := rule
		cross.ID = "night"
		cross.TimeWindow = &TimeWindow{Start: "22:00", End: "06:00"} // empty Days = every day
		c := in
		c.Rules = []Rule{cross}
		for _, tc := range []struct {
			hour    int
			allowed bool
		}{{23, true}, {5, true}, {12, false}, {21, false}} {
			c.Now = time.Date(2026, 11, 30, tc.hour, 30, 0, 0, time.UTC)
			d, err := EvaluateFull(c)
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed != tc.allowed {
				t.Fatalf("hour %d: allowed = %v, want %v", tc.hour, d.Allowed, tc.allowed)
			}
		}
	})
}

func TestEvaluateFullDevicePosture(t *testing.T) {
	base := Rule{
		ID: "posture", Name: "posture", Priority: 10, Effect: "allow", Enabled: true,
		Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"10.0.0.0/8"},
	}

	t.Run("min-client-version", func(t *testing.T) {
		rule := base
		rule.DevicePosture = map[string]string{"min_client_version": "0.2.0"}
		for _, tc := range []struct {
			name    string
			device  map[string]string
			allowed bool
		}{
			{"newer", map[string]string{"client_version": "0.2.1"}, true},
			{"equal", map[string]string{"client_version": "0.2.0"}, true},
			{"older", map[string]string{"client_version": "0.1.9"}, false},
			{"missing", map[string]string{}, false},
			{"malformed", map[string]string{"client_version": "not-a-version"}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Now: testNow(),
					Device: tc.device, Rules: []Rule{rule}, DefaultAction: "deny"}
				d, err := EvaluateFull(in)
				if err != nil {
					t.Fatal(err)
				}
				if d.Allowed != tc.allowed {
					t.Fatalf("allowed = %v, want %v", d.Allowed, tc.allowed)
				}
			})
		}
	})

	t.Run("managed", func(t *testing.T) {
		rule := base
		rule.DevicePosture = map[string]string{"managed": "true"}
		for _, tc := range []struct {
			name    string
			device  map[string]string
			allowed bool
		}{
			{"true", map[string]string{"managed": "true"}, true},
			{"false", map[string]string{"managed": "false"}, false},
			{"missing", map[string]string{}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Now: testNow(),
					Device: tc.device, Rules: []Rule{rule}, DefaultAction: "deny"}
				d, err := EvaluateFull(in)
				if err != nil {
					t.Fatal(err)
				}
				if d.Allowed != tc.allowed {
					t.Fatalf("allowed = %v, want %v", d.Allowed, tc.allowed)
				}
			})
		}
	})

	t.Run("plain-key", func(t *testing.T) {
		rule := base
		rule.DevicePosture = map[string]string{"os": "linux"}
		in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Now: testNow(),
			Device: map[string]string{"os": "linux", "client_version": "9.9.9"},
			Rules:  []Rule{rule}, DefaultAction: "deny"}
		d, err := EvaluateFull(in)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Allowed {
			t.Fatalf("expected allow for matching os, got %+v", d)
		}
	})
}

func TestEvaluateFullTunnelClientAllowedIPs(t *testing.T) {
	rules := []Rule{
		{ID: "full", Name: "full tunnel", Priority: 10, Effect: "allow", Enabled: true,
			Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"10.0.0.0/8"},
			DNS: "1.1.1.1", FullTunnel: true},
	}
	in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Now: testNow(),
		Rules: rules, DefaultAction: "deny"}

	d, err := EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || !d.FullTunnel || d.DNS != "1.1.1.1" {
		t.Fatalf("got %+v; want allowed full tunnel with DNS", d)
	}
	wantRoutes := []string{"0.0.0.0/0", "::/0"}
	if got := ClientAllowedIPs(d); !reflect.DeepEqual(got, wantRoutes) {
		t.Fatalf("ClientAllowedIPs = %v, want %v", got, wantRoutes)
	}
	if got := FirewallDestinations(d); !reflect.DeepEqual(got, wantRoutes) {
		t.Fatalf("FirewallDestinations = %v, want %v", got, wantRoutes)
	}
	if want := []string{"10.0.0.0/8"}; !reflect.DeepEqual(d.Destinations, want) {
		t.Fatalf("decision destinations = %v, want %v", d.Destinations, want)
	}

	// Without full tunnel the explicit destinations are used, and the
	// result is a copy rather than an alias of the decision.
	rules[0].FullTunnel = false
	in.Rules = rules
	d, err = EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}
	got := ClientAllowedIPs(d)
	if !reflect.DeepEqual(got, []string{"10.0.0.0/8"}) {
		t.Fatalf("ClientAllowedIPs = %v, want explicit destinations", got)
	}
	got[0] = "changed"
	if d.Destinations[0] != "10.0.0.0/8" {
		t.Fatal("ClientAllowedIPs must not alias the decision")
	}
}

func TestVersionStableAndSensitiveToChanges(t *testing.T) {
	rules := []Rule{
		{ID: "a", Name: "a", Priority: 10, Effect: "allow", Enabled: true,
			Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"10.0.0.0/8"}},
		{ID: "b", Name: "b", Priority: 20, Effect: "deny", Enabled: true,
			Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"10.1.0.0/16"}},
	}
	in := Input{Destination: "10.2.3.4", Port: 443, Protocol: "tcp", Now: testNow(), DefaultAction: "deny"}

	in.Rules = rules
	first, err := EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Rules = []Rule{rules[1], rules[0]} // order must not matter
	second, err := EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}
	if first.Version != second.Version {
		t.Fatalf("version changed with rule order: %d vs %d", first.Version, second.Version)
	}

	in.Rules = rules
	agg, err := Aggregate(in)
	if err != nil {
		t.Fatal(err)
	}
	if agg.Version != first.Version {
		t.Fatalf("aggregate version %d != full version %d", agg.Version, first.Version)
	}

	changed := append([]Rule(nil), rules...)
	changed[1].Priority = 99
	in.Rules = changed
	third, err := EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}
	if third.Version == first.Version {
		t.Fatalf("version did not change after rule change: %d", third.Version)
	}
}

func TestVersionChangesWithSubjects(t *testing.T) {
	rules := []Rule{{
		ID: "r", Effect: "allow", Enabled: true,
		Subjects:     Subjects{Users: []string{"u1", "u2"}, Groups: []string{"eng"}},
		Destinations: []string{"10.0.0.0/8"},
	}}
	in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Now: testNow(),
		Rules: rules, DefaultAction: "deny"}
	first, err := EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}

	// Reordering subjects must not change the version.
	reordered := append([]Rule(nil), rules...)
	reordered[0].Subjects.Users = []string{"u2", "u1"}
	in.Rules = reordered
	same, err := EvaluateFull(in)
	if err != nil {
		t.Fatal(err)
	}
	if same.Version != first.Version {
		t.Fatalf("subject order changed version: %d vs %d", first.Version, same.Version)
	}

	for name, change := range map[string]func(*Rule){
		"users":  func(r *Rule) { r.Subjects.Users = []string{"u1", "u3"} },
		"groups": func(r *Rule) { r.Subjects.Groups = []string{"sales"} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := append([]Rule(nil), rules...)
			change(&changed[0])
			in.Rules = changed
			d, err := EvaluateFull(in)
			if err != nil {
				t.Fatal(err)
			}
			if d.Version == first.Version {
				t.Fatalf("version did not change after subject change: %d", d.Version)
			}
		})
	}
}

func TestValidateRule(t *testing.T) {
	valid := Rule{Name: "ok", Effect: "allow", Enabled: true,
		Destinations: []string{"10.0.0.0/8"}, Ports: []int{443},
		TimeWindow: &TimeWindow{Start: "09:00", End: "17:00"}}
	if err := ValidateRule(valid); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Rule){
		"effect":  func(r *Rule) { r.Effect = "maybe" },
		"cidr":    func(r *Rule) { r.Destinations = []string{"not-a-cidr"} },
		"port":    func(r *Rule) { r.Ports = []int{70000} },
		"time":    func(r *Rule) { r.TimeWindow = &TimeWindow{Start: "25:00", End: "17:00"} },
		"day":     func(r *Rule) { r.TimeWindow = &TimeWindow{Start: "09:00", End: "17:00", Days: []string{"Monday"}} },
		"posture": func(r *Rule) { r.DevicePosture = map[string]string{"managed": "true"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			mutate(&r)
			if err := ValidateRule(r); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestEvaluateFullInvalidValues(t *testing.T) {
	in := Input{Destination: "10.1.2.3", Port: 443, Protocol: "tcp", Now: testNow(), DefaultAction: "deny"}

	badCIDR := in
	badCIDR.Rules = []Rule{{ID: "bad-cidr", Effect: "allow", Enabled: true,
		Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"not-a-cidr"}}}
	if _, err := EvaluateFull(badCIDR); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}

	badTime := in
	badTime.Rules = []Rule{{ID: "bad-time", Effect: "allow", Enabled: true,
		Subjects: Subjects{Users: []string{"*"}}, TimeWindow: &TimeWindow{Start: "25:00", End: "26:00"}}}
	if _, err := EvaluateFull(badTime); err == nil {
		t.Fatal("expected error for bad time format")
	}

	badDay := in
	badDay.Rules = []Rule{{ID: "bad-day", Effect: "allow", Enabled: true,
		Subjects: Subjects{Users: []string{"*"}}, TimeWindow: &TimeWindow{Start: "09:00", End: "17:00", Days: []string{"Monday"}}}}
	if _, err := EvaluateFull(badDay); err == nil {
		t.Fatal("expected error for invalid day name")
	}

	badDest := in
	badDest.Destination = "not-an-ip"
	if _, err := EvaluateFull(badDest); err == nil {
		t.Fatal("expected error for invalid destination IP")
	}

	// Stored posture rules still go through the evaluation-time validator
	// (which stays permissive) but the invalid value itself still fails.
	badPosture := in
	badPosture.Rules = []Rule{{ID: "bad-posture", Effect: "allow", Enabled: true,
		Subjects: Subjects{Users: []string{"*"}}, DevicePosture: map[string]string{"min_client_version": "nope"}}}
	if _, err := EvaluateFull(badPosture); err == nil {
		t.Fatal("expected error for invalid min_client_version")
	}
}

func TestAggregateUnionsAndSubtractsDestinations(t *testing.T) {
	rules := []Rule{
		{ID: "allow-vnets", Name: "vnets", Priority: 10, Effect: "allow", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.10.0.0/16", "10.20.0.0/16"},
			Ports:        []int{443}, Protocols: []string{"tcp"}, DNS: "10.0.0.53"},
		{ID: "allow-dev", Name: "dev", Priority: 15, Effect: "allow", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.30.0.0/16"}},
		{ID: "deny-prod", Name: "prod", Priority: 20, Effect: "deny", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.10.99.0/24"}},
	}
	in := Input{
		UserID: "u1", Groups: []string{"engineering"},
		Destination: "not-an-ip-and-ignored", Port: 22, Protocol: "udp", Now: testNow(),
		Rules: rules, DefaultAction: "deny",
	}

	d, err := Aggregate(in)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.RuleID != "allow-dev" {
		t.Fatalf("got %+v; want allowed with last allow as winner", d)
	}
	want := []string{"10.20.0.0/16", "10.30.0.0/16"}
	if !reflect.DeepEqual(d.Destinations, want) {
		t.Fatalf("destinations = %v, want %v (denied CIDR must be subtracted)", d.Destinations, want)
	}
	if d.DNS != "10.0.0.53" {
		t.Fatalf("dns = %q, want 10.0.0.53", d.DNS)
	}
	if len(d.Ports) != 0 || len(d.Protocols) != 0 {
		t.Fatalf("empty ports/protocols mean any, got %v / %v", d.Ports, d.Protocols)
	}

	// Subject, time window and device posture still apply in aggregate mode.
	t.Run("constraints", func(t *testing.T) {
		constrained := []Rule{{
			ID: "limited", Effect: "allow", Enabled: true,
			Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"10.40.0.0/16"},
			TimeWindow:    &TimeWindow{Start: "09:00", End: "17:00"},
			DevicePosture: map[string]string{"managed": "true"},
		}}
		c := in
		c.Rules = constrained
		c.Device = map[string]string{"managed": "false"}
		denied, err := Aggregate(c)
		if err != nil {
			t.Fatal(err)
		}
		if denied.Allowed || len(denied.Destinations) != 0 {
			t.Fatalf("posture mismatch must deny: %+v", denied)
		}

		c.Device = map[string]string{"managed": "true"}
		c.Now = time.Date(2026, 11, 30, 20, 0, 0, 0, time.UTC)
		outside, err := Aggregate(c)
		if err != nil {
			t.Fatal(err)
		}
		if outside.Allowed {
			t.Fatalf("time window mismatch must deny: %+v", outside)
		}

		c.Now = testNow()
		allowed, err := Aggregate(c)
		if err != nil {
			t.Fatal(err)
		}
		if !allowed.Allowed || !reflect.DeepEqual(allowed.Destinations, []string{"10.40.0.0/16"}) {
			t.Fatalf("got %+v; want allowed 10.40.0.0/16", allowed)
		}
	})
}

func TestAggregateCatchAllDeny(t *testing.T) {
	rules := []Rule{
		{ID: "allow", Effect: "allow", Enabled: true, Priority: 10,
			Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"10.0.0.0/8"}},
		{ID: "deny-all", Effect: "deny", Enabled: true, Priority: 20,
			Subjects: Subjects{Users: []string{"*"}}},
	}
	in := Input{UserID: "u1", Now: testNow(), Rules: rules, DefaultAction: "deny"}
	d, err := Aggregate(in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed || d.RuleID != "deny-all" {
		t.Fatalf("got %+v; want deny-all", d)
	}
	if got := ClientAllowedIPs(d); got == nil {
		t.Fatal("ClientAllowedIPs must not return nil")
	}

	// A higher-priority allow overrides the deny-all rule.
	rules[1].Priority = 5
	in.Rules = rules
	d, err = Aggregate(in)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.RuleID != "allow" || !reflect.DeepEqual(d.Destinations, []string{"10.0.0.0/8"}) {
		t.Fatalf("got %+v; want allow restored", d)
	}
}
