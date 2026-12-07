package policy

import (
	"reflect"
	"testing"
)

func TestEvaluateDefaultDeny(t *testing.T) {
	d, err := Evaluate("u1", nil, nil, "10.0.0.5", 443, "tcp", "deny")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed || d.RuleID != "" {
		t.Fatalf("expected default deny, got %+v", d)
	}
}

func TestEvaluatePriorityAndOverride(t *testing.T) {
	rules := []Rule{
		{ID: "r1", Name: "engineers", Priority: 10, Effect: "allow", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.10.0.0/16"}, Ports: []int{443}, Protocols: []string{"tcp"}},
		{ID: "r2", Name: "block-prod", Priority: 20, Effect: "deny", Enabled: true,
			Subjects:     Subjects{Groups: []string{"engineering"}},
			Destinations: []string{"10.10.99.0/24"}},
	}
	tests := []struct {
		name    string
		dest    string
		allowed bool
		ruleID  string
	}{
		{"in-allow", "10.10.1.10", true, "r1"},
		{"overridden", "10.10.99.10", false, "r2"},
		{"outside", "10.11.1.10", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := Evaluate("u1", []string{"engineering"}, rules, tt.dest, 443, "tcp", "deny")
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed != tt.allowed || d.RuleID != tt.ruleID {
				t.Fatalf("got %+v; want allowed=%v rule=%s", d, tt.allowed, tt.ruleID)
			}
		})
	}
}

func TestEvaluateDisabledAndSubjectMismatch(t *testing.T) {
	rules := []Rule{
		{ID: "off", Effect: "allow", Enabled: false, Subjects: Subjects{Users: []string{"*"}}},
		{ID: "other", Effect: "allow", Enabled: true, Subjects: Subjects{Users: []string{"u2"}}},
	}
	d, err := Evaluate("u1", nil, rules, "192.168.1.1", 80, "tcp", "deny")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatalf("expected deny, got %+v", d)
	}
}

func TestEvaluateInvalidInputs(t *testing.T) {
	if _, err := Evaluate("u1", nil, nil, "not-an-ip", 80, "tcp", "deny"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	bad := []Rule{{ID: "r", Effect: "allow", Enabled: true, Subjects: Subjects{Users: []string{"*"}}, Destinations: []string{"bad"}}}
	if _, err := Evaluate("u1", nil, bad, "10.0.0.1", 80, "tcp", "deny"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("80, 443, 8000-8002")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := ParsePorts("70000"); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
}
