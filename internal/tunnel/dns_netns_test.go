package tunnel

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// fakeResolved stubs the namespace probes: self is this process's netns, res
// the netns of systemd-resolved ("" = not running, "?" = unreadable).
func fakeResolved(t *testing.T, self, res string) {
	t.Helper()
	oldRead, oldPID := readNetns, resolvedPID
	t.Cleanup(func() { readNetns, resolvedPID = oldRead, oldPID })
	readNetns = func(path string) (string, error) {
		switch {
		case path == "/proc/self/ns/net":
			if self == "?" {
				return "", errors.New("denied")
			}
			return self, nil
		case res == "?":
			return "", errors.New("denied")
		}
		return res, nil
	}
	resolvedPID = func() ([]int, error) {
		if res == "" {
			return nil, nil
		}
		return []int{42}, nil
	}
}

func TestDNSNetnsDecision(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux backend")
	}
	cases := []struct {
		name, self, res string
		wantResolvectl  bool
	}{
		{"same netns", "net:[1]", "net:[1]", true},
		{"different netns", "net:[2]", "net:[1]", false},
		{"no resolved", "net:[1]", "", false},
		{"resolved netns unreadable", "net:[1]", "?", false},
		{"own netns unknown", "?", "net:[1]", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeResolved(t, c.self, c.res)
			var out, warn bytes.Buffer
			m := &Manager{Out: &out, Warn: &warn}
			cfg := validCfg()
			cfg.Endpoint = "127.0.0.1:51820"
			if err := m.Up(context.Background(), cfg, "/tmp/x.conf", true); err != nil {
				t.Fatal(err) // connect must still succeed
			}
			got := strings.Contains(out.String(), "resolvectl")
			if got != c.wantResolvectl {
				t.Fatalf("resolvectl called=%v want %v:\n%s", got, c.wantResolvectl, out.String())
			}
			if m.Info["wg0"].DNSResolved != c.wantResolvectl {
				t.Fatalf("DNSResolved=%v", m.Info["wg0"].DNSResolved)
			}
			if c.wantResolvectl {
				if warn.Len() != 0 {
					t.Fatalf("unexpected warning: %s", warn.String())
				}
				return
			}
			if !strings.Contains(warn.String(), "NOT applied") || !strings.Contains(warn.String(), "/etc/netns/<ns>/resolv.conf") {
				t.Fatalf("missing warning/hint: %q", warn.String())
			}
			if strings.Contains(out.String(), "warning") {
				t.Fatalf("warning leaked into Out: %s", out.String())
			}
		})
	}
}

func TestDNSTeardownSymmetry(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux backend")
	}
	down := func(r Restore, self, res string) (string, string) {
		fakeResolved(t, self, res)
		var out, warn bytes.Buffer
		m := &Manager{Out: &out, Warn: &warn}
		if err := m.DownRestore(context.Background(), "wg0", r, true); err != nil {
			t.Fatal(err)
		}
		return out.String(), warn.String()
	}
	if o, _ := down(Restore{UpInfo: UpInfo{DNSResolved: true}}, "net:[1]", "net:[1]"); !strings.Contains(o, "resolvectl revert wg0") {
		t.Errorf("expected revert:\n%s", o)
	}
	if o, _ := down(Restore{}, "net:[1]", "net:[1]"); strings.Contains(o, "resolvectl") {
		t.Errorf("skipped at connect must not revert:\n%s", o)
	}
	o, w := down(Restore{UpInfo: UpInfo{DNSResolved: true}}, "net:[2]", "net:[1]")
	if strings.Contains(o, "resolvectl") || !strings.Contains(w, "not reverting") {
		t.Errorf("different netns must not revert: out=%q warn=%q", o, w)
	}
}
