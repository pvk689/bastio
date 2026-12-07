package peer

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pvk689/bastio/internal/policy"
)

func renderOnly(iface string) *NftablesFirewall {
	return NewNftablesFirewall(iface, false).(*NftablesFirewall)
}

// with no client at all the ruleset must still carry the chain and the
// drop for the VPN interface; otherwise a restarted process that rebuilds the
// table from an empty map leaves surviving peers unfiltered.
func TestRenderEmptyStillDrops(t *testing.T) {
	out := renderOnly("wg7").RenderClients(nil)
	for _, want := range []string{
		"table ip bastio {", "table ip6 bastio {",
		"chain forward", "policy accept;", `iifname "wg7" drop`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("empty ruleset missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, `iifname "wg7" drop`) != 2 {
		t.Fatalf("both tables need the interface drop:\n%s", out)
	}
}

func TestRenderHasDefaultDropForIface(t *testing.T) {
	out := renderOnly("wg0").Render(net.ParseIP("10.42.0.5"), []string{"10.10.0.0/16"})
	accept := strings.Index(out, "ip saddr 10.42.0.5 ip daddr @bastio_10_42_0_5_0 accept")
	clientDrop := strings.Index(out, "ip saddr 10.42.0.5 drop")
	ifaceDrop := strings.Index(out, `iifname "wg0" drop`)
	if accept < 0 || clientDrop < accept || ifaceDrop < clientDrop {
		t.Fatalf("want accept < client drop < iface drop (%d,%d,%d):\n%s", accept, clientDrop, ifaceDrop, out)
	}
	// An unsafe interface name never reaches the ruleset: apply refuses.
	bad := NewNftablesFirewall(`wg0" drop; flush ruleset; #`, true)
	if err := bad.ApplyPolicy(context.Background(), net.ParseIP("10.42.0.5"), nil, nil, nil); err == nil {
		t.Fatal("invalid interface name must be rejected")
	}
}

// one set and one accept line per grant; ports never leak across grants.
func TestRenderPerGrantNoCrossProduct(t *testing.T) {
	cp := ClientPolicy{IP: net.ParseIP("10.42.0.5"), Grants: []policy.Grant{
		{Priority: 10, Destinations: []string{"10.0.0.5/32"}, Ports: []int{22}, Protocols: []string{"tcp"}},
		{Priority: 10, Destinations: []string{"10.9.0.0/16"}, Ports: []int{443}, Protocols: []string{"tcp"}},
	}}
	out := renderOnly("wg0").RenderClients([]ClientPolicy{cp})
	if !strings.Contains(out, "ip daddr @bastio_10_42_0_5_0 tcp dport { 22 } accept") ||
		!strings.Contains(out, "ip daddr @bastio_10_42_0_5_1 tcp dport { 443 } accept") {
		t.Fatalf("per-grant lines missing:\n%s", out)
	}
	if strings.Contains(out, "10.9.0.0/16, 10.0.0.5") || strings.Contains(out, "10.0.0.5/32, 10.9.0.0/16") {
		t.Fatalf("grants merged into one set:\n%s", out)
	}
	if strings.Contains(out, "tcp dport { 22, 443 }") || strings.Contains(out, "tcp dport { 443, 22 }") {
		t.Fatalf("ports merged across grants:\n%s", out)
	}
}

// a deny is rendered as a drop BEFORE the accept it overrides, even when
// the accept is the full-tunnel default route; a lower-priority deny must not
// shadow a higher-priority allow.
func TestRenderDenyBeforeAccept(t *testing.T) {
	cp := ClientPolicy{IP: net.ParseIP("10.42.0.5"),
		Grants: []policy.Grant{{Priority: 10, Destinations: []string{"0.0.0.0/0", "::/0"}}},
		Denies: []policy.Grant{{Priority: 100, Destinations: []string{"10.20.0.0/16"}}},
	}
	out := renderOnly("wg0").RenderClients([]ClientPolicy{cp})
	drop := strings.Index(out, "@bastio_10_42_0_5_0 drop")
	accept := strings.Index(out, "@bastio_10_42_0_5_1 accept")
	if drop < 0 || accept < 0 || drop > accept {
		t.Fatalf("deny drop must precede the full-tunnel accept (%d,%d):\n%s", drop, accept, out)
	}
	if !strings.Contains(out, "elements = { 10.20.0.0/16 }") {
		t.Fatalf("deny set missing:\n%s", out)
	}

	// Allow with higher priority than the deny wins: accept first.
	cp.Grants[0].Priority = 200
	out = renderOnly("wg0").RenderClients([]ClientPolicy{cp})
	if strings.Index(out, "accept") > strings.Index(out, "@bastio_10_42_0_5_1 drop") {
		t.Fatalf("higher-priority allow must come first:\n%s", out)
	}
}

func TestRenderCollapsesOverlappingElements(t *testing.T) {
	cp := ClientPolicy{IP: net.ParseIP("10.42.0.5"), Grants: []policy.Grant{
		{Destinations: []string{"10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/8"}}}}
	out := renderOnly("wg0").RenderClients([]ClientPolicy{cp})
	if !strings.Contains(out, "elements = { 10.0.0.0/8 }") {
		t.Fatalf("overlapping CIDRs not collapsed (nft rejects overlapping interval elements):\n%s", out)
	}
}

func fakeNft(t *testing.T) (capture string) {
	t.Helper()
	binDir := t.TempDir()
	capture = filepath.Join(t.TempDir(), "ruleset")
	script := "#!/bin/sh\n: > \"$NFT_TEST_CAPTURE\"\nwhile IFS= read -r line; do printf '%s\\n' \"$line\" >> \"$NFT_TEST_CAPTURE\"; done\n"
	if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("NFT_TEST_CAPTURE", capture)
	return capture
}

// after a restart (empty in-memory map) Sync must install every surviving
// client in one transaction, and the first single-client apply afterwards must
// not forget them.
func TestSyncInstallsAllClientsAndDropsStale(t *testing.T) {
	capture := fakeNft(t)
	ctx := context.Background()
	fw := NewNftablesFirewall("wg0", true)
	a := ClientPolicy{IP: net.ParseIP("10.42.0.2"), Owner: "ka", Grants: []policy.Grant{{Destinations: []string{"10.1.0.0/16"}}}}
	b := ClientPolicy{IP: net.ParseIP("10.42.0.3"), Owner: "kb", Grants: []policy.Grant{{Destinations: []string{"10.2.0.0/16"}}}}
	if err := fw.Sync(ctx, []ClientPolicy{a, b}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(capture)
	for _, want := range []string{"# client 10.42.0.2", "# client 10.42.0.3", "ip saddr 10.42.0.2 drop", `iifname "wg0" drop`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("sync ruleset missing %q:\n%s", want, data)
		}
	}
	c := ClientPolicy{IP: net.ParseIP("10.42.0.4"), Owner: "kc", Grants: []policy.Grant{{Destinations: []string{"10.3.0.0/16"}}}}
	if err := fw.ApplyClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(capture)
	if !strings.Contains(string(data), "# client 10.42.0.2") || !strings.Contains(string(data), "# client 10.42.0.4") {
		t.Fatalf("apply after sync forgot earlier clients:\n%s", data)
	}
	// Sync replaces: a client absent from the new desired state is gone.
	if err := fw.Sync(ctx, []ClientPolicy{b}); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(capture)
	if strings.Contains(string(data), "10.42.0.2") || !strings.Contains(string(data), "10.42.0.3") {
		t.Fatalf("sync did not replace the client set:\n%s", data)
	}
	// A bad policy is installed as drop-all, never skipped.
	bad := ClientPolicy{IP: net.ParseIP("10.42.0.9"), Grants: []policy.Grant{{Destinations: []string{"10.1.0.0/16"}, Protocols: []string{"any"}}}}
	if err := fw.Sync(ctx, []ClientPolicy{bad}); err == nil {
		t.Fatal("invalid protocol must surface as an error")
	}
	data, _ = os.ReadFile(capture)
	if !strings.Contains(string(data), "ip saddr 10.42.0.9 drop") || strings.Contains(string(data), "10.1.0.0/16") {
		t.Fatalf("invalid policy must render as drop-all:\n%s", data)
	}
}

// a stale removal addressed to the previous owner of a recycled IP must
// not strip the new owner's rules.
func TestRemoveOwnedIgnoresStaleOwner(t *testing.T) {
	capture := fakeNft(t)
	ctx := context.Background()
	fw := NewNftablesFirewall("wg0", true)
	ip := net.ParseIP("10.42.0.2")
	if err := fw.ApplyClient(ctx, ClientPolicy{IP: ip, Owner: "new-owner",
		Grants: []policy.Grant{{Destinations: []string{"10.1.0.0/16"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := fw.RemoveOwned(ctx, ip, "old-owner"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(capture)
	if !strings.Contains(string(data), "# client 10.42.0.2") {
		t.Fatalf("stale removal stripped the new owner's rules:\n%s", data)
	}
	if err := fw.RemoveOwned(ctx, ip, "new-owner"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(capture)
	if strings.Contains(string(data), "# client 10.42.0.2") {
		t.Fatalf("owner removal did not remove the client:\n%s", data)
	}
}

func TestCollapseCIDRs(t *testing.T) {
	got := CollapseCIDRs([]string{"10.1.0.0/16", "10.0.0.0/16", "10.0.0.0/8", "192.168.0.0/24", "192.168.1.0/24", "::/0", "fd00::/8"})
	want := []string{"10.0.0.0/8", "192.168.0.0/23", "::/0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CollapseCIDRs = %v, want %v", got, want)
	}
}
