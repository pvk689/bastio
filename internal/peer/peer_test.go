package peer

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestTelemetryForPeersRequiresServerIDAndBoundsBatch(t *testing.T) {
	k1, _ := wgtypes.ParseKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	k2, _ := wgtypes.ParseKey("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
	now := time.Now().UTC().Truncate(time.Second)
	peers := []wgtypes.Peer{
		{PublicKey: k1, ReceiveBytes: 12, TransmitBytes: 34, LastHandshakeTime: now},
		{PublicKey: k2, ReceiveBytes: 56, TransmitBytes: 78},
	}
	got := telemetryForPeers(peers, map[wgtypes.Key]string{k1: "peer-row-1"}, 1)
	if len(got) != 1 || got[0].PeerID != "peer-row-1" || got[0].ReceiveBytes != 12 ||
		got[0].TransmitBytes != 34 || !got[0].LastHandshakeTime.Equal(now) {
		t.Fatalf("telemetry = %+v", got)
	}
	if got := telemetryForPeers(peers, nil, 5); len(got) != 0 {
		t.Fatalf("unidentified peers were reported: %+v", got)
	}
}

type telemetryWGClient struct{ peers []wgtypes.Peer }

func (c *telemetryWGClient) Device(string) (*wgtypes.Device, error) {
	return &wgtypes.Device{Peers: c.peers}, nil
}
func (*telemetryWGClient) ConfigureDevice(string, wgtypes.Config) error { return nil }
func (*telemetryWGClient) Close() error                                 { return nil }

func TestProductionTelemetryCursorPrioritizesUnvisitedTail(t *testing.T) {
	peers := make([]wgtypes.Peer, 530)
	ids := make(map[wgtypes.Key]string, len(peers))
	for i := range peers {
		b := make([]byte, wgtypes.KeyLen)
		b[0], b[1] = byte(i>>8), byte(i)
		key, err := wgtypes.NewKey(b)
		if err != nil {
			t.Fatal(err)
		}
		peers[i] = wgtypes.Peer{PublicKey: key}
		ids[key] = fmt.Sprintf("peer-%d", i)
	}
	m := &wgctrlManager{iface: "wg-test", client: &telemetryWGClient{peers: peers}, peerIDs: ids}
	seen := map[string]bool{}
	first, err := m.Telemetry(context.Background(), 256)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range first {
		seen[s.PeerID] = true
	}
	// Simulate the caller's 3-second pass deadline expiring before another
	// 256-entry page is attempted. The next pass must resume at the tail.
	second, err := m.Telemetry(context.Background(), 256)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range second {
		if seen[s.PeerID] {
			t.Fatalf("peer repeated before tail: %s", s.PeerID)
		}
		seen[s.PeerID] = true
	}
	third, err := m.Telemetry(context.Background(), 256)
	if err != nil {
		t.Fatal(err)
	}
	newTail := 0
	for _, s := range third {
		if !seen[s.PeerID] {
			newTail++
		}
		seen[s.PeerID] = true
	}
	if len(first) != 256 || len(second) != 256 || len(third) != 256 || newTail != 18 {
		t.Fatalf("production cursor page sizes = %d/%d/%d", len(first), len(second), len(third))
	}
	if len(seen) != len(peers) {
		t.Fatalf("production cursor covered %d/%d", len(seen), len(peers))
	}
}

func TestProductionTelemetryCursorAdvancesOnlyByTriedBatch(t *testing.T) {
	const peerCount = 530
	peers := make([]wgtypes.Peer, peerCount)
	ids := make(map[wgtypes.Key]string, peerCount)
	for i := range peers {
		b := make([]byte, wgtypes.KeyLen)
		b[0], b[1] = byte(i>>8), byte(i)
		key, err := wgtypes.NewKey(b)
		if err != nil {
			t.Fatal(err)
		}
		peers[i] = wgtypes.Peer{PublicKey: key}
		ids[key] = fmt.Sprintf("peer-%d", i)
	}
	m := &wgctrlManager{iface: "wg-test", client: &telemetryWGClient{peers: peers}, peerIDs: ids}
	last := fmt.Sprintf("peer-%d", peerCount-1)
	for pass := 0; pass < 3; pass++ {
		batch, err := m.Telemetry(context.Background(), 256)
		if err != nil {
			t.Fatal(err)
		}
		if len(batch) != 256 {
			t.Fatalf("pass %d batch size=%d", pass, len(batch))
		}
		if pass == 2 {
			for _, sample := range batch {
				if sample.PeerID == last {
					return
				}
			}
		}
	}
	// A 3-second report deadline can prevent a second batch attempt each pass.
	// Cursor must advance by tried samples (256), not by the 65,536 requested
	// snapshot limit, so the end of the peer list gets its turn on pass four.
	fourth, err := m.Telemetry(context.Background(), 256)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range fourth {
		if sample.PeerID == last {
			return
		}
	}
	t.Fatalf("peer %q was starved after three deadline-truncated passes; cursor=%d", last, m.telemetryCursor)
}

// roundTripHook counts client commands, not the redis.call() invocations made
// inside a Lua script: the latter are server-side and cost no extra RTT.
type roundTripHook struct{ n int }

func (h *roundTripHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *roundTripHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.n++
		return next(ctx, cmd)
	}
}
func (h *roundTripHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		h.n++
		return next(ctx, cmds)
	}
}

func newTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	s, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	t.Cleanup(s.Close)
	rdb := redis.NewClient(&redis.Options{Addr: s.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestRedisIPAMLeaseReleaseAndTTL(t *testing.T) {
	ctx := context.Background()
	rdb := newTestRedis(t)
	ipam, err := NewRedisIPAM(rdb, "10.42.0.0/24", time.Minute)
	if err != nil {
		t.Fatalf("NewRedisIPAM: %v", err)
	}

	first, err := ipam.Lease(ctx, "session-1")
	if err != nil {
		t.Fatalf("first Lease: %v", err)
	}
	second, err := ipam.Lease(ctx, "session-2")
	if err != nil {
		t.Fatalf("second Lease: %v", err)
	}
	if first.Equal(second) {
		t.Fatalf("two leases returned the same IP %s", first)
	}
	if first.String() != "10.42.0.2" || second.String() != "10.42.0.3" {
		t.Fatalf("unexpected first two leases: %s, %s", first, second)
	}
	if owner, err := rdb.Get(ctx, "iplease:"+first.String()).Result(); err != nil || owner != "session-1" {
		t.Fatalf("lease owner = %q, %v; want session-1", owner, err)
	}
	ttl, err := rdb.TTL(ctx, "iplease:"+first.String()).Result()
	if err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatalf("lease TTL = %v, %v; want a positive value <= 1m", ttl, err)
	}

	if err := ipam.Release(ctx, first); err != nil {
		t.Fatalf("Release: %v", err)
	}
	reused, err := ipam.Lease(ctx, "session-3")
	if err != nil {
		t.Fatalf("Lease after Release: %v", err)
	}
	if !reused.Equal(first) {
		t.Fatalf("released IP was not reused: got %s, want %s", reused, first)
	}
}

func TestRedisIPAMLeaseUsesOneEvalForBusyPool(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	hooks := &roundTripHook{}
	rdb.AddHook(hooks)
	ipam, err := NewRedisIPAM(rdb, "10.42.0.0/24", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if _, err := ipam.Lease(ctx, fmt.Sprintf("u%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	before := hooks.n
	ip, err := ipam.Lease(ctx, "new")
	if err != nil {
		t.Fatal(err)
	}
	if cmds := hooks.n - before; cmds != 1 {
		t.Fatalf("lease used %d Redis round-trips, want 1", cmds)
	}
	if ip.String() != "10.42.0.102" {
		t.Fatalf("unexpected next free IP %s", ip)
	}
}

func TestRedisIPAMExhaustionAndInvalidInput(t *testing.T) {
	ctx := context.Background()
	rdb := newTestRedis(t)
	if _, err := NewRedisIPAM(nil, "10.42.0.0/24", time.Minute); err == nil {
		t.Fatal("NewRedisIPAM(nil) should fail")
	}
	if _, err := NewRedisIPAM(rdb, "not-a-cidr", time.Minute); err == nil {
		t.Fatal("NewRedisIPAM with invalid subnet should fail")
	}

	// A /30 has one usable address (10.42.0.2) after reserving the gateway.
	ipam, err := NewRedisIPAM(rdb, "10.42.0.0/30", time.Minute)
	if err != nil {
		t.Fatalf("NewRedisIPAM: %v", err)
	}
	if ip, err := ipam.Lease(ctx, "a"); err != nil || ip.String() != "10.42.0.2" {
		t.Fatalf("Lease = %s, %v; want 10.42.0.2", ip, err)
	}
	if _, err := ipam.Lease(ctx, "b"); err == nil {
		t.Fatal("Lease in an exhausted pool should fail")
	}
	if err := ipam.Release(ctx, nil); err == nil {
		t.Fatal("Release(nil) should fail")
	}
}

func TestFakeManager(t *testing.T) {
	ctx := context.Background()
	fm := NewFakeManager()
	if got := fm.Peers(); len(got) != 0 {
		t.Fatalf("initial Peers = %v; want empty", got)
	}

	first := Peer{PublicKey: "key-a", AssignedIP: net.ParseIP("10.42.0.2"), AllowedIPs: []string{"10.10.0.0/16"}}
	second := Peer{PublicKey: "key-b", AssignedIP: net.ParseIP("10.42.0.3")}
	if err := fm.AddPeer(ctx, first); err != nil {
		t.Fatalf("AddPeer(first): %v", err)
	}
	if err := fm.AddPeer(ctx, second); err != nil {
		t.Fatalf("AddPeer(second): %v", err)
	}
	if err := fm.AddPeer(ctx, first); err == nil {
		t.Fatal("duplicate AddPeer should fail")
	}
	if fm.LastError == nil {
		t.Fatal("LastError should record the duplicate AddPeer error")
	}

	peers := fm.Peers()
	if len(peers) != 2 {
		t.Fatalf("Peers length = %d; want 2", len(peers))
	}
	peers[0].PublicKey = "mutated"
	peers[0].AllowedIPs = append(peers[0].AllowedIPs, "1.2.3.0/24")
	if fm.Peers()[0].PublicKey == "mutated" {
		t.Fatal("Peers did not return a deep enough copy")
	}

	if err := fm.RemovePeer(ctx, "key-a"); err != nil {
		t.Fatalf("RemovePeer: %v", err)
	}
	if err := fm.RemovePeer(ctx, "missing"); err == nil {
		t.Fatal("removing an unknown peer should fail")
	}
	remaining := fm.Peers()
	if len(remaining) != 1 || remaining[0].PublicKey != "key-b" {
		t.Fatalf("remaining peers = %v; want key-b", remaining)
	}
	if err := fm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ops := fm.Ops()
	if len(ops) < 4 || ops[0] != "add:key-a" || ops[3] != "remove:key-a" {
		t.Fatalf("unexpected operation log: %v", ops)
	}
}

func TestFirewallRenderAndDryRun(t *testing.T) {
	ctx := context.Background()
	fw := NewNftablesFirewall("wg0", false)
	clientIP := net.ParseIP("10.42.0.5")
	destinations := []string{"10.10.0.0/16"}

	rendered := fw.Render(clientIP, destinations)
	if !strings.Contains(rendered, "\ndestroy table ip bastio\n") {
		t.Errorf("first apply must not fail when the table is absent:\n%s", rendered)
	}
	if strings.Contains(rendered, "delete table ip bastio") {
		t.Errorf("delete table is not idempotent on a fresh host:\n%s", rendered)
	}
	for _, want := range []string{
		"table ip bastio",
		"chain forward",
		"type filter hook forward priority 0; policy accept;",
		"bastio_10_42_0_5",
		"10.42.0.5",
		"10.10.0.0/16",
		"ip saddr 10.42.0.5 ip daddr @bastio_10_42_0_5_0 accept",
		"ip saddr 10.42.0.5 drop",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Render missing %q:\n%s", want, rendered)
		}
	}
	if !strings.Contains(rendered, "# client 10.42.0.5") {
		t.Errorf("Render missing client comment:\n%s", rendered)
	}

	// A fake nft on PATH would create this marker file if it were executed.
	binDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "nft-was-run")
	script := "#!/bin/sh\n: > \"$NFT_TEST_MARKER\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake nft: %v", err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("NFT_TEST_MARKER", marker)

	if err := fw.Apply(ctx, clientIP, destinations); err != nil {
		t.Fatalf("Apply (dry run): %v", err)
	}
	if err := fw.Remove(ctx, clientIP); err != nil {
		t.Fatalf("Remove (dry run): %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("dry-run firewall executed nft: stat error %v", err)
	}
}

func TestFirewallApplyUsesNftStdin(t *testing.T) {
	ctx := context.Background()
	binDir := t.TempDir()
	capture := filepath.Join(t.TempDir(), "ruleset")
	script := "#!/bin/sh\n: > \"$NFT_TEST_CAPTURE\"\nwhile IFS= read -r line; do printf '%s\\n' \"$line\" >> \"$NFT_TEST_CAPTURE\"; done\n"
	if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake nft: %v", err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("NFT_TEST_CAPTURE", capture)

	fw := NewNftablesFirewall("wg0", true)
	if err := fw.Apply(ctx, net.ParseIP("10.42.0.5"), []string{"10.10.0.0/16"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("read captured ruleset: %v", err)
	}
	if !strings.Contains(string(data), "bastio_10_42_0_5") || !strings.Contains(string(data), "10.10.0.0/16") {
		t.Fatalf("nft did not receive the rendered ruleset:\n%s", data)
	}

	if err := fw.Remove(ctx, net.ParseIP("10.42.0.5")); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	data, err = os.ReadFile(capture)
	if err != nil {
		t.Fatalf("read ruleset after Remove: %v", err)
	}
	if strings.Contains(string(data), "bastio_10_42_0_5") {
		t.Fatalf("Remove left the client set in the ruleset:\n%s", data)
	}
}

func TestFirewallRendersPortAndProtocolRules(t *testing.T) {
	fw := NewNftablesFirewall("wg0", false).(*NftablesFirewall)
	client := net.ParseIP("10.42.0.5")
	out := fw.RenderPolicy(client, []string{"10.10.0.0/16"}, []int{443}, []string{"tcp"})
	if !strings.Contains(out, "tcp dport { 443 } accept") {
		t.Fatalf("port constraint missing from ruleset:\n%s", out)
	}
	if strings.Contains(out, "ip daddr @bastio_10_42_0_5_0 accept") {
		t.Fatalf("unconstrained accept rule leaked through:\n%s", out)
	}
	out = fw.RenderPolicy(client, []string{"10.10.0.0/16"}, nil, []string{"udp"})
	if !strings.Contains(out, "ip protocol udp accept") {
		t.Fatalf("protocol constraint missing:\n%s", out)
	}
	out = fw.RenderPolicy(client, []string{"10.10.0.0/16"}, []int{53}, nil)
	if !strings.Contains(out, "tcp dport { 53 }") || !strings.Contains(out, "udp dport { 53 }") {
		t.Fatalf("ports without a protocol should match tcp and udp:\n%s", out)
	}
	if err := fw.ApplyPolicy(context.Background(), client, nil, []int{0}, nil); err == nil {
		t.Fatal("invalid port must be rejected")
	}
	if err := fw.ApplyPolicy(context.Background(), client, nil, nil, []string{"tcp;drop"}); err == nil {
		t.Fatal("invalid protocol must be rejected")
	}
}

// A full-tunnel decision includes ::/0 for the client's AllowedIPs. It must
// land in a separate `table ip6 bastio` (an ipv4_addr set rejects it), with the
// same port/protocol enforcement and a derived per-peer IPv6 source address.
func TestFirewallEnforcesIPv6InSeparateTable(t *testing.T) {
	fw := NewNftablesFirewall("wg0", false).(*NftablesFirewall)
	client := net.ParseIP("10.42.0.5")
	out := fw.RenderPolicy(client, []string{"0.0.0.0/0", "::/0"}, []int{443}, []string{"tcp"})
	parts := strings.SplitN(out, "table ip6 bastio", 2)
	if len(parts) != 2 {
		t.Fatalf("no ip6 table rendered:\n%s", out)
	}
	v4, v6 := parts[0], parts[1]
	if !strings.Contains(v4, "elements = { 0.0.0.0/0 }") {
		t.Fatalf("IPv4 default route missing from the ipv4 set:\n%s", v4)
	}
	if strings.Contains(v4, "::/0") {
		t.Fatalf("IPv6 destination leaked into the ipv4_addr set:\n%s", v4)
	}
	wantIP6 := PeerIPv6(client).String()
	if wantIP6 != "fd00:7670:6e00::a2a:5" {
		t.Fatalf("derived IPv6 = %s", wantIP6)
	}
	if !strings.Contains(out, "destroy table ip6 bastio") {
		t.Fatalf("no idempotent destroy for the ip6 table:\n%s", out)
	}
	for _, want := range []string{
		"type ipv6_addr", "elements = { ::/0 }",
		"ip6 saddr " + wantIP6 + " ip6 daddr", "tcp dport { 443 } accept",
		"ip6 saddr " + wantIP6 + " drop",
	} {
		if !strings.Contains(v6, want) {
			t.Fatalf("ip6 ruleset missing %q:\n%s", want, v6)
		}
	}
	if err := fw.ApplyPolicy(context.Background(), client,
		[]string{"0.0.0.0/0", "::/0"}, []int{443}, []string{"tcp"}); err != nil {
		t.Fatalf("full-tunnel destinations must be accepted: %v", err)
	}
}

func TestNoopFirewall(t *testing.T) {
	ctx := context.Background()
	fw := NewNoopFirewall()
	if err := fw.Apply(ctx, net.ParseIP("10.42.0.5"), []string{"10.10.0.0/16"}); err != nil {
		t.Fatalf("noop Apply: %v", err)
	}
	if err := fw.Remove(ctx, net.ParseIP("10.42.0.5")); err != nil {
		t.Fatalf("noop Remove: %v", err)
	}
	if got := fw.Render(net.ParseIP("10.42.0.5"), nil); got != "" {
		t.Fatalf("noop Render = %q; want empty", got)
	}
}

func TestNewWgctrlManagerInvalidInterfaceName(t *testing.T) {
	for _, name := range []string{"", "bad name", "wg0/evil", strings.Repeat("a", 20), ".."} {
		m, err := NewWgctrlManager(name)
		if err == nil {
			if m != nil {
				_ = m.Close()
			}
			t.Errorf("NewWgctrlManager(%q) unexpectedly succeeded", name)
		}
		if m != nil {
			t.Errorf("NewWgctrlManager(%q) returned a non-nil manager with an error", name)
		}
	}
}
