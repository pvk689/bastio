package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/gateway"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// sequenceIPAM hands out distinct addresses so tests can verify that each
// profile leases from its own gateway's pool.
type sequenceIPAM struct {
	mu       sync.Mutex
	ips      []net.IP
	next     int
	released []string
}

func newSequenceIPAM(addresses ...string) *sequenceIPAM {
	p := &sequenceIPAM{}
	for _, a := range addresses {
		p.ips = append(p.ips, net.ParseIP(a))
	}
	return p
}

func (p *sequenceIPAM) Lease(context.Context, string) (net.IP, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.next >= len(p.ips) {
		return nil, errors.New("pool exhausted")
	}
	ip := p.ips[p.next]
	p.next++
	return ip, nil
}

func (p *sequenceIPAM) Release(_ context.Context, ip net.IP) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.released = append(p.released, ip.String())
	return nil
}

func (p *sequenceIPAM) ReleaseOwned(ctx context.Context, ip net.IP, _ string) error {
	return p.Release(ctx, ip)
}
func (p *sequenceIPAM) Ensure(context.Context, net.IP, string, time.Duration) (bool, error) {
	return true, nil
}
func (p *sequenceIPAM) Reassign(context.Context, net.IP, string, string, time.Duration) error {
	return nil
}

type destinationHarness struct {
	server   *Server
	ts       *httptest.Server
	store    *memStore
	gateways *fakeGatewayStore
	embedded *sequenceIPAM
	remote   map[string]*sequenceIPAM
	firewall *recordingFirewall
}

func newDestinationHarness(t *testing.T, rules []policy.Rule, gateways []store.Gateway,
	leases map[string]string) *destinationHarness {
	t.Helper()
	cfg := testAdminConfig()
	ps := newMemStore()
	ps.rules = rules
	ps.sessionByHash[tokenHash("tok")] = "s1"
	embedded := newSequenceIPAM(leases[cfg.WireGuard.Subnet])
	fw := &recordingFirewall{}
	s := New(cfg, &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}},
		ps, embedded, peer.NewFakeManager(), fw, "serverpub")
	gs := newFakeGatewayStore()
	remote := map[string]*sequenceIPAM{}
	for _, g := range gateways {
		gs.gateways[g.Name] = g
		remote[g.Subnet] = newSequenceIPAM(leases[g.Subnet])
		s.ipams.Store(g.Subnet, remote[g.Subnet])
	}
	s.SetGateways(gs, gateway.New(gs, cfg.Gateway.Region, cfg.Gateway.StaleAfter), nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &destinationHarness{server: s, ts: ts, store: ps, gateways: gs,
		embedded: embedded, remote: remote, firewall: fw}
}

// postSession reads the body once into both the typed response and a generic
// map, so tests can check profiles[] and the legacy flat fields together.
func postSession(t *testing.T, url, publicKey string) (int, sessionResponse, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url,
		strings.NewReader(`{"public_key":"`+publicKey+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body sessionResponse
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode session response: %v (%s)", err, raw)
	}
	var flat map[string]any
	if err := json.Unmarshal(raw, &flat); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body, flat
}

func twoTestGateways() []store.Gateway {
	now := time.Now()
	make := func(id, name, region, endpoint, pub, subnet, iface, dest string) store.Gateway {
		return store.Gateway{ID: id, Name: name, Region: region, Endpoint: endpoint,
			PublicKey: pub, Subnet: subnet, Interface: iface,
			Destinations: []string{dest}, AutoConnect: true, Status: "online", LastSeen: now}
	}
	return []store.Gateway{
		make("gw-a", "a", "default", "a.example.com:51820", "pub-a", "10.43.0.0/24", "wgA", "10.29.0.0/16"),
		make("gw-b", "b", "default", "b.example.com:51820", "pub-b", "10.44.0.0/24", "wgB", "10.57.0.0/16"),
	}
}

func splitRule(extra ...string) []policy.Rule {
	dests := []string{"10.29.0.0/16", "10.57.0.0/16"}
	dests = append(dests, extra...)
	return []policy.Rule{{ID: "allow", Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}, Destinations: dests}}
}

func TestGatewayRegisterRejectsInvalidDestinationCIDR(t *testing.T) {
	cfg := testAdminConfig()
	cfg.Gateway.BootstrapToken = "bootstrap"
	gs := newFakeGatewayStore()
	s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	bad := `{"name":"gw","endpoint":"gw:51820","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",` +
		`"subnet":"10.43.0.0/24","destinations":["10.29.0.0/16","not-a-cidr"]}`
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register", bad, "bootstrap", nil)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_request" {
		t.Fatalf("invalid CIDR: status = %d, body = %v", resp.StatusCode, out)
	}
	if gs.registered.Name != "" {
		t.Fatalf("invalid destinations still registered a gateway: %+v", gs.registered)
	}

	good := `{"name":"gw","endpoint":"gw:51820","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",` +
		`"subnet":"10.43.0.0/24","destinations":["10.29.0.0/16","10.57.0.0/16"]}`
	resp, out = doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register", good, "bootstrap", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid CIDRs: status = %d, body = %v", resp.StatusCode, out)
	}
	want := []string{"10.29.0.0/16", "10.57.0.0/16"}
	if !reflect.DeepEqual(gs.registered.Destinations, want) {
		t.Fatalf("registered destinations = %v, want %v", gs.registered.Destinations, want)
	}
}

func TestSessionsSplitDestinationsAcrossGateways(t *testing.T) {
	h := newDestinationHarness(t, splitRule("10.67.0.0/16"), twoTestGateways(), map[string]string{
		"10.42.0.0/24": "10.42.0.2",
		"10.43.0.0/24": "10.43.0.2",
		"10.44.0.0/24": "10.44.0.2",
	})
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	status, body, out := postSession(t, h.ts.URL+"/sessions", key.PublicKey().String())
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if len(body.Profiles) != 3 {
		t.Fatalf("profiles = %d, want 3 (two gateways + embedded): %+v", len(body.Profiles), body.Profiles)
	}
	want := []struct {
		id, name, endpoint, ip, iface, pub string
		dests                              []string
	}{
		{"gw-a", "a", "a.example.com:51820", "10.43.0.2/32", "wgA", "pub-a", []string{"10.29.0.0/16"}},
		{"gw-b", "b", "b.example.com:51820", "10.44.0.2/32", "wgB", "pub-b", []string{"10.57.0.0/16"}},
		{"", "embedded", testAdminConfig().WireGuard.Endpoint, "10.42.0.2/32", "wg0", "serverpub", []string{"10.67.0.0/16"}},
	}
	for i, w := range want {
		p := body.Profiles[i]
		if p.Index != i || p.GatewayID != w.id || p.GatewayName != w.name ||
			p.Endpoint != w.endpoint || p.AssignedIP != w.ip || p.Interface != w.iface ||
			p.ServerPublicKey != w.pub || !reflect.DeepEqual(p.AllowedIPs, w.dests) {
			t.Errorf("profile %d = %+v, want %+v", i, p, w)
		}
	}
	// Flat fields still describe profile 0.
	if out["endpoint"] != want[0].endpoint || out["assigned_ip"] != want[0].ip ||
		out["server_public_key"] != want[0].pub {
		t.Fatalf("flat fields no longer mirror profile 0: %v", out)
	}
	// One keypair, one peer per (session, gateway), each with its own lease.
	inserted := h.store.inserted
	if len(inserted) != 3 {
		t.Fatalf("inserted peers = %d, want 3: %+v", len(inserted), inserted)
	}
	keyString := key.PublicKey().String()
	seenGateway := map[string]bool{}
	for _, p := range inserted {
		if p.PublicKey != keyString {
			t.Fatalf("profile used a different client key: %q", p.PublicKey)
		}
		if seenGateway[p.GatewayID] {
			t.Fatalf("two peers for gateway %q in one session", p.GatewayID)
		}
		seenGateway[p.GatewayID] = true
	}
	for _, gw := range []string{"gw-a", "gw-b"} {
		var applies []store.FirewallPayload
		for _, e := range h.gateways.enqueued {
			if e.gatewayID == gw && e.kind == "firewall_apply" {
				applies = append(applies, e.payload.(store.FirewallPayload))
			}
		}
		if len(applies) != 1 || len(applies[0].Grants) != 1 ||
			len(applies[0].Grants[0].Destinations) != 1 ||
			applies[0].Grants[0].Destinations[0] != map[string]string{"gw-a": "10.29.0.0/16", "gw-b": "10.57.0.0/16"}[gw] {
			t.Errorf("%s firewall_apply = %+v", gw, applies)
		}
	}
}

func TestPartialConnectFailureRollsBackAllProfiles(t *testing.T) {
	h := newDestinationHarness(t, splitRule("10.67.0.0/16"), twoTestGateways(), map[string]string{
		"10.42.0.0/24": "10.42.0.2",
		"10.43.0.0/24": "10.43.0.2",
		"10.44.0.0/24": "10.44.0.2",
	})
	h.gateways.failEnqueueFor = "gw-b"
	h.gateways.failApplyOnly = true
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	status, _, out := postSession(t, h.ts.URL+"/sessions", key.PublicKey().String())
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502: %v", status, out)
	}
	// The first gateway's committed work and the second gateway's leased but
	// not yet committed work are both rolled back.
	for _, subnet := range []string{"10.43.0.0/24", "10.44.0.0/24"} {
		if got := h.remote[subnet].released; !reflect.DeepEqual(got, []string{h.remote[subnet].ips[0].String()}) {
			t.Errorf("%s lease not rolled back: %v", subnet, got)
		}
	}
	cleanedFirst := false
	for _, e := range h.gateways.enqueued {
		if e.gatewayID == "gw-a" && e.kind == "peer_remove" {
			cleanedFirst = true
		}
	}
	if !cleanedFirst {
		t.Fatal("no cleanup command enqueued for the first gateway")
	}
	if !reflect.DeepEqual(h.store.deleted, []string{"10.43.0.2", "10.44.0.2"}) {
		t.Fatalf("peer rows not rolled back by row: %v", h.store.deleted)
	}
}

func TestReaperCleanupNotifiesEveryGateway(t *testing.T) {
	h := newDestinationHarness(t, nil, twoTestGateways(), map[string]string{
		"10.42.0.0/24": "10.42.0.2",
		"10.43.0.0/24": "10.43.0.2",
		"10.44.0.0/24": "10.44.0.2",
	})
	for _, gw := range []struct{ id, ip string }{{"gw-a", "10.43.0.2"}, {"gw-b", "10.44.0.2"}} {
		if err := h.server.reaperPeerCleanup(context.Background(),
			store.ReapedPeer{GatewayID: gw.id, IP: gw.ip, PublicKey: "cli-key"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, gw := range []string{"gw-a", "gw-b"} {
		for _, kind := range []string{"peer_remove", "firewall_remove"} {
			found := false
			for _, e := range h.gateways.enqueued {
				if e.gatewayID == gw && e.kind == kind {
					found = true
				}
			}
			if !found {
				t.Errorf("reaper cleanup for %s missing %s: %+v", gw, kind, h.gateways.enqueued)
			}
		}
	}
}

func TestFullTunnelEmitsOneProfile(t *testing.T) {
	rule := []policy.Rule{{ID: "full", Effect: "allow", Enabled: true,
		Subjects:     policy.Subjects{Users: []string{"*"}},
		Destinations: []string{"10.29.0.0/16"}, FullTunnel: true}}
	h := newDestinationHarness(t, rule, twoTestGateways(), map[string]string{
		"10.42.0.0/24": "10.42.0.2",
		"10.43.0.0/24": "10.43.0.2",
		"10.44.0.0/24": "10.44.0.2",
	})
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	status, body, out := postSession(t, h.ts.URL+"/sessions", key.PublicKey().String())
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if len(body.Profiles) != 1 {
		t.Fatalf("full tunnel profiles = %d, want 1: %+v", len(body.Profiles), body.Profiles)
	}
	if !reflect.DeepEqual(body.Profiles[0].AllowedIPs, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("full tunnel AllowedIPs = %v", body.Profiles[0].AllowedIPs)
	}
	if body.Profiles[0].GatewayID != "gw-a" {
		t.Fatalf("full tunnel should use the selector, got %q", body.Profiles[0].GatewayID)
	}
	if len(h.store.inserted) != 1 {
		t.Fatalf("full tunnel inserted %d peers, want 1", len(h.store.inserted))
	}
}

func TestCleanupReleasesAllLeasesAndNotifiesAllGateways(t *testing.T) {
	peers := []store.SessionPeer{
		{PublicKey: "cli-key", IP: "10.43.0.2", GatewayID: "gw-a"},
		{PublicKey: "cli-key", IP: "10.44.0.2", GatewayID: "gw-b"},
		{PublicKey: "cli-key", IP: "10.42.0.2"},
	}
	leases := map[string]string{
		"10.42.0.0/24": "10.42.0.2",
		"10.43.0.0/24": "10.43.0.2",
		"10.44.0.0/24": "10.44.0.2",
	}
	assertCleanup := func(t *testing.T, h *destinationHarness) {
		t.Helper()
		if !reflect.DeepEqual(h.embedded.released, []string{"10.42.0.2"}) ||
			!reflect.DeepEqual(h.remote["10.43.0.0/24"].released, []string{"10.43.0.2"}) ||
			!reflect.DeepEqual(h.remote["10.44.0.0/24"].released, []string{"10.44.0.2"}) {
			t.Fatalf("not every lease was released: embedded=%v remote=%v",
				h.embedded.released, h.remote)
		}
		for _, gw := range []string{"gw-a", "gw-b"} {
			for _, kind := range []string{"peer_remove", "firewall_remove"} {
				found := false
				for _, e := range h.gateways.enqueued {
					if e.gatewayID == gw && e.kind == kind {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: missing %s in %+v", gw, kind, h.gateways.enqueued)
				}
			}
		}
	}

	t.Run("admin revoke", func(t *testing.T) {
		h := newDestinationHarness(t, nil, twoTestGateways(), leases)
		h.store.sessionPeers["s1"] = peers
		resp, out := doWithHeaders(t, http.MethodPost, h.ts.URL+"/admin/sessions/revoke",
			`{"session_id":"s1"}`, "", testAdminHeaders(t))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("revoke = %d: %v", resp.StatusCode, out)
		}
		assertCleanup(t, h)
	})

	t.Run("client disconnect", func(t *testing.T) {
		h := newDestinationHarness(t, nil, twoTestGateways(), leases)
		h.store.sessionPeers["s1"] = peers
		resp, out := doWithHeaders(t, http.MethodDelete, h.ts.URL+"/sessions/current",
			`{"public_key":"cli-key","assigned_ip":"10.43.0.2/32"}`, "tok", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("disconnect = %d: %v", resp.StatusCode, out)
		}
		assertCleanup(t, h)
	})
}
