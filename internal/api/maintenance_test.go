package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
)

func localGroupStore() *memStore {
	ps := newMemStore()
	ps.groups = []store.GroupRow{{ID: "g-local", Name: "ops", Source: "local"}}
	ps.activePeers = []store.ActivePeer{{
		SessionID: "s1", UserID: "u1", PublicKey: "peerkey", IP: "10.42.0.2/32",
		Groups: []string{"ops"}, Posture: map[string]string{},
		ExpiresAt: time.Now().Add(time.Hour),
	}}
	ps.rules = []policy.Rule{{ID: "r1", Name: "ops-access", Priority: 10, Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Groups: []string{"ops"}}, Destinations: []string{"10.10.0.0/16"}}}
	return ps
}

// removing a user from a group, renaming or deleting the group must
// re-apply the live peers' firewall at once.
func TestGroupMutationsReconcile(t *testing.T) {
	ps := localGroupStore()
	fw := &recordingFirewall{}
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, peer.NewFakeManager(), fw, "pub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	before := len(fw.synced)
	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/g-local/members",
		`{"user_ids":[]}`, "", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set members = %d %v", resp.StatusCode, out)
	}
	if len(fw.synced) != before+1 {
		t.Fatalf("members change did not reconcile the firewall (syncs %d -> %d)", before, len(fw.synced))
	}

	// Rename / delete of a group that a rule references is refused (the rule
	// matches the group by NAME and would silently stop applying).
	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/g-local",
		`{"name":"renamed","source":"local"}`, "", headers)
	if resp.StatusCode != http.StatusConflict || out["error"] != "group_in_use" {
		t.Fatalf("rename of a referenced group = %d %v, want 409 group_in_use", resp.StatusCode, out)
	}
	resp, out = doWithHeaders(t, http.MethodDelete, ts.URL+"/admin/groups/g-local", "", "", headers)
	if resp.StatusCode != http.StatusConflict || out["error"] != "group_in_use" {
		t.Fatalf("delete of a referenced group = %d %v, want 409 group_in_use", resp.StatusCode, out)
	}

	// An unreferenced group may be renamed and the change reconciles.
	ps.rules = nil
	before = len(fw.synced)
	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/g-local",
		`{"name":"renamed","source":"local"}`, "", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename unreferenced = %d %v", resp.StatusCode, out)
	}
	if len(fw.synced) != before+1 {
		t.Fatal("rename did not reconcile")
	}
	before = len(fw.synced)
	resp, _ = doWithHeaders(t, http.MethodDelete, ts.URL+"/admin/groups/g-local", "", "", headers)
	if resp.StatusCode != http.StatusOK || len(fw.synced) != before+1 {
		t.Fatalf("delete status %d, syncs %d -> %d", resp.StatusCode, before, len(fw.synced))
	}
}

// The user policy version must move when only the user's membership changes.
func TestStreamVersionChangesOnMembership(t *testing.T) {
	rules := []policy.Rule{{ID: "r1", Name: "ops", Priority: 10, Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Groups: []string{"ops"}}, Destinations: []string{"10.10.0.0/16"}}}
	in := policy.Input{UserID: "u1", Rules: rules, DefaultAction: "deny", Groups: []string{"ops"}}
	with, err := policy.Aggregate(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Groups = nil
	without, err := policy.Aggregate(in)
	if err != nil {
		t.Fatal(err)
	}
	if with.Version != without.Version {
		t.Fatal("test premise: the rule hash alone does not see membership")
	}
	if policy.UserVersion(with) == policy.UserVersion(without) {
		t.Fatal("UserVersion must change when the user leaves the group")
	}
}

func windowedRule() []policy.Rule {
	return []policy.Rule{{ID: "r1", Name: "office-hours", Priority: 10, Effect: "allow", Enabled: true,
		Subjects:     policy.Subjects{Users: []string{"*"}},
		Destinations: []string{"10.10.0.0/16"},
		TimeWindow:   &policy.TimeWindow{Start: "09:00", End: "17:00"}}}
}

// a time window opens and closes without any admin action; the periodic
// pass must apply it, and must NOT re-apply when nothing changed.
func TestPeriodicReconcileAppliesTimeWindow(t *testing.T) {
	ps := newMemStore()
	ps.rules = windowedRule()
	ps.activePeers = []store.ActivePeer{{
		SessionID: "s1", UserID: "u1", PublicKey: "peerkey", IP: "10.42.0.2/32",
		Posture: map[string]string{}, ExpiresAt: time.Now().Add(time.Hour),
	}}
	fw := &recordingFirewall{}
	ipam := &recordingIPAM{}
	s := New(testAdminConfig(), &fakeAuth{token: "t", identity: &auth.Identity{UserID: "u1"}},
		ps, ipam, peer.NewFakeManager(), fw, "pub")
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.Local) // a Thursday
	s.clock = func() time.Time { return day.Add(10 * time.Hour) }

	s.MaintenanceTick(context.Background(), time.Minute)
	if len(fw.synced) != 1 || len(fw.synced[0]) != 1 || len(fw.synced[0][0].Grants) != 1 {
		t.Fatalf("inside the window the peer must get its grant: %+v", fw.synced)
	}
	s.MaintenanceTick(context.Background(), time.Minute)
	if len(fw.synced) != 1 {
		t.Fatalf("an unchanged policy was re-applied: %d syncs", len(fw.synced))
	}
	s.clock = func() time.Time { return day.Add(20 * time.Hour) }
	s.MaintenanceTick(context.Background(), time.Minute)
	if len(fw.synced) != 2 || len(fw.synced[1][0].Grants) != 0 {
		t.Fatalf("after the window closed the grant must be revoked: %+v", fw.synced)
	}
	if len(ipam.ensured) == 0 || ipam.ensured[0] != "10.42.0.2:s1" {
		t.Fatalf("maintenance did not refresh the peer's lease: %v", ipam.ensured)
	}
}

func TestReconcileEnqueuesOnlyChangedGatewayPeers(t *testing.T) {
	ps := newMemStore()
	ps.rules = windowedRule()
	ps.activePeers = []store.ActivePeer{{
		SessionID: "s1", UserID: "u1", PublicKey: "peerkey", IP: "10.43.0.2/32", GatewayID: "gw-1",
		Posture: map[string]string{}, ExpiresAt: time.Now().Add(time.Hour),
	}}
	gs := newFakeGatewayStore()
	gs.gateways["tok"] = store.Gateway{ID: "gw-1", Name: "g", Subnet: "10.43.0.0/24"}
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	s.SetGateways(gs, nil, nil)
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.Local)
	s.clock = func() time.Time { return day.Add(10 * time.Hour) }
	count := func() int {
		n := 0
		for _, e := range gs.enqueued {
			if e.kind == "firewall_apply" {
				n++
			}
		}
		return n
	}
	s.MaintenanceTick(context.Background(), time.Minute)
	s.MaintenanceTick(context.Background(), time.Minute)
	if count() != 1 {
		t.Fatalf("firewall_apply enqueued %d times for an unchanged policy, want 1", count())
	}
	s.clock = func() time.Time { return day.Add(22 * time.Hour) }
	s.MaintenanceTick(context.Background(), time.Minute)
	if count() != 2 {
		t.Fatalf("closing the window must enqueue a revoking firewall_apply, got %d", count())
	}
}

func TestGatewayStateEndpointScopesToGateway(t *testing.T) {
	ps := newMemStore()
	ps.rules = []policy.Rule{{ID: "r1", Name: "all", Priority: 10, Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}, Destinations: []string{"10.10.0.0/16"},
		Ports: []int{443}, Protocols: []string{"tcp"}}}
	ps.activePeers = []store.ActivePeer{
		{ID: "11111111-1111-4111-8111-111111111111", SessionID: "s1", UserID: "u1", PublicKey: "k1", IP: "10.43.0.2/32", GatewayID: "gw-1", Posture: map[string]string{}},
		{ID: "22222222-2222-4222-8222-222222222222", SessionID: "s2", UserID: "u2", PublicKey: "k2", IP: "10.44.0.2/32", GatewayID: "gw-2", Posture: map[string]string{}},
		{SessionID: "s3", UserID: "u3", PublicKey: "k3", IP: "10.42.0.2/32", Posture: map[string]string{}},
	}
	gs := newFakeGatewayStore()
	gs.gateways["gwtok"] = store.Gateway{ID: "gw-1", Name: "g1", Subnet: "10.43.0.0/24"}
	gs.gateways["gwtok2"] = store.Gateway{ID: "gw-2", Name: "g2", Subnet: "10.44.0.0/24"}
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	var state struct {
		Peers []struct {
			PeerID     string   `json:"peer_id"`
			PublicKey  string   `json:"public_key"`
			AssignedIP string   `json:"assigned_ip"`
			AllowedIPs []string `json:"allowed_ips"`
		} `json:"peers"`
		Firewall []store.FirewallPayload `json:"firewall"`
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/gateway/state", nil)
	req.Header.Set("Authorization", "Bearer gwtok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("state = %d", resp.StatusCode)
	}
	if err := jsonDecode(resp, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Peers) != 1 || state.Peers[0].PeerID != "11111111-1111-4111-8111-111111111111" || state.Peers[0].PublicKey != "k1" || state.Peers[0].AssignedIP != "10.43.0.2" ||
		len(state.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("peers = %+v", state.Peers)
	}
	if len(state.Firewall) != 1 || state.Firewall[0].PublicKey != "k1" || state.Firewall[0].Version != 2 ||
		len(state.Firewall[0].Grants) != 1 || state.Firewall[0].Grants[0].Ports[0] != 443 {
		t.Fatalf("firewall = %+v", state.Firewall)
	}
	bad, _ := http.NewRequest(http.MethodGet, ts.URL+"/gateway/state", nil)
	bad.Header.Set("Authorization", "Bearer nope")
	r2, err := http.DefaultClient.Do(bad)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token = %d, want 401", r2.StatusCode)
	}
}

// bastiod's resync pushes every embedded peer (and only those) to the
// firewall and the WireGuard manager before it serves a request.
func TestSyncEmbeddedInstallsPeersAndFirewall(t *testing.T) {
	ps := newMemStore()
	ps.rules = []policy.Rule{{ID: "r1", Name: "all", Priority: 10, Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}, Destinations: []string{"10.10.0.0/16"}}}
	ps.activePeers = []store.ActivePeer{
		{ID: "11111111-1111-4111-8111-111111111111", SessionID: "s1", UserID: "u1", PublicKey: "k1", IP: "10.42.0.2/32", Posture: map[string]string{}},
		{SessionID: "s2", UserID: "u2", PublicKey: "k2", IP: "10.43.0.2/32", GatewayID: "gw-1", Posture: map[string]string{}},
	}
	fw := &recordingFirewall{}
	mgr := peer.NewFakeManager()
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, mgr, fw, "pub")
	s.SetGateways(newFakeGatewayStore(), nil, nil)
	if err := s.SyncEmbedded(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.synced) != 1 || len(fw.synced[0]) != 1 || fw.synced[0][0].IP.String() != "10.42.0.2" ||
		fw.synced[0][0].Owner != "k1" {
		t.Fatalf("embedded firewall sync = %+v", fw.synced)
	}
	peers := mgr.Peers()
	if len(peers) != 1 || peers[0].ID != "11111111-1111-4111-8111-111111111111" || peers[0].PublicKey != "k1" || len(peers[0].AllowedIPs) != 2 {
		t.Fatalf("embedded peers = %+v", peers)
	}
	// With nothing to carry it still installs the (empty) default-drop table.
	ps.activePeers = nil
	fw.synced = nil
	if err := s.SyncEmbedded(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.synced) != 1 || len(fw.synced[0]) != 0 {
		t.Fatalf("empty resync must still Sync: %+v", fw.synced)
	}
	if len(mgr.Peers()) != 0 {
		t.Fatal("peers without a row must be removed on resync")
	}
}

func TestAdminRuleRejectsBadProtocolAndDNS(t *testing.T) {
	ps := newMemStore()
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)
	for name, body := range map[string]string{
		"any protocol": `{"name":"x","effect":"allow","subjects":{"users":["*"]},"protocols":["any"]}`,
		"dns newline":  `{"name":"x","effect":"allow","subjects":{"users":["*"]},"dns":"10.0.0.53\nPostUp = id"}`,
	} {
		resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules", body, "", headers)
		if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_rule" {
			t.Errorf("%s: create = %d %v, want 400 invalid_rule", name, resp.StatusCode, out)
		}
	}
	if len(ps.created) != 0 {
		t.Fatalf("invalid rules were stored: %+v", ps.created)
	}
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules",
		`{"name":"ok","effect":"allow","subjects":{"users":["*"]},"protocols":["TCP"],"dns":"10.0.0.53, 10.0.0.54"}`, "", headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("valid rule = %d %v", resp.StatusCode, out)
	}
	if got := ps.created[0]; got.Protocols[0] != "tcp" || got.DNS != "10.0.0.53,10.0.0.54" {
		t.Fatalf("rule was not normalized before storing: %+v", got)
	}
}

const zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// Server-side validation of what is later copied into client configs.
func TestGatewayRegisterRejectsBadFields(t *testing.T) {
	cfg := testAdminConfig()
	cfg.Gateway.BootstrapToken = "bootstrap"
	gs := newFakeGatewayStore()
	s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	for name, body := range map[string]string{
		"interface injection": `{"name":"gw","endpoint":"gw.example.com:51820","public_key":"` + zeroKey + `","interface":"eth0;x"}`,
		"interface = eth0/..": `{"name":"gw","endpoint":"gw.example.com:51820","public_key":"` + zeroKey + `","interface":"../x"}`,
		"endpoint no port":    `{"name":"gw","endpoint":"gw.example.com","public_key":"` + zeroKey + `"}`,
		"endpoint bad port":   `{"name":"gw","endpoint":"gw.example.com:99999","public_key":"` + zeroKey + `"}`,
		"endpoint bad host":   `{"name":"gw","endpoint":"a b;c:51820","public_key":"` + zeroKey + `"}`,
		"public key":          `{"name":"gw","endpoint":"gw.example.com:51820","public_key":"not-a-key"}`,
		"name":                `{"name":"gw name","endpoint":"gw.example.com:51820","public_key":"` + zeroKey + `"}`,
	} {
		resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register", body, "bootstrap", nil)
		if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_request" {
			t.Errorf("%s: status = %d, body = %v, want 400 invalid_request", name, resp.StatusCode, out)
		}
	}
	if gs.registered.Name != "" {
		t.Fatalf("a rejected registration still created a gateway: %+v", gs.registered)
	}
	good := `{"name":"gw-1","endpoint":"203.0.113.7:51820","public_key":"` + zeroKey + `","subnet":"10.43.0.0/24","interface":"wg-bastio0"}`
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register", good, "bootstrap", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid registration = %d %v", resp.StatusCode, out)
	}
}

func TestGatewayNackAndAdminRebind(t *testing.T) {
	cfg := testAdminConfig()
	gs := newFakeGatewayStore()
	gs.gateways["gwtok"] = store.Gateway{ID: "gw-1", Name: "g1"}
	s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/commands/nack",
		`{"ids":[3,4],"reason":"bad payload"}`, "gwtok", nil)
	if resp.StatusCode != http.StatusOK || len(gs.nacked) != 1 || gs.nacked[0] != "gw-1:bad payload" {
		t.Fatalf("nack = %d %v %v", resp.StatusCode, out, gs.nacked)
	}
	if len(gs.nackAttempts) != 1 || gs.nackAttempts[0] != 0 {
		t.Fatalf("an agent that sends no attempts must reach the store as 0 (legacy +1): %v", gs.nackAttempts)
	}
	resp, out = doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/commands/nack",
		`{"ids":[3],"reason":"r","attempts":5}`, "gwtok", nil)
	if resp.StatusCode != http.StatusOK || len(gs.nackAttempts) != 2 || gs.nackAttempts[1] != 5 {
		t.Fatalf("nack with attempts = %d %v %v", resp.StatusCode, out, gs.nackAttempts)
	}
	for _, bad := range []string{`-1`, `1001`, `999999999`} {
		resp, _ = doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/commands/nack",
			`{"ids":[3],"attempts":`+bad+`}`, "gwtok", nil)
		if resp.StatusCode != http.StatusBadRequest || len(gs.nackAttempts) != 2 {
			t.Fatalf("attempts=%s = %d, want 400 and no store call", bad, resp.StatusCode)
		}
	}
	resp, _ = doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/commands/nack", `{"ids":[3]}`, "nope", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("nack with a bad token = %d, want 401", resp.StatusCode)
	}

	// Arming a rebind is an admin action.
	resp, _ = doWithHeaders(t, http.MethodPost, ts.URL+"/admin/gateways/gw-1/rebind", `{}`, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rebind without admin JWT = %d, want 401", resp.StatusCode)
	}
	resp, out = doWithHeaders(t, http.MethodPost, ts.URL+"/admin/gateways/gw-1/rebind", `{}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusOK || len(gs.armed) != 1 || gs.armed[0] != "gw-1" {
		t.Fatalf("arm rebind = %d %v armed=%v", resp.StatusCode, out, gs.armed)
	}
}

// gateways.destinations is NOT NULL: a registration that omits the field must
// reach the store as an empty list, not nil (which Postgres sees as NULL).
func TestGatewayRegisterWithoutDestinationsSendsEmptyList(t *testing.T) {
	cfg := testAdminConfig()
	cfg.Gateway.BootstrapToken = "bootstrap"
	gs := newFakeGatewayStore()
	s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	body := `{"name":"gw","endpoint":"gw.example.com:51820","public_key":"` + zeroKey + `","subnet":"10.43.0.0/24"}`
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register", body, "bootstrap", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register = %d %v", resp.StatusCode, out)
	}
	if gs.registered.Destinations == nil {
		t.Fatal("omitted destinations must become an empty list, not nil (NULL violates the NOT NULL column)")
	}
}
