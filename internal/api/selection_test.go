package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func postSessionWithSelection(t *testing.T, url, publicKey string, gateways []string) (int, sessionResponse, map[string]any) {
	t.Helper()
	body := map[string]any{"public_key": publicKey}
	if gateways != nil {
		body["gateways"] = gateways
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(raw)))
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
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var typed sessionResponse
	if err := json.Unmarshal(data, &typed); err != nil {
		t.Fatalf("decode session response: %v (%s)", err, data)
	}
	var flat map[string]any
	if err := json.Unmarshal(data, &flat); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, typed, flat
}

func selectionLeases() map[string]string {
	return map[string]string{
		"10.42.0.0/24": "10.42.0.2",
		"10.43.0.0/24": "10.43.0.2",
		"10.44.0.0/24": "10.44.0.2",
	}
}

func gatewayNames(profiles []SessionProfile) []string {
	out := make([]string, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, p.GatewayName)
	}
	return out
}

func profileDests(profiles []SessionProfile) []string {
	var out []string
	for _, p := range profiles {
		out = append(out, p.AllowedIPs...)
	}
	return out
}

func TestSessionSelectionExplicitOne(t *testing.T) {
	h := newDestinationHarness(t, splitRule(), twoTestGateways(), selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, body, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), []string{"a"})
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if len(body.Profiles) != 1 || body.Profiles[0].GatewayName != "a" {
		t.Fatalf("profiles = %+v, want only gateway a", body.Profiles)
	}
	if got := profileDests(body.Profiles); len(got) != 1 || got[0] != "10.29.0.0/16" {
		t.Fatalf("allowed destinations = %v", got)
	}
	if !body.Selection || out["selection"] != true {
		t.Fatalf("selection capability marker missing: %v", out)
	}
	if len(h.store.inserted) != 1 || h.store.inserted[0].GatewayID != "gw-a" {
		t.Fatalf("inserted peers = %+v", h.store.inserted)
	}
}

func TestSessionSelectionExplicitTwoDropsTheRest(t *testing.T) {
	h := newDestinationHarness(t, splitRule("10.67.0.0/16"), twoTestGateways(), selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, body, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), []string{"a", "b"})
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if got := gatewayNames(body.Profiles); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("profiles = %v, want [a b]", got)
	}
	for _, p := range body.Profiles {
		for _, dest := range p.AllowedIPs {
			if dest == "10.67.0.0/16" {
				t.Fatalf("uncovered destination leaked into a selected profile: %+v", p)
			}
		}
	}
	for _, p := range body.Profiles {
		if p.GatewayName == "embedded" {
			t.Fatalf("embedded profile returned without being selected: %+v", body.Profiles)
		}
	}
}

func TestSessionSelectionUnknownGateway(t *testing.T) {
	h := newDestinationHarness(t, splitRule(), twoTestGateways(), selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, _, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), []string{"does-not-exist"})
	if status != http.StatusBadRequest || out["error"] != "unknown_gateway" {
		t.Fatalf("status = %d, body = %v", status, out)
	}
	if len(h.store.inserted) != 0 {
		t.Fatalf("unknown gateway still created peers: %+v", h.store.inserted)
	}
}

func TestSessionSelectionOutsidePolicy(t *testing.T) {
	rule := []policy.Rule{{ID: "only-a", Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}, Destinations: []string{"10.29.0.0/16"}}}
	h := newDestinationHarness(t, rule, twoTestGateways(), selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, _, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), []string{"b"})
	if status != http.StatusForbidden || out["error"] != "gateway_not_allowed" {
		t.Fatalf("status = %d, body = %v", status, out)
	}
	if len(h.store.inserted) != 0 {
		t.Fatalf("out-of-policy gateway still created peers: %+v", h.store.inserted)
	}
}

func TestSessionAutoConnectSelectsOnlyOptedInGateways(t *testing.T) {
	gateways := twoTestGateways()
	gateways[0].AutoConnect = true
	gateways[1].AutoConnect = false
	h := newDestinationHarness(t, splitRule("10.67.0.0/16"), gateways, selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, body, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if got := gatewayNames(body.Profiles); len(got) != 2 || got[0] != "a" || got[1] != "embedded" {
		t.Fatalf("auto profiles = %v, want [a embedded]", got)
	}
	dests := strings.Join(profileDests(body.Profiles), ",")
	if strings.Contains(dests, "10.57.0.0/16") {
		t.Fatalf("gateway without auto_connect was used: %s", dests)
	}
	if !strings.Contains(dests, "10.67.0.0/16") {
		t.Fatalf("embedded remainder missing: %s", dests)
	}
}

func TestSessionNoAutoGatewayIsDroppedNotEmbedded(t *testing.T) {
	gateways := twoTestGateways()
	gateways[0].AutoConnect = false
	gateways[1].AutoConnect = false
	h := newDestinationHarness(t, splitRule(), gateways, selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, _, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), nil)
	if status != http.StatusConflict || out["error"] != "no_auto_gateway" {
		t.Fatalf("status = %d, body = %v", status, out)
	}
	msg, _ := out["error_description"].(string)
	if !strings.Contains(msg, "bastio gateways") || !strings.Contains(msg, "--gateway") {
		t.Fatalf("error hint missing: %q", msg)
	}
	if len(h.store.inserted) != 0 {
		t.Fatalf("no-auto error still created peers: %+v", h.store.inserted)
	}
}

func TestSessionUnselectedDestinationsAreDroppedNotSentToEmbedded(t *testing.T) {
	gateways := twoTestGateways()
	gateways[0].AutoConnect = true
	gateways[1].AutoConnect = false
	// b serves 10.57 and is not opted in. The rule covers exactly a + b, so
	// there is no genuine embedded remainder: 10.57 must disappear instead of
	// falling back to embedded.
	h := newDestinationHarness(t, splitRule(), gateways, selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, body, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if got := gatewayNames(body.Profiles); len(got) != 1 || got[0] != "a" {
		t.Fatalf("profiles = %v, want only a", got)
	}
	for _, d := range profileDests(body.Profiles) {
		if d == "10.57.0.0/16" {
			t.Fatalf("unselected destination was routed somewhere: %v", profileDests(body.Profiles))
		}
	}
}

func TestSessionSelectionExplicitEmbedded(t *testing.T) {
	h := newDestinationHarness(t, splitRule("10.67.0.0/16"), twoTestGateways(), selectionLeases())
	key, _ := wgtypes.GeneratePrivateKey()
	status, body, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), []string{"embedded"})
	if status != http.StatusOK {
		t.Fatalf("status = %d: %v", status, out)
	}
	if len(body.Profiles) != 1 || body.Profiles[0].GatewayName != "embedded" {
		t.Fatalf("profiles = %+v, want only embedded", body.Profiles)
	}
	if got := profileDests(body.Profiles); len(got) != 1 || got[0] != "10.67.0.0/16" {
		t.Fatalf("embedded covered = %v, want only the undeclared remainder", got)
	}
}

func TestFullTunnelSelectionUsesAutoOrDefault(t *testing.T) {
	full := []policy.Rule{{ID: "full", Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}, FullTunnel: true}}
	gateways := twoTestGateways()
	gateways[0].AutoConnect = false
	gateways[1].AutoConnect = true
	h := newDestinationHarness(t, full, gateways, selectionLeases())

	key, _ := wgtypes.GeneratePrivateKey()
	status, body, out := postSessionWithSelection(t, h.ts.URL+"/sessions", key.PublicKey().String(), nil)
	if status != http.StatusOK {
		t.Fatalf("auto full tunnel status = %d: %v", status, out)
	}
	if len(body.Profiles) != 1 || body.Profiles[0].GatewayName != "b" {
		t.Fatalf("auto full tunnel profiles = %+v, want gateway b only", body.Profiles)
	}
	if !body.Selection {
		t.Fatal("selection marker missing on full tunnel")
	}

	h2 := newDestinationHarness(t, full, twoTestGateways(), selectionLeases())
	key2, _ := wgtypes.GeneratePrivateKey()
	status, body, out = postSessionWithSelection(t, h2.ts.URL+"/sessions", key2.PublicKey().String(), []string{"a", "b"})
	if status != http.StatusOK {
		t.Fatalf("explicit full tunnel status = %d: %v", status, out)
	}
	if len(body.Profiles) != 1 {
		t.Fatalf("full tunnel with a selection returned %d profiles, want exactly one", len(body.Profiles))
	}
	if got := body.Profiles[0].GatewayName; got != "a" {
		t.Fatalf("full tunnel selection profile = %q, want the first usable selected gateway a", got)
	}
	if !strings.Contains(strings.Join(body.Profiles[0].AllowedIPs, ","), "0.0.0.0/0") {
		t.Fatalf("full tunnel AllowedIPs = %v", body.Profiles[0].AllowedIPs)
	}

	h3 := newDestinationHarness(t, full, twoTestGateways(), selectionLeases())
	key3, _ := wgtypes.GeneratePrivateKey()
	status, body, out = postSessionWithSelection(t, h3.ts.URL+"/sessions", key3.PublicKey().String(), []string{"embedded"})
	if status != http.StatusOK {
		t.Fatalf("embedded full tunnel status = %d: %v", status, out)
	}
	if len(body.Profiles) != 1 || body.Profiles[0].GatewayName != "embedded" {
		t.Fatalf("embedded full tunnel profiles = %+v, want exactly embedded", body.Profiles)
	}
}

func TestAdminGatewayAutoConnectToggleAudit(t *testing.T) {
	cfg := testAdminConfig()
	ps := newMemStore()
	gs := newFakeGatewayStore()
	gs.gateways["gtok"] = store.Gateway{ID: "11111111-1111-1111-1111-111111111111", Name: "a", Region: "ap",
		Endpoint: "a.example.com:51820", PublicKey: "pub-a", Subnet: "10.43.0.0/24",
		Interface: "wgA", Destinations: []string{"10.29.0.0/16"}, Status: "online", LastSeen: time.Now()}
	s := New(cfg, &fakeAuth{}, ps, &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/gateways/11111111-1111-1111-1111-111111111111",
		`{"auto_connect":true}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusOK || out["auto_connect"] != true {
		t.Fatalf("toggle status = %d, body = %v", resp.StatusCode, out)
	}
	if len(gs.autoConnectCalls) != 1 || gs.autoConnectCalls[0][0] != "11111111-1111-1111-1111-111111111111" || gs.autoConnectCalls[0][1] != true {
		t.Fatalf("SetAutoConnect calls = %+v", gs.autoConnectCalls)
	}
	if gs.gateways["gtok"].AutoConnect != true {
		t.Fatal("gateway flag not updated")
	}

	list, err := http.Get(ts.URL + "/admin/gateways")
	if err != nil {
		t.Fatal(err)
	}
	raw := new(strings.Builder)
	_, _ = io.Copy(raw, list.Body)
	list.Body.Close()
	if list.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin list without JWT = %d, want 401", list.StatusCode)
	}
	resp, _ = doWithHeaders(t, http.MethodGet, ts.URL+"/admin/gateways", "", "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin list status = %d", resp.StatusCode)
	}
	authed, err := http.NewRequest(http.MethodGet, ts.URL+"/admin/gateways", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range testAdminHeaders(t) {
		authed.Header.Set(k, v)
	}
	listResp, err := http.DefaultClient.Do(authed)
	if err != nil {
		t.Fatal(err)
	}
	raw.Reset()
	_, _ = io.Copy(raw, listResp.Body)
	listResp.Body.Close()
	if !strings.Contains(raw.String(), `"AutoConnect":true`) {
		t.Fatalf("GET /admin/gateways does not expose AutoConnect: %s", raw.String())
	}

	foundAudit := false
	for i, action := range ps.audits {
		if action == "gateway.auto_connect" {
			foundAudit = true
			if ps.auditActors[i] != "admin-user" {
				t.Errorf("audit actor = %q", ps.auditActors[i])
			}
			if ps.auditMetas[i]["via"] != "admin_jwt" || ps.auditMetas[i]["auto_connect"] != true {
				t.Errorf("audit metadata = %v", ps.auditMetas[i])
			}
		}
	}
	if !foundAudit {
		t.Fatalf("missing gateway.auto_connect audit event: %v", ps.audits)
	}

	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/gateways/11111111-1111-1111-1111-111111111111",
		`{}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_request" {
		t.Fatalf("missing auto_connect: status = %d, body = %v", resp.StatusCode, out)
	}
	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/gateways/22222222-2222-2222-2222-222222222222",
		`{"auto_connect":false}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown gateway: status = %d, body = %v", resp.StatusCode, out)
	}
	resp, _ = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/gateways/11111111-1111-1111-1111-111111111111",
		`{"auto_connect":false}`, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("toggle without admin JWT = %d, want 401", resp.StatusCode)
	}
}

func TestSessionGatewaysListOnlyReachableGateways(t *testing.T) {
	gateways := twoTestGateways()
	gateways[0].AutoConnect = true
	gateways[1].AutoConnect = false
	gateways = append(gateways, store.Gateway{
		ID: "gw-c", Name: "c", Region: "other", Endpoint: "c.example.com:51820",
		PublicKey: "pub-c", Subnet: "10.45.0.0/24", Interface: "wgC",
		Destinations: []string{"10.88.0.0/16"}, Status: "online", LastSeen: time.Now(),
	})
	h := newDestinationHarness(t, splitRule("10.67.0.0/16"), gateways, selectionLeases())

	req, _ := http.NewRequest(http.MethodGet, h.ts.URL+"/sessions/gateways", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, raw)
	}
	var out struct {
		Gateways  []gatewayOption `json:"gateways"`
		Selection bool            `json:"selection"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Selection {
		t.Fatal("selection capability marker missing")
	}
	byName := map[string]gatewayOption{}
	for _, g := range out.Gateways {
		byName[g.Name] = g
	}
	if _, ok := byName["c"]; ok {
		t.Fatalf("gateway outside the user's policy leaked: %+v", out.Gateways)
	}
	if got := byName["a"]; !got.AutoConnect || strings.Join(got.Covered, ",") != "10.29.0.0/16" {
		t.Fatalf("gateway a = %+v", got)
	}
	if got := byName["b"]; got.AutoConnect || strings.Join(got.Covered, ",") != "10.57.0.0/16" {
		t.Fatalf("gateway b = %+v", got)
	}
	if got := byName["embedded"]; strings.Join(got.Covered, ",") != "10.67.0.0/16" {
		t.Fatalf("embedded = %+v, want the undeclared remainder", got)
	}

	unauth, err := http.Get(h.ts.URL + "/sessions/gateways")
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauth.StatusCode)
	}
}
