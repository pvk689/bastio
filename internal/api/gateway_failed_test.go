package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/store"
)

const testGWUUID = "11111111-1111-1111-1111-111111111111"

func TestAdminGatewayFailedCommands(t *testing.T) {
	gs := newFakeGatewayStore()
	now := time.Now()
	for id := int64(5); id >= 1; id-- {
		gs.failed = append(gs.failed, store.FailedCommand{
			ID: id, GatewayID: testGWUUID, Kind: "bogus", Target: "10.43.0.2",
			LastError: "boom", Attempts: 5, CreatedAt: now, FailedAt: now,
		})
	}
	// another gateway's dead letter must never leak
	gs.failed = append(gs.failed, store.FailedCommand{ID: 99, GatewayID: "22222222-2222-2222-2222-222222222222", Kind: "x"})
	s := New(testAdminConfig(), &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	base := ts.URL + "/admin/gateways/" + testGWUUID + "/failed-commands"

	// no JWT -> 401, store untouched
	resp, _ := doWithHeaders(t, http.MethodGet, base, "", "", nil)
	if resp.StatusCode != http.StatusUnauthorized || gs.failedQuery[2] != 0 {
		t.Fatalf("unauthenticated: status=%d calls=%d", resp.StatusCode, gs.failedQuery[2])
	}

	// first page of 2: has_more, cursor = last id
	resp, out := doWithHeaders(t, http.MethodGet, base+"?limit=2", "", "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %v", resp.StatusCode, out)
	}
	cmds, _ := out["commands"].([]any)
	if len(cmds) != 2 || out["has_more"] != true || out["next_before"] != float64(4) {
		t.Fatalf("page1 = %v", out)
	}
	first, _ := cmds[0].(map[string]any)
	if first["id"] != float64(5) || first["target"] != "10.43.0.2" || first["last_error"] != "boom" {
		t.Fatalf("command shape = %v", first)
	}
	if _, leaked := first["payload"]; leaked {
		t.Fatalf("raw payload must not be returned: %v", first)
	}

	// last page
	_, out = doWithHeaders(t, http.MethodGet, base+"?limit=10&before=3", "", "", testAdminHeaders(t))
	cmds, _ = out["commands"].([]any)
	if len(cmds) != 2 || out["has_more"] != false || out["next_before"] != float64(0) {
		t.Fatalf("page2 = %v", out)
	}

	// limit is capped at 200 (+1 probe row)
	doWithHeaders(t, http.MethodGet, base+"?limit=100000", "", "", testAdminHeaders(t))
	if gs.failedQuery[1] != 201 {
		t.Fatalf("limit passed to store = %d, want 201", gs.failedQuery[1])
	}

	for _, tc := range []struct{ name, url string }{
		{"bad limit", base + "?limit=0"},
		{"bad before", base + "?before=-1"},
		{"bad id", ts.URL + "/admin/gateways/not-a-uuid/failed-commands"},
	} {
		resp, out := doWithHeaders(t, http.MethodGet, tc.url, "", "", testAdminHeaders(t))
		if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_request" {
			t.Fatalf("%s: status=%d %v", tc.name, resp.StatusCode, out)
		}
	}
	resp, _ = doWithHeaders(t, http.MethodGet, ts.URL+"/admin/gateways/"+testGWUUID+"/other", "", "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown sub-resource status = %d", resp.StatusCode)
	}
	// read-only: no mutating verb is routed to the resource
	resp, _ = doWithHeaders(t, http.MethodPost, base, `{}`, "", testAdminHeaders(t))
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("POST must not succeed on failed-commands")
	}
}

func TestAdminGatewaysReportsHealthByFreshness(t *testing.T) {
	gs := newFakeGatewayStore()
	now := time.Now()
	gs.gateways[testGWUUID] = store.Gateway{ID: testGWUUID, Name: "fresh", Status: "online", LastSeen: now}
	gs.gateways["22222222-2222-2222-2222-222222222222"] = store.Gateway{ID: "22222222-2222-2222-2222-222222222222", Name: "stale", Status: "online", LastSeen: now.Add(-10 * time.Minute)}
	gs.gateways["33333333-3333-3333-3333-333333333333"] = store.Gateway{ID: "33333333-3333-3333-3333-333333333333", Name: "offline", Status: "offline", LastSeen: now}
	s := New(testAdminConfig(), &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	tsrv := httptest.NewServer(s.Handler())
	t.Cleanup(tsrv.Close)
	req, _ := http.NewRequest(http.MethodGet, tsrv.URL+"/admin/gateways", nil)
	for k, v := range testAdminHeaders(t) {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got []store.Gateway
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("gateways = %d", len(got))
	}
	health := map[string]string{}
	for _, g := range got {
		health[g.Name] = g.HealthStatus
	}
	if health["fresh"] != "online" || health["stale"] != "stale" || health["offline"] != "offline" {
		t.Fatalf("health statuses = %v", health)
	}
}
