package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/store"
)

type dashboardCountsStore struct {
	*memStore
	counts store.DashboardCounts
}

func (m *dashboardCountsStore) DashboardCounts(context.Context) (store.DashboardCounts, error) {
	return m.counts, nil
}

func TestAdminSessionsPageAuthorizationValidationAndLegacyRoute(t *testing.T) {
	ps := newMemStore()
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, peer.NewFakeManager(), peer.NewNoopFirewall(), "serverpub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/admin/sessions/page", http.StatusUnauthorized},
		{"/admin/sessions/page?limit=0", http.StatusBadRequest},
		{"/admin/sessions/page?state=unknown", http.StatusBadRequest},
		{"/admin/sessions/page?gateway_id=not-a-uuid", http.StatusBadRequest},
		{"/admin/sessions/page?before=2026-12-01T00:00:00Z", http.StatusBadRequest},
		{"/admin/sessions/page?before_id=11111111-1111-1111-1111-111111111111", http.StatusBadRequest},
		{"/admin/sessions/page?before=not-a-time&before_id=bad", http.StatusBadRequest},
		{"/admin/sessions/page?limit=201", http.StatusBadRequest},
		{"/admin/sessions/page?before=2999-12-01T00:00:00Z&before_id=11111111-1111-1111-1111-111111111111", http.StatusBadRequest},
	} {
		var headers map[string]string
		if tc.want != http.StatusUnauthorized {
			headers = map[string]string{"Authorization": "Bearer " + testAdminJWT(t, "u1")}
		}
		resp, _ := doWithHeaders(t, http.MethodGet, ts.URL+tc.path, "", "", headers)
		if resp.StatusCode != tc.want {
			t.Errorf("%s status=%d want=%d", tc.path, resp.StatusCode, tc.want)
		}
		resp.Body.Close()
	}
	badUUIDCase, _ := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/sessions/page?before=2026-12-01T00:00:00Z&before_id=AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", "", "", map[string]string{"Authorization": "Bearer " + testAdminJWT(t, "u1")})
	if badUUIDCase.StatusCode != http.StatusBadRequest {
		t.Errorf("noncanonical cursor UUID status=%d", badUUIDCase.StatusCode)
	}
	badUUIDCase.Body.Close()

	_, paged := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/sessions/page?state=active", "", "", map[string]string{"Authorization": "Bearer " + testAdminJWT(t, "u1")})
	if _, ok := paged["filtered_counts"]; !ok {
		t.Fatalf("page is missing filtered state counts: %v", paged)
	}
	resp, _ := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/sessions/page?gateway_id=embedded", "", "", map[string]string{"Authorization": "Bearer " + testAdminJWT(t, "u1")})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("embedded gateway status=%d", resp.StatusCode)
	}
	resp.Body.Close()
	status, legacy := getAdminJSON(t, ts.URL+"/admin/sessions?limit=10", map[string]string{"Authorization": "Bearer " + testAdminJWT(t, "u1")})
	if status != http.StatusOK {
		t.Fatalf("legacy route changed: status=%d rows=%v", status, legacy)
	}
}

func TestAdminDashboardRequiresAdminAndUsesUnboundedCounts(t *testing.T) {
	ms := &dashboardCountsStore{memStore: newMemStore(), counts: store.DashboardCounts{
		UsersTotal: 31, UsersActive: 29, UsersDisabled: 2, SessionsActive: 17, PeersActive: 23, RulesEnabled: 8,
	}}
	gs := newFakeGatewayStore()
	gs.gateways[testGWUUID] = store.Gateway{ID: testGWUUID, Name: "fresh", Status: "online", LastSeen: time.Now(), FailedCommands: 2}
	gs.gateways["22222222-2222-2222-2222-222222222222"] = store.Gateway{ID: "22222222-2222-2222-2222-222222222222", Name: "stale", Status: "online", LastSeen: time.Now().Add(-10 * time.Minute)}
	gs.gateways["33333333-3333-3333-3333-333333333333"] = store.Gateway{ID: "33333333-3333-3333-3333-333333333333", Name: "admin-offline", Status: "offline", LastSeen: time.Now(), FailedCommands: 1}
	s := New(testAdminConfig(), &fakeAuth{}, ms, &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, _ := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/dashboard", "", "", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", resp.StatusCode)
	}
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/admin/dashboard", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range testAdminHeaders(t) {
		req.Header.Set(k, v)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var got struct {
		SnapshotAt time.Time      `json:"snapshot_at"`
		Users      map[string]int `json:"users"`
		Sessions   map[string]int `json:"sessions"`
		Gateways   map[string]int `json:"gateways"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.SnapshotAt.IsZero() || got.Users["total"] != 31 || got.Sessions["active"] != 17 || got.Sessions["peers"] != 23 {
		t.Fatalf("unexpected aggregate: %+v", got)
	}
	if got.Gateways["healthy"] != 1 || got.Gateways["stale"] != 1 || got.Gateways["offline"] != 1 || got.Gateways["failed_commands"] != 3 {
		t.Fatalf("unexpected gateway counts: %+v", got.Gateways)
	}
}

func TestGatewayHealthPresentationUsesConfiguredStaleThreshold(t *testing.T) {
	now := time.Now()
	items := []store.Gateway{
		{Status: "online", LastSeen: now},
		{Status: "online", LastSeen: now.Add(-3 * time.Minute)},
		{Status: "offline", LastSeen: now},
	}
	markGatewayHealth(items, time.Minute, now)
	if items[0].HealthStatus != "online" || items[1].HealthStatus != "stale" || items[2].HealthStatus != "offline" {
		t.Fatalf("gateway presentation statuses = %+v", items)
	}
}
