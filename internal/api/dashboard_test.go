package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/store"
)

type dashboardCountsStore struct {
	*memStore
	counts store.DashboardCounts
}

func (m *dashboardCountsStore) DashboardCounts(context.Context) (store.DashboardCounts, error) {
	return m.counts, nil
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
