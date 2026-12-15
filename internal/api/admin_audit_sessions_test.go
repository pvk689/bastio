package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/store"
)

func getAdminJSON(t *testing.T, url string, headers map[string]string) (int, []map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAdminSessionsExposesUserPeersAndRevocation(t *testing.T) {
	ps := newMemStore()
	now := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)
	revokedAt := now.Add(-5 * time.Minute)
	ps.sessionList = []store.SessionRow{{
		ID:              "s1",
		UserID:          "u1",
		UserEmail:       "alice@example.com",
		UserDisplayName: "Alice Example",
		UserStatus:      "active",
		IssuedAt:        now.Add(-time.Hour),
		ExpiresAt:       now.Add(7 * time.Hour),
		Revoked:         true,
		RevokedAt:       &revokedAt,
		PeerIP:          "10.42.0.2",
		PolicyVersion:   42,
		Peers: []store.SessionPeerInfo{{
			ID: "peer-1", PublicKey: "pubkey-1", AssignedIP: "10.42.0.2",
			AssignedIPv6: "fd00:7670:6e00::a2a:2", GatewayID: "gw-1",
			GatewayName: "dev-gw", GatewayRegion: "eu", GatewayStatus: "online", CreatedAt: now,
		}, {
			ID: "peer-2", PublicKey: "pubkey-1", AssignedIP: "10.43.0.2",
			AssignedIPv6: "fd00:7670:6e00::a2b:2",
		}},
	}}
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	status, _ := getAdminJSON(t, ts.URL+"/admin/sessions", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated sessions status = %d, want 401", status)
	}
	status, rows := getAdminJSON(t, ts.URL+"/admin/sessions?limit=120", testAdminHeaders(t))
	if status != http.StatusOK || len(rows) != 1 {
		t.Fatalf("sessions status=%d rows=%v", status, rows)
	}
	// Existing field names stay for backward compatibility (e2e reads "ID").
	row := rows[0]
	if row["ID"] != "s1" || row["UserEmail"] != "alice@example.com" ||
		row["UserDisplayName"] != "Alice Example" || row["UserStatus"] != "active" ||
		row["Revoked"] != true || row["RevokedAt"] == nil || row["PeerIP"] != "10.42.0.2" ||
		row["PolicyVersion"] != float64(42) {
		t.Fatalf("session shape = %v", row)
	}
	peers, _ := row["Peers"].([]any)
	if len(peers) != 2 {
		t.Fatalf("session peers = %v", row["Peers"])
	}
	first, _ := peers[0].(map[string]any)
	if first["AssignedIPv6"] != "fd00:7670:6e00::a2a:2" || first["GatewayName"] != "dev-gw" ||
		first["GatewayStatus"] != "online" || first["PublicKey"] != "pubkey-1" {
		t.Fatalf("session peer shape = %v", first)
	}
	if ps.limitSeen != 120 {
		t.Fatalf("limit passed to store = %d, want 120", ps.limitSeen)
	}
}

func TestAdminAuditFiltersAndActorIdentity(t *testing.T) {
	ps := newMemStore()
	now := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)
	ps.auditRows = []store.AuditRow{{
		ID: 7, Actor: "admin-user", ActorEmail: "admin@example.com", ActorName: "Admin Example",
		Action: "rule.update", Target: "rule-1",
		Metadata:  json.RawMessage(`{"name":"office","via":"admin_jwt","source_ip":"203.0.113.7"}`),
		CreatedAt: now,
	}}
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	status, _ := getAdminJSON(t, ts.URL+"/admin/audit", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated audit status = %d, want 401", status)
	}

	from := "2026-12-14T00:00:00Z"
	to := "2026-12-16T00:00:00Z"
	url := ts.URL + "/admin/audit?action=rule.update&actor=admin%40example.com&target=rule&from=" +
		from + "&to=" + to + "&before=99&limit=25"
	status, rows := getAdminJSON(t, url, testAdminHeaders(t))
	if status != http.StatusOK || len(rows) != 1 {
		t.Fatalf("audit status=%d rows=%v", status, rows)
	}
	if ps.auditFilter == nil {
		t.Fatal("store AuditQuery was not called")
	}
	f := ps.auditFilter
	wantFrom := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	if f.Action != "rule.update" || f.Actor != "admin@example.com" || f.Target != "rule" ||
		f.Before != 99 || f.Limit != 25 || !f.From.Equal(wantFrom) || !f.To.Equal(wantTo) {
		t.Fatalf("audit filter = %+v", f)
	}
	row := rows[0]
	if row["ActorEmail"] != "admin@example.com" || row["ActorName"] != "Admin Example" ||
		row["Action"] != "rule.update" || row["Target"] != "rule-1" {
		t.Fatalf("audit row shape = %v", row)
	}
	meta, _ := row["Metadata"].(map[string]any)
	if meta["via"] != "admin_jwt" || meta["source_ip"] != "203.0.113.7" {
		t.Fatalf("audit metadata = %v", meta)
	}

	for _, tc := range []string{
		"?from=not-a-date",
		"?to=15-12-2026",
		"?before=-1",
		"?from=2026-12-16T00:00:00Z&to=2026-12-15T00:00:00Z",
	} {
		status, _ := getAdminJSON(t, ts.URL+"/admin/audit"+tc, testAdminHeaders(t))
		if status != http.StatusBadRequest {
			t.Errorf("audit %s status = %d, want 400", tc, status)
		}
	}
}
