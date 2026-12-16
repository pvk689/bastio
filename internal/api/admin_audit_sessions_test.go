package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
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

func getAdminAudit(t *testing.T, url string, headers map[string]string) (int, http.Header, []map[string]any) {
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
	return resp.StatusCode, resp.Header, out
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
			Telemetry: &store.PeerTelemetry{RXBytes: 12, TXBytes: 34, ObservedAt: now},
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
	telemetry, ok := first["Telemetry"].(map[string]any)
	if !ok || telemetry["RXBytes"] != float64(12) || telemetry["TXBytes"] != float64(34) {
		t.Fatalf("optional telemetry missing: %v", first)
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
		Metadata:  json.RawMessage(`{"name":"office","via":"admin_jwt","source_ip":"203.0.113.7","outcome":"success"}`),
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
	url := ts.URL + "/admin/audit?action=rule.update&actor=admin%40example.com&target=rule&outcome=success&from=" +
		from + "&to=" + to + "&before=99&limit=25"
	status, header, rows := getAdminAudit(t, url, testAdminHeaders(t))
	if status != http.StatusOK || len(rows) != 1 {
		t.Fatalf("audit status=%d rows=%v", status, rows)
	}
	if got := header.Get("X-Audit-Has-More"); got != "false" {
		t.Fatalf("X-Audit-Has-More = %q, want false", got)
	}
	if ps.auditFilter == nil {
		t.Fatal("store AuditQuery was not called")
	}
	f := ps.auditFilter
	wantFrom := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	// The handler asks the store for one extra row (limit+1) to compute has_more.
	if f.Action != "rule.update" || f.Actor != "admin@example.com" || f.Target != "rule" || f.Outcome != "success" ||
		f.Before != 99 || f.Limit != 26 || !f.From.Equal(wantFrom) || !f.To.Equal(wantTo) {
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
		"?outcome=maybe",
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

func TestAdminAuditDateOnlyToCoversWholeUTCDay(t *testing.T) {
	ps := newMemStore()
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	status, _, _ := getAdminAudit(t, ts.URL+"/admin/audit?from=2026-12-15&to=2026-12-15", testAdminHeaders(t))
	if status != http.StatusOK {
		t.Fatalf("date-only audit status = %d, want 200", status)
	}
	f := ps.auditFilter
	if f == nil {
		t.Fatal("store AuditQuery was not called")
	}
	wantFrom := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 12, 15, 23, 59, 59, 999999999, time.UTC)
	if !f.From.Equal(wantFrom) {
		t.Errorf("from = %s, want %s", f.From, wantFrom)
	}
	if !f.To.Equal(wantTo) {
		t.Errorf("to = %s, want inclusive end of UTC day %s", f.To, wantTo)
	}
	// An RFC3339 upper bound is still exact, not expanded to end of day.
	status, _, _ = getAdminAudit(t, ts.URL+"/admin/audit?to=2026-12-15T12:00:00Z", testAdminHeaders(t))
	if status != http.StatusOK || ps.auditFilter == nil || !ps.auditFilter.To.Equal(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("exact RFC3339 to was altered: status=%d filter=%+v", status, ps.auditFilter)
	}
	status, _, _ = getAdminAudit(t, ts.URL+"/admin/audit?from=2026-12-16&to=2026-12-15", testAdminHeaders(t))
	if status != http.StatusBadRequest {
		t.Fatalf("inverted date range status = %d, want 400", status)
	}
}

func TestAdminAuditHasMoreHeader(t *testing.T) {
	ps := newMemStore()
	ps.auditRows = []store.AuditRow{
		{ID: 2, Action: "rule.update", Target: "r2"},
		{ID: 1, Action: "rule.create", Target: "r1"},
	}
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	// Total equals limit exactly: must NOT claim there are older events.
	status, header, rows := getAdminAudit(t, ts.URL+"/admin/audit?limit=2", testAdminHeaders(t))
	if status != http.StatusOK || len(rows) != 2 || header.Get("X-Audit-Has-More") != "false" {
		t.Fatalf("exact multiple page: status=%d rows=%d header=%q", status, len(rows), header.Get("X-Audit-Has-More"))
	}
	// limit=1 returns one row but there is a second row, so has_more is true.
	status, header, rows = getAdminAudit(t, ts.URL+"/admin/audit?limit=1", testAdminHeaders(t))
	if status != http.StatusOK || len(rows) != 1 || rows[0]["ID"] != float64(2) ||
		header.Get("X-Audit-Has-More") != "true" {
		t.Fatalf("truncated page: status=%d rows=%v header=%q", status, rows, header.Get("X-Audit-Has-More"))
	}
	if ps.auditFilter == nil || ps.auditFilter.Limit != 2 {
		t.Fatalf("probe limit passed to store = %+v, want 2", ps.auditFilter)
	}
}

func TestSessionAuditMetadataHasRequestSourceWithoutAdminVia(t *testing.T) {
	cfg := testAdminConfig()
	ps := allowAllStore()
	ps.sessionByHash[tokenHash("tok")] = "s1"
	a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}}
	s := New(cfg, a, ps, &recordingIPAM{}, peer.NewFakeManager(), peer.NewNoopFirewall(), "serverpub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions",
		`{"public_key":"`+key.PublicKey().String()+`"}`, "tok",
		map[string]string{"User-Agent": "bastio-session-create/1.0"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create status = %d: %v", resp.StatusCode, out)
	}
	resp, out = doWithHeaders(t, http.MethodDelete, ts.URL+"/sessions/current",
		`{"keep_session":true}`, "tok",
		map[string]string{"User-Agent": "bastio-session-replace/2.0"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replace status = %d: %v", resp.StatusCode, out)
	}
	resp, out = doWithHeaders(t, http.MethodDelete, ts.URL+"/sessions/current",
		`{}`, "tok",
		map[string]string{"User-Agent": "bastio-session-delete/3.0"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d: %v", resp.StatusCode, out)
	}

	cases := map[string]string{
		"session.create":  "bastio-session-create/1.0",
		"session.replace": "bastio-session-replace/2.0",
		"session.delete":  "bastio-session-delete/3.0",
	}
	for i, action := range ps.audits {
		wantUA, ok := cases[action]
		if !ok {
			continue
		}
		m := ps.auditMetas[i]
		if m["source_ip"] != "127.0.0.1" {
			t.Errorf("%s source_ip = %v, want 127.0.0.1", action, m["source_ip"])
		}
		if m["user_agent"] != wantUA {
			t.Errorf("%s user_agent = %v, want %q", action, m["user_agent"], wantUA)
		}
		if _, hasVia := m["via"]; hasVia {
			t.Errorf("%s must not record admin via metadata: %v", action, m)
		}
		if ps.auditActors[i] != "u1" {
			t.Errorf("%s actor = %q, want u1", action, ps.auditActors[i])
		}
		delete(cases, action)
	}
	if len(cases) != 0 {
		t.Fatalf("missing session audit actions: %v (audits=%v)", cases, ps.audits)
	}
}

func TestAuditRequestMetaTruncatesUserAgentAndIgnoresUntrustedForwarding(t *testing.T) {
	s := &Server{} // no trusted proxies configured
	r := httptest.NewRequest(http.MethodPost, "/admin/rules", nil)
	r.RemoteAddr = "203.0.113.50:5000"
	r.Header.Set("X-Forwarded-For", "9.9.9.9")
	r.Header.Set("X-Real-IP", "8.8.8.8")
	longUA := strings.Repeat("界", maxAuditUserAgent+40)
	r.Header.Set("User-Agent", longUA)

	if got := s.requestIP(r); got != "203.0.113.50" {
		t.Fatalf("requestIP = %q, want direct peer 203.0.113.50", got)
	}
	meta := s.auditRequestMeta(r)
	if meta["source_ip"] != "203.0.113.50" {
		t.Fatalf("source_ip = %v, untrusted forwarding headers must be ignored", meta["source_ip"])
	}
	ua, _ := meta["user_agent"].(string)
	if !utf8.ValidString(ua) {
		t.Fatalf("truncated user agent is not valid UTF-8: %q", ua)
	}
	if utf8.RuneCountInString(ua) != maxAuditUserAgent+1 || !strings.HasSuffix(ua, "…") {
		t.Fatalf("truncated user agent rune count = %d (suffix ok=%v), want %d + ellipsis",
			utf8.RuneCountInString(ua), strings.HasSuffix(ua, "…"), maxAuditUserAgent)
	}
	if !strings.HasPrefix(ua, strings.Repeat("界", maxAuditUserAgent)) {
		t.Fatal("truncated user agent did not keep the first 256 runes")
	}

	// A configured trusted proxy does supply the real client address (right-most
	// untrusted X-Forwarded-For entry), adapted to the existing rate-limit rule.
	trusted := &Server{trustedProxies: []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}}
	r2 := httptest.NewRequest(http.MethodPost, "/admin/rules", nil)
	r2.RemoteAddr = "172.18.0.5:4000"
	r2.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.7")
	if got := trusted.auditRequestMeta(r2)["source_ip"]; got != "203.0.113.7" {
		t.Fatalf("trusted proxy source_ip = %v, want 203.0.113.7", got)
	}
}
