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
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/config"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// memStore implements the API's Store interface with just enough behaviour
// for handler tests.
type memStore struct {
	rules         []policy.Rule
	created       []policy.Rule
	sessionByHash map[string]string
	peerBySession map[string][2]string // public key, IP
	sessionPeers  map[string][]store.SessionPeer
	inserted      []store.SessionPeer
	deleted       []string // IPs of peer rows removed through DeletePeers
	keyOwners     map[string]string
	repaired      []string
	digests       map[string]string
	revokeErr     error
	revoked       []string
	insertErr     error
	insertErrs    []error // consumed one per InsertPeer call before insertErr
	afterInsert   func()  // runs after every InsertPeer call (models a concurrent winner)
	activePeers   []store.ActivePeer
	updated       []policy.Rule
	audits        []string
	members       map[string][]string
	groups        []store.GroupRow
	userStatus    map[string]string
	sessionStatus string
	sessionsUser  map[string][]store.SessionRow
	// emails is the users table's email column: admin rights come from the
	// BASTIO_ADMIN_EMAILS allowlist, checked against this value.
	emails         map[string]string
	auditActors    []string
	auditMetas     []map[string]any
	sessionList    []store.SessionRow
	auditRows      []store.AuditRow
	auditErr       error
	rulesErr       error
	cleanupErr     error
	statusErr      error
	statusWriteErr error
	disableErr     error
	membershipErr  error
	groupLookupErr error
	auditFilter    *store.AuditFilter
	limitSeen      int
}

func newMemStore() *memStore {
	return &memStore{
		sessionByHash: map[string]string{},
		peerBySession: map[string][2]string{},
		sessionPeers:  map[string][]store.SessionPeer{},
		keyOwners:     map[string]string{},
		members:       map[string][]string{},
		groups:        []store.GroupRow{{ID: "group-1", Name: "eng", Source: "local"}},
		userStatus:    map[string]string{},
		sessionsUser:  map[string][]store.SessionRow{},
		emails:        map[string]string{"admin-user": "admin@example.com", "u1": "admin@example.com"},
	}
}

func (m *memStore) ListRules(context.Context) ([]policy.Rule, error) { return m.rules, m.rulesErr }
func (m *memStore) GetRule(_ context.Context, id string) (policy.Rule, error) {
	for _, r := range m.rules {
		if r.ID == id {
			return r, nil
		}
	}
	return policy.Rule{}, store.ErrRuleNotFound
}
func (m *memStore) UpdateRule(_ context.Context, id string, r policy.Rule) error {
	for i := range m.rules {
		if m.rules[i].ID == id {
			r.ID = id
			m.rules[i] = r
			m.updated = append(m.updated, r)
			return nil
		}
	}
	return store.ErrRuleNotFound
}
func (m *memStore) CreateRule(_ context.Context, r policy.Rule) (string, error) {
	m.created = append(m.created, r)
	r.ID = "rule-1"
	m.rules = append(m.rules, r)
	return "rule-1", nil
}
func (m *memStore) DeleteRule(_ context.Context, id string) error {
	for i, r := range m.rules {
		if r.ID == id {
			m.rules = append(m.rules[:i], m.rules[i+1:]...)
			break
		}
	}
	return nil
}
func (m *memStore) ListUsers(context.Context) ([]store.UserRow, error) {
	return nil, nil
}
func (m *memStore) ListGroups(context.Context) ([]store.GroupRow, error) {
	if m.groupLookupErr != nil {
		return nil, m.groupLookupErr
	}
	return m.groups, nil
}
func (m *memStore) CreateGroup(_ context.Context, name, source string) (string, error) {
	return "group-1", nil
}
func (m *memStore) UpdateGroup(context.Context, string, string, string) error { return nil }
func (m *memStore) DeleteGroup(context.Context, string) error                 { return nil }
func (m *memStore) GroupMembers(_ context.Context, id string) ([]store.UserRow, error) {
	ids := m.members[id]
	out := make([]store.UserRow, 0, len(ids))
	for _, userID := range ids {
		out = append(out, store.UserRow{ID: userID, Email: userID + "@example.com"})
	}
	return out, nil
}
func (m *memStore) SetGroupMembers(_ context.Context, id string, ids []string) error {
	if m.membershipErr != nil {
		return m.membershipErr
	}
	m.members[id] = ids
	return nil
}
func (m *memStore) SetUserStatus(_ context.Context, id, status string) error {
	if m.statusWriteErr != nil {
		return m.statusWriteErr
	}
	m.userStatus[id] = status
	return nil
}
func (m *memStore) SetUserStatusAndRevokeSessions(_ context.Context, id, status string) ([]store.SessionRow, error) {
	if m.disableErr != nil {
		return nil, m.disableErr
	}
	m.userStatus[id] = status
	if status != "disabled" {
		return nil, nil
	}
	sessions := m.sessionsUser[id]
	for _, session := range sessions {
		m.revoked = append(m.revoked, session.ID)
	}
	return sessions, nil
}
func (m *memStore) UserStatus(_ context.Context, id string) (string, error) {
	if m.statusErr != nil {
		return "", m.statusErr
	}
	if status, ok := m.userStatus[id]; ok {
		return status, nil
	}
	return "active", nil
}
func (m *memStore) UserStatusForAdmin(ctx context.Context, id string) (string, error) {
	return m.UserStatus(ctx, id)
}
func (m *memStore) SessionUserStatus(_ context.Context, _ string) (string, error) {
	if m.sessionStatus != "" {
		return m.sessionStatus, nil
	}
	return "active", nil
}
func (m *memStore) SessionsByUser(_ context.Context, id string) ([]store.SessionRow, error) {
	return m.sessionsUser[id], nil
}
func (m *memStore) Sessions(_ context.Context, limit int) ([]store.SessionRow, error) {
	m.limitSeen = limit
	return m.sessionList, nil
}
func (m *memStore) SessionsPage(context.Context, store.SessionPageFilter) (store.SessionPage, error) {
	return store.SessionPage{}, nil
}
func (m *memStore) ActivePeers(context.Context) ([]store.ActivePeer, error) {
	out := make([]store.ActivePeer, len(m.activePeers))
	copy(out, m.activePeers)
	for i := range out {
		if d, ok := m.digests[peerIPText(out[i].IP)]; ok {
			out[i].FwDigest = d
		}
	}
	return out, nil
}
func (m *memStore) PeerTelemetryOwners(ctx context.Context, gatewayID string, ids []string) (map[string]store.TelemetryOwner, error) {
	out := make(map[string]store.TelemetryOwner, len(ids))
	for _, id := range ids {
		for _, p := range m.activePeers {
			if p.ID == id && p.GatewayID == gatewayID {
				out[id] = store.TelemetryOwner{PeerID: id, GatewayID: gatewayID, Active: true}
			}
		}
	}
	return out, nil
}
func (m *memStore) RevokeSession(_ context.Context, id string) error {
	m.revoked = append(m.revoked, id)
	return m.revokeErr
}
func (m *memStore) RecordAudit(_ context.Context, actor *string, action, _ string, metadata map[string]any) error {
	if m.auditErr != nil {
		return m.auditErr
	}
	m.audits = append(m.audits, action)
	if actor == nil {
		m.auditActors = append(m.auditActors, "")
	} else {
		m.auditActors = append(m.auditActors, *actor)
	}
	m.auditMetas = append(m.auditMetas, metadata)
	return nil
}
func (m *memStore) UserEmail(_ context.Context, userID string) (string, error) {
	if email, ok := m.emails[userID]; ok {
		return email, nil
	}
	if userID == "u1" {
		return "u1@example.com", nil
	}
	if userID == "admin-user" {
		return "admin@example.com", nil
	}
	return userID + "@example.com", nil
}
func (m *memStore) Audit(context.Context, int) ([]store.AuditRow, error) { return nil, nil }
func (m *memStore) AuditByAction(_ context.Context, action string, _ int) ([]store.AuditRow, error) {
	var out []store.AuditRow
	for _, a := range m.audits {
		if a == action {
			out = append(out, store.AuditRow{Action: a})
		}
	}
	return out, nil
}
func (m *memStore) AuditQuery(_ context.Context, f store.AuditFilter) ([]store.AuditRow, error) {
	copyFilter := f
	m.auditFilter = &copyFilter
	return m.auditRows, nil
}
func (m *memStore) SessionIDByTokenHash(_ context.Context, hash string) (string, error) {
	id, ok := m.sessionByHash[hash]
	if !ok {
		return "", errors.New("no session")
	}
	return id, nil
}
func (m *memStore) PeerBySessionID(_ context.Context, id string) (string, string, error) {
	p := m.peerBySession[id]
	return p[0], p[1], nil
}
func (m *memStore) PeersBySessionID(_ context.Context, id string) ([]store.SessionPeer, error) {
	if peers, ok := m.sessionPeers[id]; ok {
		return peers, nil
	}
	p := m.peerBySession[id]
	if p[0] == "" {
		return nil, nil
	}
	return []store.SessionPeer{{PublicKey: p[0], IP: p[1]}}, nil
}
func (m *memStore) InsertPeer(_ context.Context, publicKey, ip, sessionID, gatewayID string, _ int) (string, error) {
	if m.afterInsert != nil {
		defer m.afterInsert()
	}
	if len(m.insertErrs) > 0 {
		err := m.insertErrs[0]
		m.insertErrs = m.insertErrs[1:]
		if err != nil {
			return "", err
		}
	} else if m.insertErr != nil {
		return "", m.insertErr
	}
	p := store.SessionPeer{ID: "peer-1", PublicKey: publicKey, IP: ip, GatewayID: gatewayID}
	m.inserted = append(m.inserted, p)
	m.sessionPeers[sessionID] = append(m.sessionPeers[sessionID], p)
	m.keyOwners[publicKey] = sessionID
	return "peer-1", nil
}
func (m *memStore) DeletePeers(_ context.Context, sessionID string, ips []string) ([]store.SessionPeer, error) {
	if m.cleanupErr != nil {
		return nil, m.cleanupErr
	}
	rows, _ := m.PeersBySessionID(context.Background(), sessionID)
	var out, keep []store.SessionPeer
	for _, p := range rows {
		matched := false
		for _, ip := range ips {
			if strings.HasPrefix(ip, "id:") {
				matched = p.ID == strings.TrimPrefix(ip, "id:")
			} else if a, b := parsePeerIP(ip), parsePeerIP(p.IP); a != nil && b != nil && a.Equal(b) {
				matched = true
			}
		}
		if matched {
			out = append(out, p)
			m.deleted = append(m.deleted, parsePeerIP(p.IP).String())
		} else {
			keep = append(keep, p)
		}
	}
	m.sessionPeers[sessionID] = keep
	if len(keep) == 0 {
		delete(m.peerBySession, sessionID)
		delete(m.sessionPeers, sessionID)
	}
	return out, nil
}
func (m *memStore) PeerSessionByIP(_ context.Context, ip string) (string, error) {
	m.repaired = append(m.repaired, ip)
	return "", errors.New("no rows")
}
func (m *memStore) SessionIDByPeerKey(_ context.Context, key string) (string, error) {
	if owner, ok := m.keyOwners[key]; ok {
		return owner, nil
	}
	return "", errors.New("no rows")
}
func (m *memStore) SetPeerFirewallDigest(_ context.Context, ip, digest string) error {
	if m.digests == nil {
		m.digests = map[string]string{}
	}
	m.digests[peerIPText(ip)] = digest
	return nil
}

type recordingIPAM struct {
	released []string
	ensured  []string
}

func (r *recordingIPAM) Lease(context.Context, string) (net.IP, error) {
	return net.ParseIP("10.42.0.2"), nil
}
func (r *recordingIPAM) Release(_ context.Context, ip net.IP) error {
	r.released = append(r.released, ip.String())
	return nil
}
func (r *recordingIPAM) ReleaseOwned(_ context.Context, ip net.IP, _ string) error {
	r.released = append(r.released, ip.String())
	return nil
}
func (r *recordingIPAM) Ensure(_ context.Context, ip net.IP, owner string, _ time.Duration) (bool, error) {
	r.ensured = append(r.ensured, ip.String()+":"+owner)
	return true, nil
}
func (r *recordingIPAM) Reassign(context.Context, net.IP, string, string, time.Duration) error {
	return nil
}

func newHardenedServer(a *fakeAuth, ps *memStore, ipam *recordingIPAM) *httptest.Server {
	s := New(testAdminConfig(), a, ps, ipam, peer.NewFakeManager(), peer.NewNoopFirewall(), "serverpub")
	return httptest.NewServer(s.Handler())
}

func doWithHeaders(t *testing.T, method, url, body, token string, headers map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = jsonDecode(resp, &out)
	return resp, out
}

func jsonDecode(resp *http.Response, out any) error {
	return json.NewDecoder(resp.Body).Decode(out)
}

func TestDeleteSessionRejectsForeignPeer(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"foreign key", `{"public_key":"other-key"}`, http.StatusForbidden},
		{"foreign ip", `{"assigned_ip":"10.42.0.9/32"}`, http.StatusForbidden},
		{"spoofed pair", `{"public_key":"other-key","assigned_ip":"10.42.0.2/32"}`, http.StatusForbidden},
		{"own peer", `{"public_key":"my-key","assigned_ip":"10.42.0.2/32"}`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}}
			ps := newMemStore()
			ps.sessionByHash[tokenHash("tok")] = "s1"
			ps.peerBySession["s1"] = [2]string{"my-key", "10.42.0.2"}
			ipam := &recordingIPAM{}
			ts := newHardenedServer(a, ps, ipam)
			t.Cleanup(ts.Close)

			resp, _ := doWithHeaders(t, http.MethodDelete, ts.URL+"/sessions/current", tc.body, "tok", nil)
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
			if tc.want == http.StatusForbidden && a.revoked != "" {
				t.Fatalf("forbidden disconnect still revoked %q", a.revoked)
			}
			if tc.want == http.StatusOK && a.revoked != "tok" {
				t.Fatalf("own disconnect revoked %q", a.revoked)
			}
		})
	}
}

func TestDeleteSessionAcceptsInetWithPrefix(t *testing.T) {
	// PostgreSQL inet::text can include /32 even when the client state also
	// sends a prefix; both must compare as the same address.
	a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}}
	ps := newMemStore()
	ps.sessionByHash[tokenHash("tok")] = "s1"
	ps.peerBySession["s1"] = [2]string{"my-key", "10.42.0.2/32"}
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	resp, _ := doWithHeaders(t, http.MethodDelete, ts.URL+"/sessions/current",
		`{"public_key":"my-key","assigned_ip":"10.42.0.2/32"}`, "tok", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestCreateSessionRejectsExistingPeer(t *testing.T) {
	// A second connect with the same token must not lease another address or
	// create an unreachable peer (fixed in policy_store.InsertPeer too).
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}}
	ps := newMemStore()
	ps.rules = []policy.Rule{{ID: "allow", Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}}}
	ps.sessionByHash[tokenHash("tok")] = "s1"
	ps.peerBySession["s1"] = [2]string{"existing-key", "10.42.0.2"}
	ipam := &recordingIPAM{}
	ts := newHardenedServer(a, ps, ipam)
	t.Cleanup(ts.Close)
	resp, _ := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions",
		`{"public_key":"`+key.PublicKey().String()+`"}`, "tok", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	if len(ipam.released) != 0 {
		t.Fatalf("second connect leaked a lease: %v", ipam.released)
	}
}

func TestCreateSessionRollsBackOnStoreErrors(t *testing.T) {
	for _, failInsert := range []bool{false, true} {
		name := "session lookup"
		if failInsert {
			name = "insert peer"
		}
		t.Run(name, func(t *testing.T) {
			key, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}}
			ps := newMemStore()
			ps.rules = []policy.Rule{{ID: "allow", Effect: "allow", Enabled: true,
				Subjects: policy.Subjects{Users: []string{"*"}}}}
			if !failInsert {
				// No session for the token: SessionIDByTokenHash fails.
			} else {
				ps.sessionByHash[tokenHash("tok")] = "s1"
				ps.insertErr = errors.New("duplicate public key")
			}
			ipam := &recordingIPAM{}
			ts := newHardenedServer(a, ps, ipam)
			t.Cleanup(ts.Close)
			resp, _ := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions",
				`{"public_key":"`+key.PublicKey().String()+`"}`, "tok", nil)
			want := http.StatusInternalServerError
			if !failInsert {
				// Session lookup now happens before any lease is taken.
				want = http.StatusForbidden
			}
			if resp.StatusCode != want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, want)
			}
			if !failInsert {
				if len(ipam.released) != 0 {
					t.Fatalf("early session lookup leaked a lease: %v", ipam.released)
				}
				return
			}
			if len(ipam.released) != 1 || ipam.released[0] != "10.42.0.2" {
				t.Fatalf("lease not rolled back: %v", ipam.released)
			}
		})
	}
}

func TestAdminCreateRuleValidatesAndHonoursEnabled(t *testing.T) {
	a := &fakeAuth{}
	ps := newMemStore()
	ipam := &recordingIPAM{}
	ts := newHardenedServer(a, ps, ipam)
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad cidr", `{"name":"bad","effect":"allow","enabled":true,"destinations":["bogus"]}`, http.StatusBadRequest},
		{"bad port", `{"name":"bad","effect":"allow","enabled":true,"ports":[70000]}`, http.StatusBadRequest},
		{"bad time", `{"name":"bad","effect":"allow","enabled":true,"time_window":{"start":"25:00","end":"26:00"}}`, http.StatusBadRequest},
		{"bad version", `{"name":"bad","effect":"allow","enabled":true,"device_posture":{"min_client_version":"nope"}}`, http.StatusBadRequest},
		{"bad effect", `{"name":"bad","effect":"maybe","enabled":true}`, http.StatusBadRequest},
		{"disabled rule", `{"name":"off","effect":"allow","enabled":false,"subjects":{"users":["*"]}}`, http.StatusCreated},
		{"omitted enabled", `{"name":"on","effect":"allow","subjects":{"users":["*"]}}`, http.StatusCreated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules", tc.body, "", headers)
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d: %v", resp.StatusCode, tc.want, out)
			}
			if tc.want == http.StatusBadRequest && len(ps.created) != 0 {
				t.Fatalf("invalid rule was persisted: %+v", ps.created)
			}
		})
	}
	if len(ps.created) != 2 || ps.created[0].Enabled || !ps.created[1].Enabled {
		t.Fatalf("enabled values not honoured: %+v", ps.created)
	}
}

func TestAdminRevokeSessionIdempotent(t *testing.T) {
	a := &fakeAuth{}
	ps := newMemStore()
	ps.peerBySession["s1"] = [2]string{"cli-key", "10.42.0.7"}
	ipam := &recordingIPAM{}
	ts := newHardenedServer(a, ps, ipam)
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/sessions/revoke", `{"session_id":"s1"}`, "", headers)
	if resp.StatusCode != http.StatusOK || out["status"] != "revoked" {
		t.Fatalf("first revoke: %d %v", resp.StatusCode, out)
	}
	if len(ipam.released) != 1 || ipam.released[0] != "10.42.0.7" {
		t.Fatalf("IP lease not released on admin revoke: %v", ipam.released)
	}
	ps.revokeErr = store.ErrSessionAlreadyRevoked
	resp, out = doWithHeaders(t, http.MethodPost, ts.URL+"/admin/sessions/revoke", `{"session_id":"s1"}`, "", headers)
	if resp.StatusCode != http.StatusOK || out["status"] != "already_revoked" {
		t.Fatalf("second revoke: %d %v", resp.StatusCode, out)
	}
	ps.revokeErr = store.ErrSessionNotFound
	resp, _ = doWithHeaders(t, http.MethodPost, ts.URL+"/admin/sessions/revoke", `{"session_id":"missing"}`, "", headers)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing session status = %d, want 404", resp.StatusCode)
	}
	resp, _ = doWithHeaders(t, http.MethodPost, ts.URL+"/admin/sessions/revoke", `{}`, "", headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed ID status = %d, want 400", resp.StatusCode)
	}
}

// Device posture is gone: Google issues no posture claims, so a new rule must
// be rejected instead of silently denying traffic. Stored posture rules keep
// evaluating against a legacy users.device_posture value so old deployments do
// not lose access on upgrade.
func TestDevicePostureRulesAreRejectedButLegacyEvaluationWorks(t *testing.T) {
	ts := newHardenedServer(&fakeAuth{}, newMemStore(), &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules",
		`{"name":"posture","effect":"allow","subjects":{"users":["*"]},"device_posture":{"managed":"true"}}`,
		"", headers)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_rule" {
		t.Fatalf("posture rule create = %d %v, want 400 invalid_rule", resp.StatusCode, out)
	}
	if !strings.Contains(out["error_description"].(string), "device posture is not supported") {
		t.Fatalf("unexpected error text: %v", out)
	}

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	legacy := policy.Rule{ID: "r", Name: "managed-only", Priority: 10, Effect: "allow", Enabled: true,
		Subjects:      policy.Subjects{Users: []string{"*"}},
		Destinations:  []string{"10.0.0.0/8"},
		DevicePosture: map[string]string{"managed": "true"}}
	for _, tc := range []struct {
		name    string
		posture map[string]string
		want    int
	}{
		{"legacy posture allows", map[string]string{"managed": "true"}, http.StatusOK},
		{"no posture denies", map[string]string{}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1", DevicePosture: tc.posture}}
			ps := newMemStore()
			ps.rules = []policy.Rule{legacy}
			ps.sessionByHash[tokenHash("tok")] = "s1"
			ts := newHardenedServer(a, ps, &recordingIPAM{})
			t.Cleanup(ts.Close)
			// Client headers must not be able to fake posture either.
			resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions",
				`{"public_key":"`+key.PublicKey().String()+`"}`, "tok",
				map[string]string{"X-Bastio-Managed": "true", "X-Bastio-Client-Version": "99.0.0"})
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d: %v", resp.StatusCode, tc.want, out)
			}
		})
	}
}

// fakeGatewayStore implements GatewayStore for handler tests.
type fakeGatewayStore struct {
	gateways       map[string]store.Gateway
	ackCalls       [][2]any // gateway ID, ids
	deleteErr      error
	deletedID      string
	registerErr    error
	registered     store.Gateway
	enqueued       []gatewayEnqueue
	failEnqueueFor string
	// failApplyOnly limits failEnqueueFor to peer_add/firewall_apply so the
	// rollback's removal commands can still be queued.
	failApplyOnly    bool
	armed            []string
	autoConnectCalls [][2]any
	nacked           []string
	nackAttempts     []int
	failed           []store.FailedCommand // newest first
	failedQuery      [3]int64              // before, limit (calls seen: count)
}

func (f *fakeGatewayStore) FailedCommands(_ context.Context, id string, before int64, limit int) ([]store.FailedCommand, error) {
	f.failedQuery = [3]int64{before, int64(limit), f.failedQuery[2] + 1}
	out := []store.FailedCommand{}
	for _, c := range f.failed {
		if c.GatewayID == id && (before == 0 || c.ID < before) && len(out) < limit {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeGatewayStore) ArmRebind(_ context.Context, id string, _ time.Duration) error {
	f.armed = append(f.armed, id)
	return nil
}
func (f *fakeGatewayStore) SetAutoConnect(_ context.Context, id string, enabled bool) error {
	for name, g := range f.gateways {
		if g.ID == id {
			g.AutoConnect = enabled
			f.gateways[name] = g
			f.autoConnectCalls = append(f.autoConnectCalls, [2]any{id, enabled})
			return nil
		}
	}
	return store.ErrGatewayNotFound
}
func (f *fakeGatewayStore) Nack(_ context.Context, gatewayID string, ids []int64, reason string, attempts int) error {
	f.nacked = append(f.nacked, gatewayID+":"+reason)
	f.nackAttempts = append(f.nackAttempts, attempts)
	return nil
}

type gatewayEnqueue struct {
	gatewayID string
	kind      string
	payload   any
}

func newFakeGatewayStore() *fakeGatewayStore {
	return &fakeGatewayStore{gateways: map[string]store.Gateway{}}
}
func (f *fakeGatewayStore) Register(_ context.Context, _ string, g store.Gateway, _ bool, _ time.Duration) (store.Gateway, error) {
	f.registered = g
	if f.registerErr != nil {
		return store.Gateway{}, f.registerErr
	}
	return g, nil
}
func (f *fakeGatewayStore) VerifyToken(_ context.Context, token string) (store.Gateway, error) {
	g, ok := f.gateways[token]
	if !ok {
		return store.Gateway{}, errors.New("unknown token")
	}
	return g, nil
}
func (f *fakeGatewayStore) SubnetByID(_ context.Context, id string) (string, error) {
	for _, g := range f.gateways {
		if g.ID == id {
			return g.Subnet, nil
		}
	}
	return "", errors.New("unknown gateway")
}
func (f *fakeGatewayStore) PurgeCommands(context.Context, time.Duration) (int64, error) {
	return 0, nil
}
func (f *fakeGatewayStore) Heartbeat(context.Context, string) error { return nil }
func (f *fakeGatewayStore) List(context.Context) ([]store.Gateway, error) {
	out := make([]store.Gateway, 0, len(f.gateways))
	for _, g := range f.gateways {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
func (f *fakeGatewayStore) Enqueue(_ context.Context, gatewayID, kind string, payload any) error {
	f.enqueued = append(f.enqueued, gatewayEnqueue{gatewayID, kind, payload})
	if gatewayID == f.failEnqueueFor && (!f.failApplyOnly || kind == "peer_add" || kind == "firewall_apply") {
		return errors.New("gateway command queue unavailable")
	}
	return nil
}
func (f *fakeGatewayStore) Commands(context.Context, string, int64, int) ([]store.GatewayCommand, error) {
	return nil, nil
}
func (f *fakeGatewayStore) Ack(_ context.Context, id string, ids []int64) error {
	f.ackCalls = append(f.ackCalls, [2]any{id, ids})
	return nil
}
func (f *fakeGatewayStore) PeerGateway(context.Context, string) (string, string, error) {
	return "", "", nil
}
func (f *fakeGatewayStore) Delete(_ context.Context, id string) error {
	f.deletedID = id
	return f.deleteErr
}

func TestGatewayAckIsScopedToCaller(t *testing.T) {
	gs := newFakeGatewayStore()
	gs.gateways["gtok"] = store.Gateway{ID: "gw-1", Name: "gw"}
	cfg := config.Default()
	s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, _ := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/commands/ack",
		`{"ids":[1,2]}`, "gtok", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if len(gs.ackCalls) != 1 || gs.ackCalls[0][0] != "gw-1" {
		t.Fatalf("ack calls = %+v", gs.ackCalls)
	}
}

func TestGatewayRegisterDuplicateNameIsConflict(t *testing.T) {
	gs := newFakeGatewayStore()
	gs.registerErr = store.ErrGatewayNameConflict
	cfg := config.Default()
	cfg.Gateway.BootstrapToken = "bootstrap"
	s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register",
		`{"name":"gw","endpoint":"gw:51820","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","subnet":"10.43.0.0/24"}`, "bootstrap", nil)
	if resp.StatusCode != http.StatusConflict || out["error"] != "gateway_name_conflict" {
		t.Fatalf("status = %d, body = %v", resp.StatusCode, out)
	}
	if !strings.Contains(out["error_description"].(string), "gw") {
		t.Fatalf("error must name the conflict: %v", out)
	}
}

func TestGatewayRegisterRejectsOverlappingOrInvalidSubnet(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subnet  string
		wantErr string
	}{
		{"malformed", "not-a-cidr", "invalid_request"},
		{"server pool", "10.42.0.0/24", "subnet_overlap"},
		{"inside server pool", "10.42.0.128/25", "subnet_overlap"},
		{"another gateway", "10.43.1.0/24", "subnet_overlap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gs := newFakeGatewayStore()
			gs.gateways["other"] = store.Gateway{ID: "g2", Name: "other", Subnet: "10.43.0.0/16"}
			cfg := config.Default()
			cfg.Gateway.BootstrapToken = "bootstrap"
			s := New(cfg, &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
			s.SetGateways(gs, nil, nil)
			ts := httptest.NewServer(s.Handler())
			t.Cleanup(ts.Close)

			body := `{"name":"new-gw","endpoint":"gw:51820","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","subnet":"` +
				tc.subnet + `"}`
			resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/gateway/register", body, "bootstrap", nil)
			if (resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusBadRequest) ||
				out["error"] != tc.wantErr {
				t.Fatalf("subnet %q: status = %d, body = %v", tc.subnet, resp.StatusCode, out)
			}
			if gs.registered.Name != "" {
				t.Fatalf("subnet %q still registered a gateway", tc.subnet)
			}
		})
	}
}

func TestAdminDeleteGatewayRejectsLivePeers(t *testing.T) {
	gs := newFakeGatewayStore()
	gs.deleteErr = store.ErrGatewayHasPeers
	s := New(testAdminConfig(), &fakeAuth{}, newMemStore(), &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/admin/gateways/gw-1", nil)
	req.Header.Set("Authorization", "Bearer "+testAdminJWT(t, "admin-user"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = jsonDecode(resp, &out)
	if resp.StatusCode != http.StatusConflict || out["error"] != "gateway_has_peers" {
		t.Fatalf("status = %d, body = %v", resp.StatusCode, out)
	}
	if gs.deletedID != "gw-1" {
		t.Fatalf("delete called with %q", gs.deletedID)
	}
}

type firewallApply struct {
	ip        string
	dests     []string
	ports     []int
	protocols []string
}

type recordingFirewall struct {
	applied []firewallApply
	synced  [][]peer.ClientPolicy
	removed []string
}

// record flattens a per-rule policy into the legacy view the older tests
// assert on: the union of grant destinations and the first grant's limits.
func (f *recordingFirewall) record(cp peer.ClientPolicy) {
	a := firewallApply{ip: cp.IP.String(), dests: []string{}}
	for i, g := range cp.Grants {
		a.dests = append(a.dests, g.Destinations...)
		if i == 0 {
			a.ports, a.protocols = g.Ports, g.Protocols
		}
	}
	f.applied = append(f.applied, a)
}

func (f *recordingFirewall) ApplyClient(_ context.Context, cp peer.ClientPolicy) error {
	f.record(cp)
	return nil
}
func (f *recordingFirewall) Sync(_ context.Context, cps []peer.ClientPolicy) error {
	f.synced = append(f.synced, cps)
	for _, cp := range cps {
		f.record(cp)
	}
	return nil
}
func (f *recordingFirewall) Apply(context.Context, net.IP, []string) error { return nil }
func (f *recordingFirewall) ApplyPolicy(context.Context, net.IP, []string, []int, []string) error {
	return nil
}
func (f *recordingFirewall) Remove(_ context.Context, ip net.IP) error {
	f.removed = append(f.removed, ip.String())
	return nil
}
func (f *recordingFirewall) RemoveOwned(_ context.Context, ip net.IP, _ string) error {
	f.removed = append(f.removed, ip.String())
	return nil
}
func (f *recordingFirewall) Render(net.IP, []string) string { return "" }

// A rule change must re-evaluate policy and re-apply the server-side firewall
// for peers that are already connected; clients only get new routes via
// /policy/stream and must not have to reconnect to lose a revoked permission.
func TestRuleChangeReappliesFirewallForActivePeers(t *testing.T) {
	ps := newMemStore()
	ps.activePeers = []store.ActivePeer{{
		SessionID: "s1", UserID: "u1", PublicKey: "peerkey", IP: "10.42.0.2",
		Groups: []string{"engineering"}, Posture: map[string]string{},
	}}
	fw := &recordingFirewall{}
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, peer.NewFakeManager(), fw, "pub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules",
		`{"name":"new","priority":20,"effect":"allow","subjects":{"groups":["engineering"]},`+
			`"destinations":["10.10.0.0/24"],"ports":[44443],"protocols":["tcp"]}`, "", headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d: %v", resp.StatusCode, out)
	}
	if len(fw.applied) != 1 {
		t.Fatalf("firewall applied %d times after create, want 1", len(fw.applied))
	}
	got := fw.applied[0]
	if got.ip != "10.42.0.2" ||
		!reflect.DeepEqual(got.dests, []string{"10.10.0.0/24"}) ||
		!reflect.DeepEqual(got.ports, []int{44443}) ||
		!reflect.DeepEqual(got.protocols, []string{"tcp"}) {
		t.Fatalf("reapply payload after create = %+v", got)
	}

	// Deleting the last matching rule must re-apply a deny-all (empty) policy.
	resp, out = doWithHeaders(t, http.MethodDelete, ts.URL+"/admin/rules/rule-1", "", "", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d: %v", resp.StatusCode, out)
	}
	if len(fw.applied) != 2 || len(fw.applied[1].dests) != 0 {
		t.Fatalf("delete did not reapply deny-all: %+v", fw.applied)
	}
}

// A remote peer's assigned_ip is an inet column, so Postgres renders it as
// "10.43.0.2/32". The rule-change re-apply must strip the prefix before
// enqueuing, otherwise bastiogw's net.ParseIP returns nil and the gateway keeps
// the stale policy until the client reconnects.
func TestRuleChangeFirewallApplyStripsInetPrefixForGateways(t *testing.T) {
	ps := newMemStore()
	ps.activePeers = []store.ActivePeer{{
		SessionID: "s1", UserID: "u1", PublicKey: "peerkey",
		IP: "10.43.0.2/32", GatewayID: "gw-1",
		Groups: []string{"engineering"}, Posture: map[string]string{},
	}}
	gs := newFakeGatewayStore()
	gs.gateways["gwtok"] = store.Gateway{ID: "gw-1", Name: "remote", Subnet: "10.43.0.0/24"}
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{},
		peer.NewFakeManager(), &recordingFirewall{}, "pub")
	s.SetGateways(gs, nil, nil)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/rules",
		`{"name":"new","priority":20,"effect":"allow","subjects":{"groups":["engineering"]},`+
			`"destinations":["10.10.0.0/24"],"ports":[44443],"protocols":["tcp"]}`, "", headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d: %v", resp.StatusCode, out)
	}
	idx := -1
	for i := range gs.enqueued {
		if gs.enqueued[i].kind == "firewall_apply" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatalf("no firewall_apply enqueued: %+v", gs.enqueued)
	}
	payload, ok := gs.enqueued[idx].payload.(store.FirewallPayload)
	if !ok {
		t.Fatalf("unexpected payload type %T", gs.enqueued[idx].payload)
	}
	if payload.IP != "10.43.0.2" {
		t.Fatalf("firewall_apply IP = %q, want plain address without /32", payload.IP)
	}
	if len(payload.Grants) != 1 ||
		!reflect.DeepEqual(payload.Grants[0].Destinations, []string{"10.10.0.0/24"}) ||
		!reflect.DeepEqual(payload.Grants[0].Ports, []int{44443}) ||
		payload.Version != store.FirewallPayloadVersion || payload.PublicKey != "peerkey" {
		t.Fatalf("firewall_apply payload = %+v", payload)
	}
}

func TestAdminRuleUpdateKeepsEnabledWhenOmittedAndAudits(t *testing.T) {
	a := &fakeAuth{}
	ps := newMemStore()
	ps.rules = []policy.Rule{{ID: "r1", Name: "old", Priority: 100, Effect: "allow",
		Enabled: false, Subjects: policy.Subjects{Users: []string{"*"}}}}
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	body := `{"name":"new","priority":100,"effect":"allow","subjects":{"users":["*"]},` +
		`"destinations":["10.10.0.0/24"],"ports":[443],"protocols":["tcp"]}`
	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/rules/r1", body, "", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update status = %d: %v", resp.StatusCode, out)
	}
	if ps.rules[0].Name != "new" || ps.rules[0].Enabled {
		t.Fatalf("omitted enabled must keep stored false: %+v", ps.rules[0])
	}
	if !containsString(ps.audits, "rule.update") {
		t.Fatalf("rule.update was not audited: %v", ps.audits)
	}

	resp, out = doWithHeaders(t, http.MethodGet, ts.URL+"/admin/rules/r1", "", "", headers)
	if resp.StatusCode != http.StatusOK || out["name"] != "new" {
		t.Fatalf("get status = %d: %v", resp.StatusCode, out)
	}

	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/rules/r1",
		`{"name":"bad","effect":"allow","destinations":["not-a-cidr"]}`, "", headers)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_rule" {
		t.Fatalf("invalid update = %d: %v", resp.StatusCode, out)
	}
	if ps.rules[0].Name != "new" {
		t.Fatal("invalid update mutated the stored rule")
	}
}

func containsString(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

func TestAdminGroupMembersAndStatusAudit(t *testing.T) {
	a := &fakeAuth{}
	ps := newMemStore()
	ps.groups = []store.GroupRow{{ID: "group-1", Name: "eng-local", Source: "local"}}
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/group-1/members",
		`{"user_ids":["u1","u2"]}`, "", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set members = %d: %v", resp.StatusCode, out)
	}
	resp, body := doRaw(t, http.MethodGet, ts.URL+"/admin/groups/group-1/members", "", headers)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"u1@example.com"`) {
		t.Fatalf("get members = %d: %s", resp.StatusCode, body)
	}

	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/users/u1",
		`{"status":"disabled"}`, "", headers)
	if resp.StatusCode != http.StatusOK || out["status"] != "disabled" {
		t.Fatalf("disable user = %d: %v", resp.StatusCode, out)
	}
	if ps.userStatus["u1"] != "disabled" {
		t.Fatal("user status was not persisted")
	}
	for _, want := range []string{"group.members.set", "user.status"} {
		if !containsString(ps.audits, want) {
			t.Fatalf("missing %s audit: %v", want, ps.audits)
		}
	}
}

func TestAdminLoginRejectsDisabledUser(t *testing.T) {
	a := &fakeAuth{adminErr: auth.ErrUserDisabled}
	ps := newMemStore()
	ps.userStatus["u1"] = "disabled"
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/login", `{"login_code":"ABCD-EFGH"}`, "", nil)
	if resp.StatusCode != http.StatusForbidden || out["error"] != "user_disabled" {
		t.Fatalf("disabled admin login = %d: %v", resp.StatusCode, out)
	}
}

func TestAdminJWTFromDisabledUserIsRejected(t *testing.T) {
	ps := newMemStore()
	ps.userStatus["u1"] = "disabled"
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/users", "", testAdminJWT(t, "u1"), nil)
	if resp.StatusCode != http.StatusForbidden || out["error"] != "user_disabled" {
		t.Fatalf("disabled admin JWT = %d: %v", resp.StatusCode, out)
	}
}

func TestAdminCannotGrantItselfAdminRightsViaGroups(t *testing.T) {
	ps := newMemStore()
	// A row left behind by a failed migration must stay read-only: only the
	// email allowlist can grant admin.
	ps.groups = []store.GroupRow{{ID: "group-1", Name: "legacy-idp", Source: "idp"}}
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	for _, tc := range []struct {
		name, method, path, body string
		want                     int
		wantErr                  string
	}{
		{"replace idp members", http.MethodPut, "/admin/groups/group-1/members", `{"user_ids":["u1"]}`, http.StatusForbidden, "idp_group_readonly"},
		{"rename idp group", http.MethodPut, "/admin/groups/group-1", `{"name":"bastio-admins"}`, http.StatusForbidden, "idp_group_readonly"},
		{"delete idp group", http.MethodDelete, "/admin/groups/group-1", "", http.StatusForbidden, "idp_group_readonly"},
		{"create idp group", http.MethodPost, "/admin/groups", `{"name":"bastio-admins","source":"idp"}`, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, out := doWithHeaders(t, tc.method, ts.URL+tc.path, tc.body, "", headers)
			if resp.StatusCode != tc.want || out["error"] != tc.wantErr {
				t.Fatalf("%s = %d: %v", tc.name, resp.StatusCode, out)
			}
		})
	}

	// A local group cannot be flipped to idp either.
	ps.groups = []store.GroupRow{{ID: "group-1", Name: "eng-local", Source: "local"}}
	resp, out := doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/group-1",
		`{"name":"eng-local","source":"idp"}`, "", headers)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_request" {
		t.Fatalf("source flip = %d: %v", resp.StatusCode, out)
	}
}

func doRaw(t *testing.T, method, url, token string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func TestCreateSessionRejectsDisabledUser(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}}
	ps := newMemStore()
	ps.rules = []policy.Rule{{ID: "allow", Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}}}
	ps.sessionByHash[tokenHash("tok")] = "s1"
	ps.sessionStatus = "disabled"
	ts := newHardenedServer(a, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions",
		`{"public_key":"`+key.PublicKey().String()+`"}`, "tok", nil)
	if resp.StatusCode != http.StatusForbidden || out["error"] != "user_disabled" {
		t.Fatalf("status = %d: %v", resp.StatusCode, out)
	}
}

func TestAdminRevokeRemovesPeerImmediately(t *testing.T) {
	a := &fakeAuth{}
	ps := newMemStore()
	ps.sessionByHash[tokenHash("tok")] = "s1"
	ps.peerBySession["s1"] = [2]string{"cli-key", "10.42.0.2"}
	ipam := &recordingIPAM{}
	ts := newHardenedServer(a, ps, ipam)
	t.Cleanup(ts.Close)
	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/sessions/revoke",
		`{"session_id":"s1"}`, "", testAdminHeaders(t))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke = %d: %v", resp.StatusCode, out)
	}
	if len(ps.revoked) != 1 || ps.revoked[0] != "s1" {
		t.Fatalf("session not revoked: %v", ps.revoked)
	}
	if len(ipam.released) != 1 || ipam.released[0] != "10.42.0.2" {
		t.Fatalf("lease not released: %v", ipam.released)
	}
	if !containsString(ps.audits, "session.revoke") {
		t.Fatalf("revoke not audited: %v", ps.audits)
	}
}
