package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
	"github.com/pvk689/bastio/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// eventLog is shared by the doubles below so a test can assert the ORDER of
// data plane removal, row deletion and lease release.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

type logFirewall struct {
	recordingFirewall
	log *eventLog
}

func (f *logFirewall) RemoveOwned(ctx context.Context, ip net.IP, owner string) error {
	f.log.add("firewall_remove:" + ip.String() + ":" + owner)
	return f.recordingFirewall.RemoveOwned(ctx, ip, owner)
}

type logStore struct {
	*memStore
	log *eventLog
}

func (m *logStore) DeletePeers(ctx context.Context, sessionID string, ips []string) ([]store.SessionPeer, error) {
	m.log.add("delete_rows:" + strings.Join(ips, ","))
	return m.memStore.DeletePeers(ctx, sessionID, ips)
}

type logIPAM struct {
	recordingIPAM
	log *eventLog
}

func (i *logIPAM) ReleaseOwned(ctx context.Context, ip net.IP, owner string) error {
	i.log.add("release:" + ip.String() + ":" + owner)
	return i.recordingIPAM.ReleaseOwned(ctx, ip, owner)
}

func allowAllStore() *memStore {
	ps := newMemStore()
	ps.rules = []policy.Rule{{ID: "allow", Effect: "allow", Enabled: true,
		Subjects: policy.Subjects{Users: []string{"*"}}, Destinations: []string{"10.10.0.0/16"}}}
	return ps
}

// the lease must be released LAST. Releasing it before the firewall
// removal let the address be re-leased and then stripped by the stale removal.
func TestCleanupOrderRemovesBeforeRelease(t *testing.T) {
	log := &eventLog{}
	ps := &logStore{memStore: allowAllStore(), log: log}
	ps.peerBySession["s1"] = [2]string{"cli-key", "10.42.0.2/32"}
	fw := &logFirewall{log: log}
	ipam := &logIPAM{log: log}
	s := New(testAdminConfig(), &fakeAuth{}, ps, ipam, peer.NewFakeManager(), fw, "pub")

	if err := s.cleanupSessionPeer(context.Background(), "s1"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"firewall_remove:10.42.0.2:cli-key",
		"delete_rows:10.42.0.2",
		"release:10.42.0.2:s1",
	}
	if !reflect.DeepEqual(log.events, want) {
		t.Fatalf("cleanup order = %v, want %v", log.events, want)
	}
	// A second cleanup (another replica, a retried request) finds no row and
	// therefore releases nothing: the delete is the claim.
	log.events = nil
	if err := s.cleanupSessionPeer(context.Background(), "s1"); err != nil {
		t.Fatal(err)
	}
	if len(log.events) != 0 {
		t.Fatalf("second cleanup acted again: %v", log.events)
	}
}

// A data plane removal that fails (the gateway queue is down) must keep the
// row and the lease so the reaper retries; deleting the row first would orphan
// the remote peer for good.
func TestCleanupKeepsRowAndLeaseWhenRemovalFails(t *testing.T) {
	ps := allowAllStore()
	ps.peerBySession["s1"] = [2]string{"cli-key", "10.43.0.2/32"}
	ps.sessionPeers["s1"] = []store.SessionPeer{{PublicKey: "cli-key", IP: "10.43.0.2/32", GatewayID: "gw-1"}}
	gs := newFakeGatewayStore()
	gs.failEnqueueFor = "gw-1"
	ipam := &recordingIPAM{}
	s := New(testAdminConfig(), &fakeAuth{}, ps, ipam, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	s.SetGateways(gs, nil, nil)

	if err := s.cleanupSessionPeer(context.Background(), "s1"); err == nil {
		t.Fatal("cleanup must report the failed removal")
	}
	if len(ps.deleted) != 0 || len(ipam.released) != 0 {
		t.Fatalf("row/lease dropped although the data plane removal failed: rows=%v leases=%v",
			ps.deleted, ipam.released)
	}
}

// Firewall_remove carries the owner key and the removal is addressed by it.
func TestGatewayRemovalCarriesOwnerKey(t *testing.T) {
	ps := allowAllStore()
	ps.sessionPeers["s1"] = []store.SessionPeer{{PublicKey: "cli-key", IP: "10.43.0.2/32", GatewayID: "gw-1"}}
	gs := newFakeGatewayStore()
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	s.SetGateways(gs, nil, nil)
	if err := s.cleanupSessionPeer(context.Background(), "s1"); err != nil {
		t.Fatal(err)
	}
	for _, e := range gs.enqueued {
		if e.kind == "firewall_remove" {
			p := e.payload.(store.FirewallPayload)
			if p.IP != "10.43.0.2" || p.PublicKey != "cli-key" {
				t.Fatalf("firewall_remove payload = %+v", p)
			}
			return
		}
	}
	t.Fatal("no firewall_remove enqueued")
}

func connectBody(t *testing.T) (string, string) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().String()
	return pub, `{"public_key":"` + pub + `"}`
}

// another session using a key that is already registered must be refused
// WITHOUT touching the first session's peer, firewall rule or lease.
func TestCreateSessionRejectsKeyOfAnotherSession(t *testing.T) {
	pub, body := connectBody(t)
	ps := allowAllStore()
	ps.sessionByHash[tokenHash("tok")] = "s2"
	ps.keyOwners[pub] = "s1"
	ps.sessionPeers["s1"] = []store.SessionPeer{{PublicKey: pub, IP: "10.42.0.9"}}
	ipam := &recordingIPAM{}
	fw := &recordingFirewall{}
	s := New(testAdminConfig(), &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u2"}},
		ps, ipam, peer.NewFakeManager(), fw, "pub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions", body, "tok", nil)
	if resp.StatusCode != http.StatusConflict || out["error"] != "public_key_in_use" {
		t.Fatalf("status = %d %v, want 409 public_key_in_use", resp.StatusCode, out)
	}
	if len(ps.deleted) != 0 || len(fw.removed) != 0 || len(ipam.released) != 0 || len(fw.applied) != 0 {
		t.Fatalf("victim state touched: rows=%v fw=%v leases=%v applied=%v",
			ps.deleted, fw.removed, ipam.released, fw.applied)
	}
	if len(ps.sessionPeers["s1"]) != 1 {
		t.Fatal("victim peer row removed")
	}
}

// Race: the unique index loses for the SECOND of two parallel connects of
// the same session. Its rollback must remove only what it inserted (nothing),
// release only its own pending lease, and answer 409.
func TestConcurrentConnectLoserLeavesWinnerIntact(t *testing.T) {
	pub, body := connectBody(t)
	ps := allowAllStore()
	ps.sessionByHash[tokenHash("tok")] = "s1"
	ps.insertErrs = []error{&pgconn.PgError{Code: "23505", ConstraintName: "idx_peers_session_gateway"}}
	// The winner's row exists by the time the loser looks.
	ps.sessionPeers["s1"] = []store.SessionPeer{{PublicKey: pub, IP: "10.42.0.9"}}
	ps.keyOwners[pub] = "s1"
	ipam := &recordingIPAM{}
	fw := &recordingFirewall{}
	s := New(testAdminConfig(), &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u1"}},
		ps, ipam, peer.NewFakeManager(), fw, "pub")
	// Bypass the early "already connected" check to reach the insert race.
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	saved := ps.sessionPeers["s1"]
	delete(ps.sessionPeers, "s1")
	ps.insertErrs = []error{&pgconn.PgError{Code: "23505", ConstraintName: "idx_peers_session_gateway"}}
	ps.afterInsert = func() { ps.sessionPeers["s1"] = saved }

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions", body, "tok", nil)
	if resp.StatusCode != http.StatusConflict || out["error"] != "session_already_connected" {
		t.Fatalf("status = %d %v, want 409 session_already_connected", resp.StatusCode, out)
	}
	if len(ps.deleted) != 0 {
		t.Fatalf("loser deleted the winner's rows: %v", ps.deleted)
	}
	if len(fw.removed) != 0 || len(fw.applied) != 0 {
		t.Fatalf("loser touched the data plane: removed=%v applied=%v", fw.removed, fw.applied)
	}
	if !reflect.DeepEqual(ipam.released, []string{"10.42.0.2"}) {
		t.Fatalf("loser must release exactly its own pending lease: %v", ipam.released)
	}
}

// a peer row owns the address Redis hands out (its lease was lost). The
// connect must repair that lease, move on to the next address and succeed,
// without tearing down the stale row's firewall rule.
func TestStaleRowDoesNotPoisonLowestFreeIP(t *testing.T) {
	_, body := connectBody(t)
	ps := allowAllStore()
	ps.sessionByHash[tokenHash("tok")] = "s9"
	ps.insertErrs = []error{&pgconn.PgError{Code: "23505", ConstraintName: "peers_assigned_ip_key"}, nil}
	ipam := newSequenceIPAM("10.42.0.2", "10.42.0.3")
	fw := &recordingFirewall{}
	s := New(testAdminConfig(), &fakeAuth{token: "tok", identity: &auth.Identity{UserID: "u9"}},
		ps, ipam, peer.NewFakeManager(), fw, "pub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/sessions", body, "tok", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %v, want 200 on the next address", resp.StatusCode, out)
	}
	if out["assigned_ip"] != "10.42.0.3/32" {
		t.Fatalf("assigned_ip = %v, want the second address", out["assigned_ip"])
	}
	if len(fw.removed) != 0 {
		t.Fatalf("the failed attempt removed a firewall rule: %v", fw.removed)
	}
	if len(fw.applied) != 1 || fw.applied[0].ip != "10.42.0.3" {
		t.Fatalf("firewall applied = %+v, want only the new address", fw.applied)
	}
	if len(ps.repaired) != 1 || ps.repaired[0] != "10.42.0.2" {
		t.Fatalf("stale lease not looked up for repair: %v", ps.repaired)
	}
	if len(ipam.released) != 0 {
		t.Fatalf("the stale address must stay leased (repaired), got releases %v", ipam.released)
	}
}

var _ = errors.New
var _ = time.Second

// an admin JWT is only as good as the CURRENT membership of the IdP admin
// group; removing the user from bastio-admins cuts the JWT off at once.
func TestRequireAdminRejectsUserWithoutAdminGroup(t *testing.T) {
	ps := newMemStore()
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, _ := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/users", "", "", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin with the group = %d", resp.StatusCode)
	}
	ps.idpGroups["admin-user"] = nil // removed from bastio-admins in the IdP
	resp, out := doWithHeaders(t, http.MethodGet, ts.URL+"/admin/users", "", "", headers)
	if resp.StatusCode != http.StatusForbidden || out["error"] != "admin_forbidden" {
		t.Fatalf("admin JWT after losing the group = %d %v, want 403 admin_forbidden", resp.StatusCode, out)
	}
	// A LOCAL group of the same name does not count: UserHasIdPGroup only
	// looks at idp-sourced groups.
}

// a local group must never take the admin group's name.
func TestLocalGroupCannotShadowAdminGroup(t *testing.T) {
	ps := newMemStore()
	ps.groups = []store.GroupRow{{ID: "g1", Name: "ops", Source: "local"}}
	ts := newHardenedServer(&fakeAuth{}, ps, &recordingIPAM{})
	t.Cleanup(ts.Close)
	headers := testAdminHeaders(t)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/admin/groups",
		`{"name":"bastio-admins","source":"local"}`, "", headers)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "reserved_group" {
		t.Fatalf("create = %d %v, want 400 reserved_group", resp.StatusCode, out)
	}
	resp, out = doWithHeaders(t, http.MethodPost, ts.URL+"/admin/groups",
		`{"name":" Bastio-Admins ","source":"local"}`, "", headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("case/space variant = %d %v, want 400", resp.StatusCode, out)
	}
	resp, out = doWithHeaders(t, http.MethodPut, ts.URL+"/admin/groups/g1",
		`{"name":"bastio-admins","source":"local"}`, "", headers)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "reserved_group" {
		t.Fatalf("rename = %d %v, want 400 reserved_group", resp.StatusCode, out)
	}
}

// provider errors are logged, not echoed; a disabled account gets 403.
func TestTokenEndpointHidesInternalErrorsAndMapsDisabledUser(t *testing.T) {
	secret := "pgx: connection refused 10.0.0.9:5432 password=hunter2"
	for name, tc := range map[string]struct {
		a    *fakeAuth
		path string
		want int
		code string
	}{
		"token error is generic":  {&fakeAuth{pollErr: errors.New(secret)}, "/token", http.StatusBadGateway, "token_error"},
		"device error is generic": {&fakeAuth{deviceErr: errors.New(secret)}, "/device/code", http.StatusBadGateway, "device_error"},
		"disabled user is 403":    {&fakeAuth{pollErr: auth.ErrUserDisabled}, "/token", http.StatusForbidden, "user_disabled"},
	} {
		ts := newTestServer(t, tc.a)
		resp, out := postJSON(t, ts.URL+tc.path, `{"grant_type":"device_code","device_code":"x"}`)
		if resp.StatusCode != tc.want || out["error"] != tc.code {
			t.Errorf("%s: %d %v", name, resp.StatusCode, out)
		}
		for _, v := range out {
			if s, _ := v.(string); strings.Contains(s, "hunter2") || strings.Contains(s, "10.0.0.9") {
				t.Errorf("%s: internal error text leaked to the client: %v", name, out)
			}
		}
	}
}

type resolvingAuth struct {
	*fakeAuth
	session string
}

func (r *resolvingAuth) SessionForToken(context.Context, string) (string, error) {
	return r.session, nil
}

// The CLI calls /logout with its REFRESH token. The session row stores the hash
// of the access token, so resolving the session by that hash finds nothing and
// the peers used to survive a logout of a client that no longer had local state.
func TestLogoutWithRefreshTokenStillCleansPeers(t *testing.T) {
	ps := newMemStore()
	ps.peerBySession["s1"] = [2]string{"cli-key", "10.42.0.2"}
	ipam := &recordingIPAM{}
	a := &resolvingAuth{fakeAuth: &fakeAuth{}, session: "s1"}
	s := New(testAdminConfig(), a, ps, ipam, peer.NewFakeManager(), &recordingFirewall{}, "pub")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, out := doWithHeaders(t, http.MethodPost, ts.URL+"/logout", `{}`, "a-refresh-token", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout = %d %v", resp.StatusCode, out)
	}
	if a.revoked != "a-refresh-token" {
		t.Fatalf("token not revoked: %q", a.revoked)
	}
	if len(ps.deleted) != 1 || ps.deleted[0] != "10.42.0.2" || len(ipam.released) != 1 {
		t.Fatalf("logout with a refresh token left the peer behind: rows=%v leases=%v", ps.deleted, ipam.released)
	}
}
