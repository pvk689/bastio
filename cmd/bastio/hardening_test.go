package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/keychain"
	"github.com/pvk689/bastio/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeNet installs fake `ip`/`wg`/`resolvectl` binaries that only log their
// arguments (no real network change) and returns the log path.
func fakeNet(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "cmds.log")
	t.Setenv("PATH", bin)
	t.Setenv("FAKE_LOG", log)
	ip := `#!/bin/sh
echo "ip $*" >> "$FAKE_LOG"
case "$*" in
  "route show default") r=0; while read -r l; do case "$l" in "ip route replace default dev"*) r=1;; esac; done < "$FAKE_LOG"; if [ $r = 1 ]; then echo "default dev wg0 scope link"; else echo "default via 192.168.1.1 dev eth0 proto dhcp"; fi ;;
  "-6 route show default") echo "default via fe80::1 dev eth0 proto ra" ;;
  "-6 route replace default dev"*) echo "RTNETLINK answers: No such device" >&2; exit 2 ;;
  "route get "*) case "$3" in *[a-z]*) echo "Error: any valid prefix is expected rather than \"$3\"." >&2; exit 1;; *) echo "$3 via 192.168.1.1 dev eth0 src 192.168.1.10";; esac ;;
  "link add "*) if [ "$3" = "eth0" ]; then echo "RTNETLINK answers: File exists" >&2; exit 2; fi ;;
esac
exit 0
`
	for name, body := range map[string]string{"ip": ip, "wg": "#!/bin/sh\necho \"wg $*\" >> \"$FAKE_LOG\"\n", "resolvectl": "#!/bin/sh\necho \"resolvectl $*\" >> \"$FAKE_LOG\"\n"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return log
}

func readLog(t *testing.T, p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func refusingServer(t *testing.T, calls *[]string) *httptest.Server {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls = append(*calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"unauthorized"}`)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// Regression:: when the session can no longer be refreshed (expired, admin
// disabled user, reaped), logout skips the purely local teardown but still
// deletes state.json + wg*.conf -> interfaces/default route orphaned.
func TestLogoutTearsDownWhenRefreshFails(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	var calls []string
	ts := refusingServer(t, &calls)
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = keychain.Set(serviceName, refreshKey, "rt-0123456789abcdef")
	connected := state{AccessToken: "old", ExpiresAt: time.Now().Add(-time.Hour), Connected: true,
		PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0", Endpoint: "203.0.113.7:51820", AllowedIPs: []string{"0.0.0.0/0", "::/0"}}}}
	_ = saveState(connected)
	testPrivState(t, connected)
	_ = os.WriteFile(profileConfigPath(0), []byte("[Interface]\nAddress = 10.42.0.4/32\n"), 0600)
	cmd := logoutCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	cmds := readLog(t, log)
	_, stErr := os.Stat(filepath.Join(configDir(), "state.json"))
	_, confErr := os.Stat(profileConfigPath(0))
	t.Logf("commands run: %q", cmds)
	t.Logf("state.json removed=%v wg.conf removed=%v calls=%v", os.IsNotExist(stErr), os.IsNotExist(confErr), calls)
	if !strings.Contains(cmds, "ip link del wg0") {
		t.Errorf("BUG: logout did not tear down wg0 but deleted all local records")
	}
}

// Regression:: same for disconnect -> returns before teardown.
func TestDisconnectTearsDownWhenRefreshFails(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	var calls []string
	ts := refusingServer(t, &calls)
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = keychain.Set(serviceName, refreshKey, "rt-0123456789abcdef")
	connected := state{AccessToken: "old", ExpiresAt: time.Now().Add(-time.Hour), Connected: true,
		PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	_ = saveState(connected)
	testPrivState(t, connected)
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	t.Logf("disconnect err=%v commands=%q", err, readLog(t, log))
	if !strings.Contains(readLog(t, log), "ip link del wg0") {
		t.Errorf("BUG: disconnect left wg0 up because the token refresh failed")
	}
	if err != nil {
		t.Errorf("a dead session leaves nothing to revoke; disconnect should succeed locally: %v", err)
	}
	if st := loadState(); st.PublicKey != "" || len(st.Profiles) != 0 {
		t.Errorf("connection record not cleared: %+v", st)
	}
}

const evilIfaceResponse = `{"interface":"eth0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.4/32","allowed_ips":["10.10.0.0/16"],"dns":"","mtu":1420,"policy_version":1}`

// Regression:: the interface name comes from the server. `ip link add` failure
// ("File exists") is ignored and rollback deletes the user's physical NIC.
func TestServerInterfaceNameNotTrusted(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	orig := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(iface string, _ wgtypes.Config) error {
			return fmt.Errorf("%s: not a wireguard device", iface)
		}}
	}
	t.Cleanup(func() { newTunnelManager = orig })
	k, _ := wgtypes.GeneratePrivateKey()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" {
			fmt.Fprintf(w, evilIfaceResponse, k.PublicKey())
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)})
	cmd := connectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	cmds := readLog(t, log)
	t.Logf("connect err=%v\ncommands=%q", err, cmds)
	if strings.Contains(cmds, "ip link del eth0") {
		t.Errorf("BUG: rollback ran `ip link del eth0` on an interface the client never created")
	}
}

// Regression:: the interface is created and then configureDevice fails (the
// reported WSL case). The interface must be gone afterwards, otherwise the
// next connect fails at `ip link add` with "File exists"; it must also not be
// torn down twice by Up and the caller's rollback.
func TestFailedConnectLeavesNoInterface(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	orig := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(string, wgtypes.Config) error {
			return fmt.Errorf("netlink configure failed")
		}}
	}
	t.Cleanup(func() { newTunnelManager = orig })
	k, _ := wgtypes.GeneratePrivateKey()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.4/32","allowed_ips":["10.10.0.0/16"],"mtu":1420,"policy_version":1}`, k.PublicKey())
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)})
	cmd := connectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	cmds := readLog(t, log)
	t.Logf("connect err=%v\ncommands:\n%s", err, cmds)
	if err == nil || !strings.Contains(err.Error(), "configure wg0") {
		t.Fatalf("want the configure error, got %v", err)
	}
	if n := strings.Count(cmds, "ip link del wg0"); n != 1 {
		t.Errorf("ip link del wg0 ran %d times, want exactly once:\n%s", n, cmds)
	}
	if strings.Contains(cmds, "ip link del eth0") {
		t.Errorf("rollback deleted an interface this client did not create:\n%s", cmds)
	}
	if strings.Contains(err.Error(), "local teardown") {
		t.Errorf("rollback tore down the already removed interface again: %v", err)
	}
}

// Regression:: full-tunnel Up that fails after replacing the IPv4 default
// route is rolled back with Down (not DownWithEndpoint): no default restore.
func TestFullTunnelRollbackRestoresDefault(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	orig := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(string, wgtypes.Config) error { return nil }}
	}
	t.Cleanup(func() { newTunnelManager = orig })
	k, _ := wgtypes.GeneratePrivateKey()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.4/32","allowed_ips":["0.0.0.0/0","::/0"],"mtu":1420,"policy_version":1}`, k.PublicKey())
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)})
	cmd := connectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	cmds := readLog(t, log)
	t.Logf("connect err=%v\ncommands:\n%s", err, cmds)
	if !strings.Contains(cmds, "ip route replace default via 192.168.1.1 dev eth0") {
		t.Errorf("BUG: rollback deleted wg0 after replacing the default route without restoring it")
	}
}

// Regression:: saveState does not tighten an existing loose state.json.
func TestStateFileMode0600(t *testing.T) {
	dir := cliEnv(t)
	_ = os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, "state.json")
	_ = os.WriteFile(p, []byte("{}"), 0644)
	_ = os.Chmod(p, 0644)
	_ = saveState(state{AccessToken: "secret-access-token"})
	fi, _ := os.Stat(p)
	t.Logf("state.json mode after saveState = %v", fi.Mode().Perm())
	if fi.Mode().Perm() != 0600 {
		t.Errorf("BUG: state.json holding the access token stays %v", fi.Mode().Perm())
	}
}

// Regression:: ensureAccess does read-modify-write of state.json around a
// network round-trip; connect saves state.json without the lock. A concurrent
// `bastio status` (e.g. a status-bar poller) erases the connection record.
func TestEnsureAccessKeepsConnectState(t *testing.T) {
	cliEnv(t)
	release := make(chan struct{})
	var releaseOnce sync.Once
	entered := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			close(entered)
			<-release
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"new","refresh_token":"rt-NEW-0123456789abcdef","expires_in":3600}`)
		}
	}))
	done := make(chan struct{})
	workerStarted := false
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		ts.Close()
		if workerStarted {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("refresh worker did not finish during cleanup")
			}
		}
	})
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = keychain.Set(serviceName, refreshKey, "rt-OLD-0123456789abcdef")
	_ = saveState(state{AccessToken: "old", ExpiresAt: time.Now().Add(-time.Minute)})

	workerStarted = true
	go func() { // `bastio status` in another process
		st := loadState()
		_, _ = ensureAccess(context.Background(), newClient(), &st)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh handler was not entered before timeout")
	}
	// `bastio connect` finishes meanwhile and records its peer/interface.
	connected := loadState()
	connected.AccessToken, connected.ExpiresAt = "connect-tok", time.Now().Add(time.Hour)
	connected.Connected, connected.PublicKey, connected.Interface = true, "peer", "wg0"
	connected.Profiles = []stateProfile{{Interface: "wg0"}}
	_ = saveState(connected)
	releaseOnce.Do(func() { close(release) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh worker did not finish before timeout")
	}
	got := loadState()
	t.Logf("after concurrent refresh: PublicKey=%q Interface=%q profiles=%d", got.PublicKey, got.Interface, len(got.Profiles))
	if got.PublicKey == "" {
		t.Errorf("BUG: connection record lost; connect would be allowed again and wg0 orphaned")
	}
}

// Regression:: `bastio login` while connected overwrites state.json with only
// the new token, dropping PublicKey/Profiles of the live tunnel.
func TestLoginRefusedWhileConnected(t *testing.T) {
	cliEnv(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/device/code" {
			fmt.Fprint(w, `{"device_code":"d","user_code":"U","verification_uri":"http://x","interval":1000000000,"expires_in":5}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"a2","refresh_token":"rt-0123456789abcdefXYZ","expires_in":3600}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = saveState(state{AccessToken: "a1", ExpiresAt: time.Now().Add(time.Hour), Connected: true,
		PublicKey: "peer", Interface: "wg0", AssignedIP: "10.42.0.4/32", Profiles: []stateProfile{{Interface: "wg0"}}})
	cmd := loginCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "bastio disconnect") {
		t.Errorf("login while connected must be refused with a disconnect hint, got %v", err)
	}
	got := loadState()
	if got.PublicKey == "" || got.Interface != "wg0" {
		t.Errorf("BUG: login erased the live connection record")
	}
}

// a transient network failure while revoking must not lose the
// state: the tunnel is down locally, the retry can still revoke the peer.
func TestDisconnectKeepsStateOnTransientFailure(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := ts.URL
	ts.Close() // connection refused
	t.Setenv("BASTIO_API_URL", url)
	_ = keychain.Set(serviceName, refreshKey, "rt-0123456789abcdef")
	connected := state{AccessToken: "old", ExpiresAt: time.Now().Add(-time.Hour), Connected: true,
		PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	_ = saveState(connected)
	testPrivState(t, connected)
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "retry") {
		t.Errorf("want a retry hint, got %v", err)
	}
	if !strings.Contains(readLog(t, log), "ip link del wg0") {
		t.Error("tunnel not torn down locally")
	}
	if st := loadState(); st.PublicKey != "peer" {
		t.Errorf("state lost after a transient failure: %+v", st)
	}
}

// connect records the endpoint IPs and original gateways in
// state.json so teardown does not depend on resolving the hostname.
func TestConnectRecordsRestoreInfoInState(t *testing.T) {
	cliEnv(t)
	fakeNet(t)
	orig := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(string, wgtypes.Config) error { return nil }}
	}
	t.Cleanup(func() { newTunnelManager = orig })
	k, _ := wgtypes.GeneratePrivateKey()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.4/32","allowed_ips":["0.0.0.0/0"],"mtu":1420,"policy_version":1}`, k.PublicKey())
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)})
	cmd := connectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	st := loadState()
	p := st.Profiles[0]
	if len(p.EndpointIPs) != 1 || p.EndpointIPs[0] != "203.0.113.7" || p.Gateway4 != "192.168.1.1" || p.Dev4 != "eth0" {
		t.Errorf("restore info not recorded: %+v", p)
	}
}

// DNS from the server containing a newline must be refused
// before it reaches wg.conf, and the connect rolled back.
func TestConnectRejectsInjectedDNS(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	k, _ := wgtypes.GeneratePrivateKey()
	var calls []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" && r.Method == "POST" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.4/32","allowed_ips":["10.10.0.0/16"],"dns":"10.0.0.53\nPostUp = sh -c id","mtu":1420,"policy_version":1}`, k.PublicKey())
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)})
	cmd := connectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "invalid configuration from server") {
		t.Fatalf("want validation error, got %v", err)
	}
	if _, statErr := os.Stat(profileConfigPath(0)); statErr == nil {
		b, _ := os.ReadFile(profileConfigPath(0))
		t.Errorf("wg.conf written despite invalid config:\n%s", b)
	}
	if strings.Contains(readLog(t, log), "ip link add") {
		t.Error("an interface was created for an invalid configuration")
	}
	rolledBack := false
	for _, c := range calls {
		if c == "DELETE /sessions/current" {
			rolledBack = true
		}
	}
	if !rolledBack {
		t.Errorf("server-side peer not rolled back: %v", calls)
	}
}

// a corrupt state.json is kept aside, not silently dropped.
func TestCorruptStateMovedAside(t *testing.T) {
	dir := cliEnv(t)
	_ = os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, "state.json")
	_ = os.WriteFile(p, []byte("{not json"), 0600)
	if _, err := loadStateErr(); err == nil {
		t.Error("loadStateErr accepted corrupt JSON")
	}
	if st := loadState(); st.PublicKey != "" {
		t.Errorf("state = %+v", st)
	}
	if b, err := os.ReadFile(p + ".corrupt"); err != nil || string(b) != "{not json" {
		t.Errorf("corrupt file not preserved: %v %q", err, b)
	}
}

// state.json is written atomically (no temp files left behind).
func TestSaveStateAtomicNoLeftovers(t *testing.T) {
	dir := cliEnv(t)
	for i := 0; i < 5; i++ {
		if err := saveState(state{AccessToken: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
	if st := loadState(); st.AccessToken != "4" {
		t.Errorf("state = %+v", st)
	}
}

// --json for connect-family commands: logout emits JSON only.
func TestLogoutJSON(t *testing.T) {
	cliEnv(t)
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = false })
	var out strings.Builder
	cmd := logoutCmd()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"logged_out": true`) {
		t.Errorf("stdout = %q", out.String())
	}
}

// A cached access token that the server already revoked (admin revoke / user
// disabled) must not stop disconnect from finishing the local cleanup.
func TestDisconnectWithRevokedCachedToken(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"unauthorized","error_description":"invalid access token"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	_ = keychain.Set(serviceName, refreshKey, "rt-0123456789abcdef")
	connected := state{AccessToken: "cached", ExpiresAt: time.Now().Add(time.Hour), Connected: true,
		PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	_ = saveState(connected)
	testPrivState(t, connected)
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("disconnect failed on a revoked cached token: %v", err)
	}
	if !strings.Contains(readLog(t, log), "ip link del wg0") {
		t.Error("tunnel not torn down")
	}
	if st := loadState(); st.PublicKey != "" {
		t.Errorf("connection record not cleared: %+v", st)
	}
}
