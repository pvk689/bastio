package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/invoker"
	"github.com/pvk689/bastio/internal/keychain"
	"github.com/pvk689/bastio/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// cliEnv points both the CLI state and the keychain at a temporary directory.
// The file backend is forced by hiding secret-tool (Linux only).
func cliEnv(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("tests use the file-backed keychain")
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PATH", t.TempDir())
	// The host running the tests may itself be a root shell started through
	// sudo; tests exercise the normal user path unless they opt in.
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	t.Setenv("BASTIO_KEYCHAIN", "")
	invoker.Reset()
	t.Cleanup(invoker.Reset)
	// Teardown tests simulate root and an empty privileged-state directory;
	// the new security model never trusts user state for a privileged action.
	oldEUID := currentEUID
	currentEUID = func() int { return 0 }
	t.Cleanup(func() { currentEUID = oldEUID })
	oldRoot := privStateRoot
	privStateRoot = t.TempDir()
	t.Cleanup(func() { privStateRoot = oldRoot })
	oldExists := interfaceExists
	interfaceExists = func(string) bool { return false }
	t.Cleanup(func() { interfaceExists = oldExists })
	oldVerify := verifyWireGuardDevice
	verifyWireGuardDevice = func(string, string) error { return nil }
	t.Cleanup(func() { verifyWireGuardDevice = oldVerify })
	return filepath.Join(dir, "bastio")
}

// testPrivState writes the root-owned record for st and pretends its
// interfaces exist, so tests exercise the verified teardown commands.
func testPrivState(t *testing.T, st state) {
	t.Helper()
	pub := st.PublicKey
	if _, err := wgtypes.ParseKey(pub); err != nil {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		pub = key.PublicKey().String()
	}
	ps := privSession{PublicKey: pub, AssignedIP: st.AssignedIP, Profiles: stateProfiles(st)}
	if err := savePrivSession(privUID(), ps); err != nil {
		t.Fatal(err)
	}
	interfaceExists = func(string) bool { return true }
}

func TestSessionLockExclusiveAndCrashRelease(t *testing.T) {
	cliEnv(t)
	oldTimeout := refreshLockTimeout
	refreshLockTimeout = 150 * time.Millisecond
	defer func() { refreshLockTimeout = oldTimeout }()

	first, err := acquireSessionLock()
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	lockPath := filepath.Join(configDir(), refreshLockName)
	old := time.Now().Add(-3 * time.Minute)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireSessionLock(); err == nil {
		t.Fatal("second acquire succeeded while the lock was held")
	} else if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("second acquire error = %v, want bounded timeout", err)
	}
	first.release()
	second, err := acquireSessionLock()
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	second.release()

	// Old O_EXCL marker files remain compatible after upgrade; the lock is
	// acquired on the existing inode and release never unlinks it.
	path := filepath.Join(configDir(), refreshLockName)
	if err := os.WriteFile(path, []byte("999999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-3 * time.Minute)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatal(err)
	}
	third, err := acquireSessionLock()
	if err != nil {
		t.Fatalf("acquire old marker lock: %v", err)
	}
	third.release()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("lock file was unlinked on release: %v", err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestSessionLockHelper$")
	child.Env = append(os.Environ(), "BASTIO_LOCK_HELPER="+path)
	if err := child.Run(); err != nil {
		t.Fatalf("child could not lock after parent release: %v", err)
	}
	crash := exec.Command(os.Args[0], "-test.run=^TestSessionLockCrashHelper$")
	crash.Env = append(os.Environ(), "BASTIO_LOCK_HELPER="+path)
	if err := crash.Run(); err != nil {
		t.Fatalf("crash helper: %v", err)
	}
	afterCrash, err := acquireSessionLock()
	if err != nil {
		t.Fatalf("OS did not release lock on process exit: %v", err)
	}
	afterCrash.release()
}

func TestSessionLockHelper(t *testing.T) {
	path := os.Getenv("BASTIO_LOCK_HELPER")
	if path == "" {
		return
	}
	f, err := openNoFollow(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := lockFile(f); err != nil {
		t.Fatal(err)
	}
	if err := unlockFile(f); err != nil {
		t.Fatal(err)
	}
}

func TestSessionLockCrashHelper(t *testing.T) {
	path := os.Getenv("BASTIO_LOCK_HELPER")
	if path == "" {
		return
	}
	f, err := openNoFollow(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockFile(f); err != nil {
		t.Fatal(err)
	}
	// Simulate abrupt process termination: descriptor close is done by the OS.
	os.Exit(0)
}

func TestSessionLockRejectsSymlink(t *testing.T) {
	cliEnv(t)
	if err := os.MkdirAll(configDir(), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir(), refreshLockName)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("leave untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := acquireSessionLock(); err == nil {
		t.Fatal("accepted symlink lock")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "leave untouched" {
		t.Fatalf("symlink target changed: %q, %v", got, err)
	}
}

func TestConcurrentEnsureAccessDoesNotReuseToken(t *testing.T) {
	cliEnv(t)
	var mu sync.Mutex
	used := map[string]bool{}
	refreshCalls := 0
	serial := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			GrantType    string `json:"grant_type"`
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if used[req.RefreshToken] {
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"error":"reuse_detected","error_description":"reuse"}`)
			return
		}
		used[req.RefreshToken] = true
		refreshCalls++
		serial++
		newRefresh := fmt.Sprintf("r%010daaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", serial)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"access%08d","refresh_token":%q,"expires_in":3600}`, serial, newRefresh)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)

	const initial = "initialrefreshtoken000000000000000000000000000"
	if err := keychain.Set(serviceName, refreshKey, initial); err != nil {
		t.Fatal(err)
	}
	if err := saveState(state{AccessToken: "expired", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}

	c := newClient()
	const n = 6
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := loadState()
			_, errs[i] = ensureAccess(context.Background(), c, &st)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("concurrent ensureAccess %d: %v", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if refreshCalls != 1 {
		t.Errorf("refresh endpoint called %d times, want 1", refreshCalls)
	}
}

func TestConfigDirUsesKeychainHelper(t *testing.T) {
	cliEnv(t)
	t.Setenv("XDG_CONFIG_HOME", "relative-bastio-config")
	if got := configDir(); !filepath.IsAbs(got) {
		t.Fatalf("configDir() = %q, want an absolute path", got)
	}
	want := filepath.Join(keychain.ConfigDir(), "bastio")
	if got := configDir(); got != want {
		t.Fatalf("configDir() = %q, want %q", got, want)
	}
}

func TestValidRefreshToken(t *testing.T) {
	for _, token := range []string{"", "   ", "short", "token with spaces", "line\nbreak", strings.Repeat("x", 5000)} {
		if validRefreshToken(token) {
			t.Errorf("validRefreshToken(%q) = true, want false", token)
		}
	}
	if !validRefreshToken(strings.Repeat("a", 43)) {
		t.Error("validRefreshToken rejected a normal opaque token")
	}
}

func TestLoadRefreshTokenClearsInvalidSecret(t *testing.T) {
	cliEnv(t)
	if err := keychain.Set(serviceName, refreshKey, "corrupt value\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRefreshToken(); err == nil {
		t.Fatal("loadRefreshToken accepted a corrupt secret")
	}
	if _, err := keychain.Get(serviceName, refreshKey); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("corrupt secret was not cleared: %v", err)
	}
}

func TestRecoverConnectionFromFiles(t *testing.T) {
	cliEnv(t)
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg.key"), []byte(key.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	conf := "[Interface]\nPrivateKey = secret\nAddress = 10.42.0.7/32, fd00:7670:6e00::a7:7/128\nDNS = 10.42.0.1\n"
	if err := os.WriteFile(filepath.Join(dir, "wg.conf"), []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	publicKey, profiles, err := recoverConnectionFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if publicKey != key.PublicKey().String() || len(profiles) != 1 ||
		profiles[0].AssignedIP != "10.42.0.7/32" || profiles[0].Interface != "wg0" {
		t.Fatalf("recovered (%q, %+v)", publicKey, profiles)
	}
	if err := os.Remove(filepath.Join(dir, "wg.conf")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := recoverConnectionFromFiles(); err == nil ||
		!strings.Contains(err.Error(), "cannot recover the peer from wg.conf") {
		t.Fatalf("recovery without wg.conf = %v, want the original error message", err)
	}
}

// TestRecoverMultipleProfilesFromFiles checks that all profile configs left
// after a multi-profile connect are recovered, including their interface
// names and IPv4 leases, and that disconnect tears down every interface.
func TestRecoverMultipleProfilesFromFiles(t *testing.T) {
	cliEnv(t)
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg.key"), []byte(key.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configs := map[string]string{
		"wg.conf":     "[Interface]\nAddress = 10.43.0.4/32, fd00:7670:6e00::4/128\nDNS = 10.43.0.1\n",
		"wg-1.conf":   "[Interface]\nAddress = 10.43.1.5/32, fd00:7670:6e00::105/128\n",
		"wg-2.conf":   "[Interface]\nAddress = 10.43.2.6/32\n",
		"wg-old.conf": "[Interface]\nAddress = 10.99.0.1/32\n", // must be ignored
	}
	for name, body := range configs {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}

	publicKey, profiles, err := recoverConnectionFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if publicKey != key.PublicKey().String() {
		t.Fatalf("recovered key = %q, want %q", publicKey, key.PublicKey().String())
	}
	want := []recoveredProfile{
		{Interface: "wg0", AssignedIP: "10.43.0.4/32"},
		{Interface: "wg1", AssignedIP: "10.43.1.5/32"},
		{Interface: "wg2", AssignedIP: "10.43.2.6/32"},
	}
	if !reflect.DeepEqual(profiles, want) {
		t.Fatalf("recovered profiles = %+v, want %+v", profiles, want)
	}

	var mu sync.Mutex
	var deleteBody map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete && r.URL.Path == "/sessions/current" {
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&deleteBody)
			mu.Unlock()
		}
		if r.URL.Path == "/token" {
			fmt.Fprint(w, `{"access_token":"access","refresh_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expires_in":3600}`)
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := keychain.Set(serviceName, refreshKey, strings.Repeat("r", 43)); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr strings.Builder
	cmd := disconnectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"wg0", "wg1", "wg2"} {
		if !strings.Contains(stderr.String(), "ip link del "+iface) {
			t.Errorf("disconnect did not tear down recovered %q:\n%s", iface, stderr.String())
		}
	}
	if strings.Contains(stderr.String(), "wg-old") {
		t.Errorf("disconnect tore down an unrecognised config:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "Disconnected; session revoked.") {
		t.Errorf("user-facing disconnect message changed: %q", stdout.String())
	}
	mu.Lock()
	got := deleteBody
	mu.Unlock()
	if got["public_key"] != key.PublicKey().String() || got["assigned_ip"] != "10.43.0.4/32" {
		t.Errorf("disconnect body = %v, want recovered key and profile-0 IP", got)
	}
}

func TestConnectReplacesExistingSession(t *testing.T) {
	cliEnv(t)
	fakeNet(t)
	orig := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(string, wgtypes.Config) error { return nil }}
	}
	t.Cleanup(func() { newTunnelManager = orig })

	serverKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var paths []string
	var deleteBody, postBody map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/sessions/current":
			_ = json.NewDecoder(r.Body).Decode(&deleteBody)
		case r.Method == http.MethodPost && r.URL.Path == "/sessions":
			_ = json.NewDecoder(r.Body).Decode(&postBody)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/sessions" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":%q,"endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.5/32","allowed_ips":["10.10.0.0/16"],"dns":"","mtu":1420,"policy_version":1,"selection":true}`,
				serverKey.PublicKey().String())
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)

	// A dry-run state records the peer exactly like a real connect, so it must
	// be replaced too. Teardown runs before the new POST /sessions.
	if err := saveState(state{
		AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour),
		Connected: true, PublicKey: "old-peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0", PublicKey: "old-peer",
			AssignedIP: "10.42.0.4/32", Endpoint: "203.0.113.7:51820"}},
	}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	cmd := connectCmd()
	cmd.SetArgs([]string{"--dry-run", "--gateway", "gw-a,gw-b", "--gateway", "embedded"})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("connect replacing an existing session: %v\nstderr: %s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Previous tunnel replaced.") {
		t.Errorf("connect did not report the replaced tunnel:\n%s", stderr.String())
	}
	mu.Lock()
	gotPaths, gotDelete, gotPost := append([]string(nil), paths...), deleteBody, postBody
	mu.Unlock()
	joined := strings.Join(gotPaths, ",")
	if !strings.Contains(joined, "DELETE /sessions/current") ||
		strings.Index(joined, "DELETE /sessions/current") > strings.Index(joined, "POST /sessions") {
		t.Fatalf("connect must tear down before opening a new session: %q", gotPaths)
	}
	if gotDelete["keep_session"] != true || gotDelete["public_key"] != "old-peer" {
		t.Errorf("old session teardown body = %v, want keep_session + old public key", gotDelete)
	}
	gateways, _ := gotPost["gateways"].([]any)
	if len(gateways) != 3 || gateways[0] != "gw-a" || gateways[1] != "gw-b" || gateways[2] != "embedded" {
		t.Errorf("gateway selection sent to the server = %v", gotPost["gateways"])
	}
	st := loadState()
	if st.PublicKey == "" || st.PublicKey == "old-peer" {
		t.Errorf("new session did not replace the recorded peer: %+v", st)
	}
}

func TestLogoutTearsDownConnectedPeer(t *testing.T) {
	cliEnv(t)
	var mu sync.Mutex
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)

	if err := saveState(state{
		AccessToken: "valid-access", ExpiresAt: time.Now().Add(time.Hour),
		Connected: true, PublicKey: "peer-to-remove", AssignedIP: "10.42.0.5/32",
	}); err != nil {
		t.Fatal(err)
	}
	if err := keychain.Set(serviceName, refreshKey, strings.Repeat("k", 43)); err != nil {
		t.Fatal(err)
	}
	cmd := logoutCmd()
	cmd.SetArgs([]string{})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	got := strings.Join(paths, ",")
	mu.Unlock()
	for _, want := range []string{"DELETE /sessions/current", "POST /logout"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in requests %q", want, got)
		}
	}
	if _, err := os.Stat(filepath.Join(configDir(), "state.json")); !os.IsNotExist(err) {
		t.Errorf("state not cleared by logout: %v", err)
	}
	if _, err := keychain.Get(serviceName, refreshKey); !errors.Is(err, keychain.ErrNotFound) {
		t.Errorf("refresh token not cleared by logout: %v", err)
	}
}

func TestDisconnectAfterStateDeletedRecoversPeer(t *testing.T) {
	cliEnv(t)
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg.key"), []byte(key.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg.conf"), []byte("[Interface]\nAddress = 10.42.0.6/32\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := keychain.Set(serviceName, refreshKey, strings.Repeat("d", 43)); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var disconnectBody map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/sessions/current" {
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&disconnectBody)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)

	cmd := disconnectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotKey, gotIP := disconnectBody["public_key"], disconnectBody["assigned_ip"]
	mu.Unlock()
	if gotKey != key.PublicKey().String() || gotIP != "10.42.0.6/32" {
		t.Errorf("disconnect body = %v, want recovered key %q and IP 10.42.0.6/32", disconnectBody, key.PublicKey().String())
	}
	if _, err := keychain.Get(serviceName, refreshKey); !errors.Is(err, keychain.ErrNotFound) {
		t.Errorf("refresh token was not deleted on disconnect: %v", err)
	}
}

func TestStateWithoutProfilesLoads(t *testing.T) {
	cliEnv(t)
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// A state.json written before multi-profile support has no profiles key.
	legacy := `{"access_token":"access","expires_at":"2030-01-01T00:00:00Z",` +
		`"policy_version":4,"public_key":"peer","assigned_ip":"10.42.0.5/32",` +
		`"interface":"wg0","connected":true}`
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	st := loadState()
	if st.PublicKey != "peer" || st.AssignedIP != "10.42.0.5/32" || st.Interface != "wg0" ||
		st.PolicyVersion != 4 || !st.Connected || len(st.Profiles) != 0 {
		t.Fatalf("legacy state loaded as %+v", st)
	}
	iface := stateInterfaces(st)
	if len(iface) != 1 || iface[0] != "wg0" {
		t.Fatalf("legacy interfaces = %v, want [wg0]", iface)
	}
	profiles := stateProfiles(st)
	if len(profiles) != 1 || profiles[0].Interface != "wg0" || profiles[0].GatewayName != "embedded" {
		t.Fatalf("synthesised state profiles = %+v", profiles)
	}
	// Re-saving must not invent a profiles array, and must keep mode 0600.
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"profiles"`) {
		t.Errorf("saveState added profiles to a legacy state: %s", b)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("state mode = %o, want 600", info.Mode().Perm())
	}
}

func TestMultiProfileStateRoundTrip(t *testing.T) {
	cliEnv(t)
	st := state{
		AccessToken: "access", ExpiresAt: time.Now().Add(time.Hour).UTC(),
		PolicyVersion: 9, PublicKey: "shared-peer", AssignedIP: "10.43.0.4/32",
		Interface: "wg0", Connected: true,
		Profiles: []stateProfile{
			{
				Index: 0, GatewayName: "embedded", Interface: "wg0", PublicKey: "shared-peer",
				ServerPubKey: "wF77etzgiR/nPWKEVlhhUVoa1haROm8AXTfKfmZy2JM=", AssignedIP: "10.43.0.4/32", AssignedIPv6: "fd00:7670:6e00::4/128",
				Endpoint: "127.0.0.1:51820", AllowedIPs: []string{"10.10.0.0/16"}, DNS: "10.43.0.1", MTU: 1420,
			},
			{
				Index: 1, GatewayID: "gw-2", GatewayName: "eu-west", Interface: "wg1", PublicKey: "shared-peer",
				ServerPubKey: "yBfMnikwQcXNpJPZu8x5f2PpC2t2UEmTm8h7d4Po42k=", AssignedIP: "10.43.1.5/32", AssignedIPv6: "fd00:7670:6e00::105/128",
				Endpoint: "198.51.100.2:51820", AllowedIPs: []string{"10.20.0.0/16", "10.30.0.0/16"},
				DNS: "10.43.1.1", MTU: 1380,
			},
		},
	}
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir(), "state.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("state mode = %o, want 600", info.Mode().Perm())
	}
	got := loadState()
	if len(got.Profiles) != 2 {
		t.Fatalf("loaded %d profiles, want 2", len(got.Profiles))
	}
	if !reflect.DeepEqual(got.Profiles, st.Profiles) {
		t.Fatalf("profile round trip failed:\ngot  %+v\nwant %+v", got.Profiles, st.Profiles)
	}
	if got.Interface != "wg0" || got.AssignedIP != "10.43.0.4/32" || got.PublicKey != "shared-peer" {
		t.Errorf("top-level fields changed: %+v", got)
	}
	ifaces := stateInterfaces(got)
	if len(ifaces) != 2 || ifaces[0] != "wg0" || ifaces[1] != "wg1" {
		t.Fatalf("stateInterfaces = %v, want [wg0 wg1]", ifaces)
	}
}

func TestLoginJSONWritesOnlyJSONObjectToStdout(t *testing.T) {
	var loginBody map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/login" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&loginBody)
		_, _ = io.WriteString(w, `{"access_token":"at","refresh_token":"rt","expires_in":3600,`+
			`"user":{"user_id":"u1","email":"alice@example.com","groups":[]}}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	oldJSON := jsonOutput
	jsonOutput = true
	defer func() { jsonOutput = oldJSON }()

	var stdout, stderr bytes.Buffer
	cmd := loginCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"--code", "ABCD-EFGH"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("login --json stdout is not JSON: %q (%v)", stdout.String(), err)
	}
	if got["logged_in"] != true || got["user"] != "alice@example.com" {
		t.Fatalf("login JSON = %v", got)
	}
	if loginBody["code"] != "ABCD-EFGH" {
		t.Fatalf("login request body = %v", loginBody)
	}
	if strings.Contains(stdout.String(), "Open ") || strings.Contains(stdout.String(), "Logged in") {
		t.Fatalf("human-readable progress leaked into stdout: %q", stdout.String())
	}
	// Instructions belong on stderr; the URL is always printed so a headless
	// user can open it themselves.
	if !strings.Contains(stderr.String(), "/auth/google/start?context=cli") {
		t.Fatalf("login URL missing from stderr: %q", stderr.String())
	}
}

func TestProfileInterfaceNames(t *testing.T) {
	for _, tc := range []struct {
		base  string
		index int
		want  string
	}{
		{"wg0", 0, "wg0"},
		{"wg0", 1, "wg1"},
		{"wg0", 2, "wg2"},
		{"bastio", 1, "bastio1"},
		{"wg2", 1, "wg1"},
		{"wg2", 2, "wg-2"},
	} {
		if got := profileInterface(tc.base, tc.index); got != tc.want {
			t.Errorf("profileInterface(%q, %d) = %q, want %q", tc.base, tc.index, got, tc.want)
		}
	}
	for _, base := range []string{"wg0", "wg2", "bastio12", "wg-2"} {
		seen := map[string]bool{base: true}
		for i := 1; i <= 5; i++ {
			name := profileInterface(base, i)
			if seen[name] {
				t.Fatalf("profileInterface(%q, %d) reused %q", base, i, name)
			}
			seen[name] = true
		}
	}
}

// multiProfileResponse mirrors the fixed POST /sessions contract: flat fields
// for profile 0 plus a profiles array. Each profile has its own AllowedIPs.
const multiProfileResponse = `{
	"interface":"wg0","server_public_key":"wF77etzgiR/nPWKEVlhhUVoa1haROm8AXTfKfmZy2JM=","endpoint":"127.0.0.1:51820",
	"assigned_ip":"10.43.0.4/32","assigned_ipv6":"fd00:7670:6e00::4/128",
	"allowed_ips":["10.10.0.0/16"],"dns":"10.43.0.1","mtu":1420,
	"expires_in":3600,"policy_version":5,
	"profiles":[
		{"index":0,"gateway_id":"","gateway_name":"embedded","interface":"wg0",
		 "server_public_key":"wF77etzgiR/nPWKEVlhhUVoa1haROm8AXTfKfmZy2JM=","endpoint":"127.0.0.1:51820","assigned_ip":"10.43.0.4/32",
		 "assigned_ipv6":"fd00:7670:6e00::4/128","allowed_ips":["10.10.0.0/16"],"dns":"10.43.0.1","mtu":1420},
		{"index":1,"gateway_id":"gw-2","gateway_name":"eu-west","interface":"wg1",
		 "server_public_key":"yBfMnikwQcXNpJPZu8x5f2PpC2t2UEmTm8h7d4Po42k=","endpoint":"198.51.100.2:51820","assigned_ip":"10.43.1.5/32",
		 "assigned_ipv6":"fd00:7670:6e00::105/128","allowed_ips":["10.20.0.0/16"],"dns":"10.43.1.1","mtu":1380}
	]}`

func TestConnectConfiguresEveryProfile(t *testing.T) {
	cliEnv(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sessions":
			fmt.Fprint(w, multiProfileResponse)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr strings.Builder
	cmd := connectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	for _, want := range []string{
		"wg setconf wg0 ", "wg setconf wg1 ",
		"ip route add 10.10.0.0/16 dev wg0", "ip route add 10.20.0.0/16 dev wg1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("connect dry run missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(stderr.String(), "Requesting peer configuration") {
		t.Errorf("progress not written to stderr: %q", stderr.String())
	}

	for i, want := range []struct {
		iface, key, address, allowed string
	}{
		{"wg0", "wF77etzgiR/nPWKEVlhhUVoa1haROm8AXTfKfmZy2JM=", "10.43.0.4/32", "10.10.0.0/16"},
		{"wg1", "yBfMnikwQcXNpJPZu8x5f2PpC2t2UEmTm8h7d4Po42k=", "10.43.1.5/32", "10.20.0.0/16"},
	} {
		b, err := os.ReadFile(profileConfigPath(i))
		if err != nil {
			t.Fatalf("profile %d config: %v", i, err)
		}
		conf := string(b)
		if !strings.Contains(conf, "PublicKey = "+want.key) ||
			!strings.Contains(conf, "Address = "+want.address) ||
			!strings.Contains(conf, "AllowedIPs = "+want.allowed) {
			t.Errorf("profile %d (%s) config = %s", i, want.iface, conf)
		}
	}
	st := loadState()
	if len(st.Profiles) != 2 {
		t.Fatalf("saved %d profiles, want 2: %+v", len(st.Profiles), st)
	}
	if st.Interface != "wg0" || st.AssignedIP != "10.43.0.4/32" || st.Profiles[0].Interface != st.Interface ||
		st.Profiles[0].AssignedIP != st.AssignedIP || st.PublicKey == "" ||
		st.Profiles[0].PublicKey != st.PublicKey || st.Profiles[1].PublicKey != st.PublicKey {
		t.Fatalf("top-level fields do not mirror profile 0: %+v", st)
	}
	if st.Profiles[1].GatewayID != "gw-2" || st.Profiles[1].GatewayName != "eu-west" ||
		st.Profiles[1].Endpoint != "198.51.100.2:51820" {
		t.Errorf("profile 1 metadata lost: %+v", st.Profiles[1])
	}
}

// TestConnectRollbackTearsDownAllInterfaces fails the second device
// configuration and checks that both profile interfaces are removed before
// the server-side session is revoked.
func TestConnectRollbackTearsDownAllInterfaces(t *testing.T) {
	cliEnv(t)
	bin := t.TempDir()
	countFile := filepath.Join(t.TempDir(), "configure-count")
	t.Setenv("PATH", bin)
	writeScript := func(name, body string) {
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeScript("ip", "exit 0")
	originalManager := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(_ string, _ wgtypes.Config) error {
			n := 0
			if b, err := os.ReadFile(countFile); err == nil {
				_, _ = fmt.Sscan(string(b), &n)
			}
			n++
			_ = os.WriteFile(countFile, []byte(fmt.Sprint(n)), 0600)
			if n >= 2 {
				return fmt.Errorf("injected configure failure")
			}
			return nil
		}}
	}
	t.Cleanup(func() { newTunnelManager = originalManager })

	var mu sync.Mutex
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" {
			fmt.Fprint(w, multiProfileResponse)
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr strings.Builder
	cmd := connectCmd()
	cmd.SetArgs([]string{})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "run 'bastio login' again") {
		t.Fatalf("connect error = %v, want an explicit rollback/login message", err)
	}
	teardown := stderr.String()
	for _, want := range []string{"ip link del wg1", "ip link del wg0"} {
		if !strings.Contains(teardown, want) {
			t.Errorf("rollback did not tear down %q:\n%s", want, teardown)
		}
	}
	if strings.Contains(stdout.String(), "ip link del") {
		t.Errorf("teardown progress leaked to stdout:\n%s", stdout.String())
	}
	mu.Lock()
	got := strings.Join(paths, ",")
	mu.Unlock()
	if !strings.Contains(got, "DELETE /sessions/current") {
		t.Errorf("rollback did not revoke the session: %q", got)
	}
	if _, err := os.Stat(filepath.Join(configDir(), "state.json")); !os.IsNotExist(err) {
		t.Errorf("state not cleared after rollback: %v", err)
	}
}

func TestDisconnectTearsDownEveryProfile(t *testing.T) {
	cliEnv(t)
	var mu sync.Mutex
	var deleteBody map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/sessions/current" {
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&deleteBody)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := saveState(state{
		AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour),
		Connected: true, PublicKey: "peer", AssignedIP: "10.43.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{
			{Index: 0, Interface: "wg0", AssignedIP: "10.43.0.4/32"},
			{Index: 1, Interface: "wg1", AssignedIP: "10.43.1.5/32"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr strings.Builder
	cmd := disconnectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"wg0", "wg1"} {
		if !strings.Contains(stderr.String(), "ip link del "+iface) {
			t.Errorf("disconnect did not tear down %q:\n%s", iface, stderr.String())
		}
		if strings.Contains(stdout.String(), "ip link del "+iface) {
			t.Errorf("teardown progress leaked to stdout:\n%s", stdout.String())
		}
	}
	if !strings.Contains(stdout.String(), "Disconnected; session revoked.") {
		t.Errorf("user-facing disconnect message changed: %q", stdout.String())
	}
	mu.Lock()
	got := deleteBody
	mu.Unlock()
	if got["public_key"] != "peer" || got["assigned_ip"] != "10.43.0.4/32" {
		t.Errorf("disconnect body = %v, want profile-0 peer identity", got)
	}
	st := loadState()
	if len(st.Profiles) != 0 || st.Interface != "" || st.Connected {
		t.Errorf("state not cleared after disconnect: %+v", st)
	}
}

func TestLogoutTearsDownEveryProfile(t *testing.T) {
	cliEnv(t)
	fakeNet(t)
	var mu sync.Mutex
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	connected := state{
		AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour),
		Connected: true, PublicKey: "peer", AssignedIP: "10.43.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{
			{Index: 0, Interface: "wg0"}, {Index: 1, Interface: "wg1"},
		},
	}
	if err := saveState(connected); err != nil {
		t.Fatal(err)
	}
	testPrivState(t, connected)

	var stderr strings.Builder
	cmd := logoutCmd()
	cmd.SetArgs([]string{})
	cmd.SetOut(io.Discard)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"wg0", "wg1"} {
		if !strings.Contains(stderr.String(), "ip link del "+iface) {
			t.Errorf("logout did not tear down %q:\n%s", iface, stderr.String())
		}
	}
	mu.Lock()
	got := strings.Join(paths, ",")
	mu.Unlock()
	for _, want := range []string{"DELETE /sessions/current", "POST /logout"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in requests %q", want, got)
		}
	}
}

func TestStatusKeepsFirstLinesAndAppendsProfiles(t *testing.T) {
	cliEnv(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"user":{"email":"user@example.com","user_id":"u1","groups":["dev"]},"policy_version":5}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := saveState(state{
		AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour),
		Connected: true, PublicKey: "peer", AssignedIP: "10.43.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{
			{Index: 0, GatewayName: "embedded", Interface: "wg0", AssignedIP: "10.43.0.4/32", AllowedIPs: []string{"10.10.0.0/16"}},
			{Index: 1, GatewayID: "gw-2", GatewayName: "eu-west", Interface: "wg1", AssignedIP: "10.43.1.5/32", AllowedIPs: []string{"10.20.0.0/16"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var buf strings.Builder
	cmd := statusCmd()
	cmd.SetArgs([]string{})
	cmd.SetOut(&buf)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	wantFirst := []string{
		"user           : user@example.com",
		"id             : u1",
		"groups         : dev",
		"policy version : 5",
	}
	for i, want := range wantFirst {
		if i >= len(lines) || lines[i] != want {
			t.Fatalf("status line %d = %q, want %q\n%s", i, lineAt(lines, i), want, buf.String())
		}
	}
	if !strings.HasPrefix(lineAt(lines, 4), "session expires: ") {
		t.Fatalf("status line 4 = %q, want session expiry\n%s", lineAt(lines, 4), buf.String())
	}
	if lineAt(lines, 5) != "tunnel         : wg0 (10.43.0.4/32)" {
		t.Fatalf("status line 5 = %q\n%s", lineAt(lines, 5), buf.String())
	}
	if !strings.Contains(buf.String(), "profile 0") || !strings.Contains(buf.String(), "profile 1") ||
		!strings.Contains(buf.String(), "via eu-west") {
		t.Errorf("status did not append per-profile lines:\n%s", buf.String())
	}

	jsonOutput = true
	defer func() { jsonOutput = false }()
	buf.Reset()
	cmd = statusCmd()
	cmd.SetArgs([]string{})
	cmd.SetOut(&buf)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Profiles []struct {
			Index     int    `json:"index"`
			Interface string `json:"interface"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(buf.String()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Profiles) != 2 || out.Profiles[1].Interface != "wg1" {
		t.Errorf("status --json profiles = %+v", out.Profiles)
	}
}

func lineAt(lines []string, i int) string {
	if i < 0 || i >= len(lines) {
		return "<missing>"
	}
	return lines[i]
}

func TestConnectRollsBackFailedTunnel(t *testing.T) {
	cliEnv(t)
	var mu sync.Mutex
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"new-access","refresh_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expires_in":3600}`)
		case "/sessions":
			// An empty interface makes mgr.Up fail after the server
			// registered the peer.
			fmt.Fprint(w, `{"interface":"","server_public_key":"wSgZDkJJ3yf4Pk11g6CxbaeiEnh/tjjhzoZrDUACLN8=","endpoint":"127.0.0.1:51820","assigned_ip":"10.42.0.9/32","allowed_ips":["10.10.0.0/16"],"policy_version":1}`)
		default:
			fmt.Fprint(w, `{"status":"ok"}`)
		}
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)

	if err := saveState(state{AccessToken: "expired", ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := keychain.Set(serviceName, refreshKey, strings.Repeat("r", 43)); err != nil {
		t.Fatal(err)
	}
	cmd := connectCmd()
	cmd.SetArgs([]string{})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "run 'bastio login' again") {
		t.Fatalf("connect error = %v, want an explicit rollback/login message", err)
	}

	mu.Lock()
	got := strings.Join(paths, ",")
	mu.Unlock()
	for _, want := range []string{"POST /sessions", "DELETE /sessions/current"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in requests %q", want, got)
		}
	}
	if _, err := os.Stat(filepath.Join(configDir(), "state.json")); !os.IsNotExist(err) {
		t.Errorf("local state was not cleared after rollback: %v", err)
	}
	if _, err := keychain.Get(serviceName, refreshKey); !errors.Is(err, keychain.ErrNotFound) {
		t.Errorf("refresh token was not cleared after rollback: %v", err)
	}
}
