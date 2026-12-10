//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/invoker"
	"github.com/pvk689/bastio/internal/keychain"
	"github.com/pvk689/bastio/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func validPublicKey(t *testing.T) string {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().String()
}

// Root must ignore XDG_CONFIG_HOME even when it points outside the invoking
// user's home (for example /etc). The wiring goes through invoker.Activate.
func TestSudoXDGConfigHomeIgnored(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("sudo semantics need a root process")
	}
	cliEnv(t)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUDO_USER", u.Username)
	t.Setenv("SUDO_UID", u.Uid)
	t.Setenv("SUDO_GID", u.Gid)
	t.Setenv("XDG_CONFIG_HOME", "/etc")
	invoker.Reset()
	t.Cleanup(invoker.Reset)
	if err := invoker.Activate(); err != nil {
		t.Fatal(err)
	}
	got := keychain.ConfigDir()
	if got == "/etc" || strings.HasPrefix(got, "/etc/") {
		t.Fatalf("XDG_CONFIG_HOME=/etc leaked into the sudo config dir: %q", got)
	}
	if !strings.HasPrefix(got, u.HomeDir+string(os.PathSeparator)) {
		t.Fatalf("sudo config dir = %q, want a path under %q", got, u.HomeDir)
	}
}

// A symlinked config directory is a hard error under sudo: root must not write
// (or chown) wherever the link points.
func TestPrepareInvokerRejectsSymlinkedConfigDir(t *testing.T) {
	cliEnv(t)
	home := t.TempDir()
	base := filepath.Join(home, ".config")
	ident := &invoker.Identity{User: "alice", UID: 1000, GID: 1000, Home: home, ConfigDir: base}
	invoker.SetActive(ident)
	t.Cleanup(invoker.Reset)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(elsewhere, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(base, "bastio")); err != nil {
		t.Fatal(err)
	}
	err := prepareInvoker(io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not a real directory") {
		t.Fatalf("prepareInvoker with a symlinked config dir = %v", err)
	}
}

// Root must not follow a wg.key/wg.conf symlink into an arbitrary file.
func TestWgFilesRefuseSymlinks(t *testing.T) {
	cliEnv(t)
	if err := os.MkdirAll(configDir(), 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	keyLink := filepath.Join(configDir(), "wg.key")
	if err := os.Symlink(target, keyLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newKeyPair(); err == nil {
		t.Fatal("newKeyPair followed a symlinked wg.key")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Fatalf("symlink target was truncated: %q", got)
	}
	confLink := filepath.Join(configDir(), "wg.conf")
	if err := os.Symlink(target, confLink); err != nil {
		t.Fatal(err)
	}
	if err := writeFileNoFollow(confLink, []byte("wg-quick"), 0600); err == nil {
		t.Fatal("writeFileNoFollow followed a symlinked wg.conf")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Fatalf("symlink target was truncated: %q", got)
	}
}

// A normal user cannot tear down a live device (or revoke/clear the session
// while it stays up): fail with a sudo hint and keep state.json.
func TestNonRootDisconnectRefusesLiveTunnel(t *testing.T) {
	cliEnv(t)
	currentEUID = func() int { return 1000 }
	interfaceExists = func(string) bool { return true }
	st := state{Connected: true, PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "sudo bastio disconnect") {
		t.Fatalf("non-root disconnect = %v, want a sudo hint", err)
	}
	if got := loadState(); got.PublicKey != "peer" || !got.Connected {
		t.Fatalf("non-root disconnect changed state: %+v", got)
	}
	cmd = logoutCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err = cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "sudo bastio logout") {
		t.Fatalf("non-root logout = %v, want a sudo hint", err)
	}
	if got := loadState(); got.PublicKey != "peer" {
		t.Fatalf("non-root logout changed state: %+v", got)
	}
}

// Tampered user state (eth0 + a fake original gateway) must never make root
// delete a link or rewrite the default route.
func TestRootDisconnectRejectsTamperedState(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	interfaceExists = func(name string) bool { return name == "eth0" }
	st := state{Connected: true, PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "eth0",
		Profiles: []stateProfile{{Index: 0, Interface: "eth0", Gateway4: "10.9.9.9", Dev4: "eth0"}}}
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "root-owned session record") {
		t.Fatalf("tampered-state disconnect = %v, want a refusal", err)
	}
	cmds := readLog(t, log)
	if strings.Contains(cmds, "ip link del eth0") || strings.Contains(cmds, "route replace default") {
		t.Fatalf("root acted on tampered state:\n%s", cmds)
	}
	if got := loadState(); got.PublicKey != "peer" {
		t.Fatalf("refused disconnect lost state: %+v", got)
	}
}

// Even a root-owned record that names a non-WireGuard link is refused.
func TestPrivilegedTeardownVerifiesDevice(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	pub := validPublicKey(t)
	ps := privSession{PublicKey: pub, AssignedIP: "10.42.0.4/32", Profiles: []stateProfile{{Index: 0, Interface: "eth0"}}}
	if err := savePrivSession(privUID(), ps); err != nil {
		t.Fatal(err)
	}
	interfaceExists = func(string) bool { return true }
	verifyWireGuardDevice = func(iface, want string) error {
		return fmt.Errorf("refusing to tear down %s: not a WireGuard interface", iface)
	}
	st := state{Connected: true, PublicKey: pub, AssignedIP: "10.42.0.4/32", Interface: "eth0",
		Profiles: []stateProfile{{Index: 0, Interface: "eth0"}}}
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "not a WireGuard") {
		t.Fatalf("verified teardown = %v, want a refusal", err)
	}
	if strings.Contains(readLog(t, log), "ip link del eth0") {
		t.Fatalf("root deleted a non-WireGuard link")
	}
	if got := loadState(); got.PublicKey == "" {
		t.Fatalf("refused teardown lost state: %+v", got)
	}
}

// A non-root `connect --dry-run` must still replace a dry-run state without
// trying to read the root-only privileged record.
func TestNonRootReplacesDryRunState(t *testing.T) {
	cliEnv(t)
	currentEUID = func() int { return 1000 }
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
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/sessions" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.5/32","allowed_ips":["10.10.0.0/16"],"mtu":1420,"policy_version":1}`, serverKey.PublicKey())
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour),
		PublicKey: "old", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0", PublicKey: "old", AssignedIP: "10.42.0.4/32"}}}); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd := connectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("non-root dry-run replacement: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Previous tunnel replaced.") {
		t.Fatalf("replacement not reported: %s", stderr.String())
	}
}

// A real I/O error reading the token file must not be reported as "not logged
// in": the old code hid EACCES behind the login hint.
func TestLoadRefreshTokenReportsIOErrors(t *testing.T) {
	cliEnv(t)
	if err := os.MkdirAll(configDir(), 0700); err != nil {
		t.Fatal(err)
	}
	// A directory at the secret path makes ReadFile fail with EISDIR.
	if err := os.MkdirAll(filepath.Join(configDir(), refreshKey), 0700); err != nil {
		t.Fatal(err)
	}
	_, err := loadRefreshToken()
	if err == nil {
		t.Fatal("loadRefreshToken accepted a directory as a secret")
	}
	if !strings.Contains(err.Error(), "read the refresh token") {
		t.Errorf("I/O error not reported as such: %v", err)
	}
	if strings.Contains(err.Error(), "run 'bastio login' first") {
		t.Errorf("I/O error was masked as a missing login: %v", err)
	}
}

// A pending/old state from before a reboot has no live device and no /run
// record: non-root disconnect/logout must clear it instead of claiming the
// tunnel is up.
func TestNonRootAfterRebootClearsStaleState(t *testing.T) {
	cliEnv(t)
	currentEUID = func() int { return 1000 }
	interfaceExists = func(string) bool { return false }
	st := state{PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	cmd := disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("non-root disconnect after reboot: %v", err)
	}
	if got := loadState(); got.PublicKey != "" || got.Connected {
		t.Fatalf("stale state not cleared: %+v", got)
	}

	// Logout has the same live-device-only guard.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	st.AccessToken = "valid"
	st.ExpiresAt = time.Now().Add(time.Hour)
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	cmd = logoutCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("non-root logout after reboot: %v", err)
	}
	if _, err := os.Stat(statePath()); !os.IsNotExist(err) {
		t.Fatalf("stale state not removed by logout: %v", err)
	}
}

// The non-root connect guard must not block a replacement when the recorded
// device is already gone (reboot); it should fail later on the real network
// step instead of saying "the tunnel is up".
func TestNonRootConnectAfterRebootNotBlocked(t *testing.T) {
	cliEnv(t)
	currentEUID = func() int { return 1000 }
	interfaceExists = func(string) bool { return false }
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := ts.URL
	ts.Close() // connection refused
	t.Setenv("BASTIO_API_URL", url)
	if err := saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour),
		Connected: true, PublicKey: "old", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}); err != nil {
		t.Fatal(err)
	}
	cmd := connectCmd()
	cmd.SetArgs([]string{"--dry-run"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("connect with a closed control plane unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "the tunnel is up") {
		t.Fatalf("connect guard blocked a stale post-reboot state: %v", err)
	}
}

// Rollback must keep the root-owned record until the local teardown succeeds;
// a killed/partial teardown can then be finished by `sudo bastio disconnect`.
func TestRollbackKeepsPrivilegedRecordUntilTeardownSucceeds(t *testing.T) {
	cliEnv(t)
	pub := validPublicKey(t)
	ps := privSession{PublicKey: pub, AssignedIP: "10.42.0.4/32",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	if err := savePrivSession(privUID(), ps); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	failBin := t.TempDir()
	if err := os.WriteFile(filepath.Join(failBin, "ip"),
		[]byte("#!/bin/sh\necho \"ip $*\" >&2\ncase \"$*\" in *\"link del\"*) exit 2;; esac\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(failBin, "wg"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", failBin)
	created := []stateProfile{{Index: 0, Interface: "wg0"}}
	if err := rollbackConnect(context.Background(), io.Discard, newClient(), "access", pub,
		"10.42.0.4/32", created, false, errors.New("boom")); err == nil {
		t.Fatal("rollbackConnect did not report the connect failure")
	}
	if _, err := loadPrivSession(privUID()); err != nil {
		t.Fatalf("privileged record removed before local teardown succeeded: %v", err)
	}

	// A successful teardown removes it.
	fakeNet(t)
	if err := rollbackConnect(context.Background(), io.Discard, newClient(), "access", pub,
		"10.42.0.4/32", created, false, errors.New("boom")); err == nil {
		t.Fatal("rollbackConnect did not report the connect failure")
	}
	if _, err := loadPrivSession(privUID()); !os.IsNotExist(err) {
		t.Fatalf("privileged record not removed after successful teardown: %v", err)
	}
}

// The no-record hint after `sudo ip link del` must tell the user to retry
// logout, not the always-refused `sudo bastio login`.
func TestLogoutNoRecordHintRetriesLogout(t *testing.T) {
	cliEnv(t)
	interfaceExists = func(string) bool { return true }
	st := state{Connected: true, PublicKey: "peer", AssignedIP: "10.42.0.4/32", Interface: "wg0",
		Profiles: []stateProfile{{Index: 0, Interface: "wg0"}}}
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	cmd := logoutCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "retry 'sudo bastio logout'") {
		t.Fatalf("logout no-record hint = %v", err)
	}
	if strings.Contains(err.Error(), "sudo bastio login") {
		t.Fatalf("hint still points at the refused sudo login: %v", err)
	}
}

// A real root connect writes the privileged record; root disconnect uses it,
// removes the device and clears both records.
func TestRootConnectWritesPrivilegedSession(t *testing.T) {
	cliEnv(t)
	log := fakeNet(t)
	orig := newTunnelManager
	newTunnelManager = func(out io.Writer) *tunnel.Manager {
		return &tunnel.Manager{Out: out, Configure: func(string, wgtypes.Config) error { return nil }}
	}
	t.Cleanup(func() { newTunnelManager = orig })
	serverKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/sessions" {
			fmt.Fprintf(w, `{"interface":"wg0","server_public_key":"%s","endpoint":"203.0.113.7:51820",
"assigned_ip":"10.42.0.4/32","allowed_ips":["10.10.0.0/16"],"mtu":1420,"policy_version":1}`, serverKey.PublicKey())
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer ts.Close()
	t.Setenv("BASTIO_API_URL", ts.URL)
	if err := saveState(state{AccessToken: "valid", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cmd := connectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	ps, err := loadPrivSession(privUID())
	if err != nil {
		t.Fatalf("connect did not write the privileged session: %v", err)
	}
	if len(ps.Profiles) != 1 || ps.Profiles[0].Interface != "wg0" || ps.PublicKey == "" {
		t.Fatalf("privileged session = %+v", ps)
	}
	fi, err := os.Stat(privSessionPath(privUID()))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("privileged session mode = %04o, want 0600", fi.Mode().Perm())
	}

	interfaceExists = func(string) bool { return true }
	cmd = disconnectCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	cmds := readLog(t, log)
	if !strings.Contains(cmds, "ip link del wg0") {
		t.Fatalf("root disconnect did not delete wg0:\n%s", cmds)
	}
	if _, err := os.Stat(privSessionPath(privUID())); !os.IsNotExist(err) {
		t.Fatalf("privileged session not removed after disconnect: %v", err)
	}
	if got := loadState(); got.Connected || got.PublicKey != "" {
		t.Fatalf("state not cleared: %+v", got)
	}
}
