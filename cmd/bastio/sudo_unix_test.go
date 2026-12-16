//go:build unix

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pvk689/bastio/internal/invoker"
	"github.com/pvk689/bastio/internal/keychain"
)

// sudoIdentity installs an invoking-user identity. On a non-root test host the
// current ids are used so a same-owner chown (which POSIX allows) still
// exercises the real code path.
func sudoIdentity(t *testing.T) (*invoker.Identity, string) {
	t.Helper()
	uid, gid := 1000, 1000
	if os.Geteuid() != 0 {
		uid, gid = os.Getuid(), os.Getgid()
	}
	home := t.TempDir()
	base := filepath.Join(home, ".config")
	ident := &invoker.Identity{
		User: "alice", UID: uid, GID: gid,
		Home: home, ConfigDir: base,
	}
	invoker.SetActive(ident)
	t.Cleanup(invoker.Reset)
	return ident, base
}

func statOwnership(t *testing.T, path string) (uid, gid int, mode os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no syscall.Stat_t on this platform")
	}
	return int(st.Uid), int(st.Gid), fi.Mode().Perm()
}

// When root runs `sudo bastio connect`, every path must resolve to the
// invoking user's config directory, never root's.
func TestSudoConfigDirUsesInvokingUser(t *testing.T) {
	cliEnv(t)
	ident, base := sudoIdentity(t)
	if got, want := keychain.ConfigDir(), base; got != want {
		t.Fatalf("keychain.ConfigDir() = %q, want %q", got, want)
	}
	if got, want := configDir(), filepath.Join(base, "bastio"); got != want {
		t.Fatalf("configDir() = %q, want %q", got, want)
	}
	if got := statePath(); !strings.HasPrefix(got, filepath.Join(base, "bastio")+string(os.PathSeparator)) {
		t.Fatalf("statePath() = %q, want a path under %q", got, base)
	}
	// The invoking user's home is used even when root's HOME says otherwise.
	t.Setenv("HOME", "/root")
	if ident.Home == "" || strings.HasPrefix(ident.ConfigDir, "/root") {
		t.Fatalf("identity leaked root's home: %+v", ident)
	}
}

// `sudo bastio login` must refuse instead of writing tokens as root.
func TestLoginRefusedUnderSudo(t *testing.T) {
	cliEnv(t)
	_, base := sudoIdentity(t)
	cmd := loginCmd()
	cmd.SetArgs([]string{"--no-browser", "--code", "irrelevant"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("login under sudo succeeded")
	}
	for _, want := range []string{"must run as alice", "without sudo", "sudo bastio connect", "BASTIO_KEYCHAIN=file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not contain %q", err, want)
		}
	}
	dir := filepath.Join(base, "bastio")
	if _, statErr := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(statErr) {
		t.Errorf("login under sudo wrote state.json: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, refreshKey)); !os.IsNotExist(statErr) {
		t.Errorf("login under sudo wrote a refresh token: %v", statErr)
	}
}

// State, key, lock and file-fallback token must belong to the invoking user;
// otherwise their own `bastio status`/`disconnect` cannot read or replace them.
func TestSudoWritesFilesOwnedByInvokingUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	cliEnv(t)
	ident, _ := sudoIdentity(t)
	t.Setenv("BASTIO_KEYCHAIN", "file")

	if err := saveState(state{AccessToken: "token"}); err != nil {
		t.Fatal(err)
	}
	_, keyPath, err := newKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lock, err := acquireLock("state.lock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lock.release)
	if err := keychain.Set(serviceName, refreshKey, "rt-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	conf := profileConfigPath(0)
	if err := os.WriteFile(conf, []byte("[Interface]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := invoker.Adopt(conf); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		statePath(), keyPath, filepath.Join(configDir(), "state.lock"),
		filepath.Join(configDir(), refreshKey), conf,
	} {
		uid, gid, mode := statOwnership(t, path)
		if uid != ident.UID || gid != ident.GID {
			t.Errorf("%s owner = %d:%d, want %d:%d", path, uid, gid, ident.UID, ident.GID)
		}
		if mode != 0600 {
			t.Errorf("%s mode = %04o, want 0600", filepath.Base(path), mode)
		}
	}
	dirUID, dirGID, dirMode := statOwnership(t, configDir())
	if dirUID != ident.UID || dirGID != ident.GID {
		t.Errorf("config dir owner = %d:%d, want %d:%d", dirUID, dirGID, ident.UID, ident.GID)
	}
	if dirMode != 0700 {
		t.Errorf("config dir mode = %04o, want 0700", dirMode)
	}
}

func TestSudoLockHardlinkRejectedWithoutMutation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership assertions need root")
	}
	cliEnv(t)
	_, base := sudoIdentity(t)
	dir := filepath.Join(base, "bastio")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "state.lock")
	alias := filepath.Join(dir, "alias")
	if err := os.WriteFile(lockPath, []byte("old marker"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(lockPath, alias); err != nil {
		t.Fatal(err)
	}
	beforeUID, beforeGID, beforeMode := statOwnership(t, lockPath)
	if err := prepareInvoker(io.Discard); err != nil {
		t.Fatal(err)
	}
	if gotUID, gotGID, gotMode := statOwnership(t, lockPath); gotUID != beforeUID || gotGID != beforeGID || gotMode != beforeMode {
		t.Fatalf("prepareInvoker changed hardlink lock: %d:%d %04o", gotUID, gotGID, gotMode)
	}
	if _, err := acquireLock("state.lock"); err == nil {
		t.Fatal("accepted hardlinked lock")
	}
	for _, p := range []string{lockPath, alias} {
		uid, gid, mode := statOwnership(t, p)
		b, readErr := os.ReadFile(p)
		if readErr != nil || string(b) != "old marker" || uid != beforeUID || gid != beforeGID || mode != beforeMode {
			t.Errorf("%s changed: owner=%d:%d mode=%04o content=%q err=%v", p, uid, gid, mode, b, readErr)
		}
	}
}

func TestSudoForeignOwnerLockRejectedWithoutMutation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("foreign ownership assertions need root")
	}
	cliEnv(t)
	_, base := sudoIdentity(t)
	dir := filepath.Join(base, "bastio")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "refresh.lock")
	content := []byte("foreign lock")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	uid, gid, mode := statOwnership(t, path)
	if err := prepareInvoker(io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLock("refresh.lock"); err == nil {
		t.Fatal("accepted foreign-owned lock")
	}
	afterUID, afterGID, afterMode := statOwnership(t, path)
	afterContent, readErr := os.ReadFile(path)
	if readErr != nil || afterUID != uid || afterGID != gid || afterMode != mode || string(afterContent) != string(content) {
		t.Fatalf("foreign lock changed: owner=%d:%d mode=%04o content=%q err=%v", afterUID, afterGID, afterMode, afterContent, readErr)
	}
}

// A config directory left root-owned by an older client is repaired before the
// command runs, so an upgrade does not require a manual chown.
func TestSudoRepairsRootOwnedConfigDir(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	cliEnv(t)
	ident, base := sudoIdentity(t)
	dir := filepath.Join(base, "bastio")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.json", refreshKey, "wg.conf", "wg.key"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareInvoker(io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.json", refreshKey, "wg.conf", "wg.key"} {
		uid, gid, _ := statOwnership(t, filepath.Join(dir, name))
		if uid != ident.UID || gid != ident.GID {
			t.Errorf("%s owner = %d:%d, want %d:%d", name, uid, gid, ident.UID, ident.GID)
		}
	}
	if uid, gid, _ := statOwnership(t, dir); uid != ident.UID || gid != ident.GID {
		t.Errorf("config dir owner = %d:%d, want %d:%d", uid, gid, ident.UID, ident.GID)
	}
	if uid, gid, _ := statOwnership(t, filepath.Dir(dir)); uid != ident.UID || gid != ident.GID {
		t.Errorf("platform config dir owner = %d:%d, want %d:%d", uid, gid, ident.UID, ident.GID)
	}
}

// An unresolvable SUDO_USER fails the whole command tree before any state is
// read; it must never silently fall back to root's config.
func TestUnresolvableSudoUserFailsCommand(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only a root process can be started through sudo")
	}
	cliEnv(t)
	t.Setenv("SUDO_USER", "bastio-missing-invoker")
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	invoker.Reset()
	t.Cleanup(invoker.Reset)
	root := newRootCmd()
	root.SetArgs([]string{"status"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "cannot be resolved") {
		t.Fatalf("status with an unresolvable SUDO_USER = %v", err)
	}
}

// The refusal has to happen before the config is read, so a connected state
// cannot be replaced by a login under sudo either.
func TestSudoLoginRefusedEvenWhenConnected(t *testing.T) {
	cliEnv(t)
	_, _ = sudoIdentity(t)
	if err := saveState(state{Connected: true, PublicKey: "peer"}); err != nil {
		t.Fatal(err)
	}
	cmd := loginCmd()
	cmd.SetArgs(nil)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "must run as alice") {
		t.Fatalf("login under sudo was not refused: %v", err)
	}
	if st := loadState(); st.PublicKey != "peer" {
		t.Fatalf("refused login changed state: %+v", st)
	}
}
