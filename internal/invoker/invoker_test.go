package invoker

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func fakeLookup(accounts map[string]*user.User) func(string) (*user.User, error) {
	return func(name string) (*user.User, error) {
		if u, ok := accounts[name]; ok {
			return u, nil
		}
		return nil, errors.New("unknown user")
	}
}

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func statOwner(t *testing.T, path string) (uid, gid int) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no syscall.Stat_t on this platform")
	}
	return int(st.Uid), int(st.Gid)
}

func TestDetectNotSudo(t *testing.T) {
	lookup := fakeLookup(nil)
	if got, err := Detect(envFrom(map[string]string{"SUDO_USER": "alice"}), 1000, lookup, "linux"); got != nil || err != nil {
		t.Fatalf("non-root Detect = %+v, %v; want nil, nil", got, err)
	}
	if got, err := Detect(envFrom(nil), 0, lookup, "linux"); got != nil || err != nil {
		t.Fatalf("root without SUDO_USER Detect = %+v, %v; want nil, nil", got, err)
	}
}

// The invoking user's home and default config directory are used, never
// root's ~/.config; SUDO_UID/SUDO_GID must agree with the account.
func TestDetectSudoUsesInvokingUser(t *testing.T) {
	lookup := fakeLookup(map[string]*user.User{
		"alice": {Uid: "1000", Gid: "1000", Username: "alice", HomeDir: "/home/alice"},
	})
	got, err := Detect(envFrom(map[string]string{
		"SUDO_USER": "alice", "SUDO_UID": "1000", "SUDO_GID": "1000",
	}), 0, lookup, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.User != "alice" || got.UID != 1000 || got.GID != 1000 {
		t.Fatalf("Detect = %+v", got)
	}
	if got.Home != "/home/alice" || got.ConfigDir != "/home/alice/.config" {
		t.Fatalf("home/config = %q/%q", got.Home, got.ConfigDir)
	}

	// XDG_CONFIG_HOME is never trusted under sudo: it comes from the caller's
	// environment and could point at /etc or another user's home.
	for _, xdg := range []string{"/srv/alice-config", "/etc", "relative/dir"} {
		got, err = Detect(envFrom(map[string]string{
			"SUDO_USER": "alice", "XDG_CONFIG_HOME": xdg,
		}), 0, lookup, "linux")
		if err != nil {
			t.Fatal(err)
		}
		if got.ConfigDir != "/home/alice/.config" {
			t.Fatalf("XDG_CONFIG_HOME=%q leaked into the sudo config dir: %q", xdg, got.ConfigDir)
		}
	}

	// macOS keeps os.UserConfigDir's layout.
	got, err = Detect(envFrom(map[string]string{"SUDO_USER": "alice"}), 0, lookup, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join("/home/alice", "Library", "Application Support"); got.ConfigDir != want {
		t.Fatalf("darwin config dir = %q, want %q", got.ConfigDir, want)
	}
}

func TestDetectRefusesUnresolvableInvoker(t *testing.T) {
	lookup := fakeLookup(nil)
	_, err := Detect(envFrom(map[string]string{"SUDO_USER": "ghost"}), 0, lookup, "linux")
	if err == nil {
		t.Fatal("Detect accepted an unknown SUDO_USER")
	}
	if !strings.Contains(err.Error(), "cannot be resolved") {
		t.Fatalf("error %q does not say the user cannot be resolved", err)
	}
}

func TestDetectRefusesMismatchedIDs(t *testing.T) {
	lookup := fakeLookup(map[string]*user.User{
		"alice": {Uid: "1000", Gid: "1000", HomeDir: "/home/alice"},
	})
	for _, env := range []map[string]string{
		{"SUDO_USER": "alice", "SUDO_UID": "0"},
		{"SUDO_USER": "alice", "SUDO_GID": "0"},
	} {
		if _, err := Detect(envFrom(env), 0, lookup, "linux"); err == nil {
			t.Fatalf("Detect accepted %v", env)
		}
	}
}

func TestDetectRefusesRelativeHome(t *testing.T) {
	lookup := fakeLookup(map[string]*user.User{
		"alice": {Uid: "1000", Gid: "1000", HomeDir: "alice"},
	})
	if _, err := Detect(envFrom(map[string]string{"SUDO_USER": "alice"}), 0, lookup, "linux"); err == nil {
		t.Fatal("Detect accepted a relative home directory")
	}
}

// Activate resolves once from the real environment; Reset is the test hook.
func TestActivateCaches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SUDO_USER does not exist on Windows")
	}
	if os.Geteuid() != 0 {
		t.Skip("sudo semantics need a root process")
	}
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1000")
	t.Setenv("XDG_CONFIG_HOME", "")
	Reset()
	t.Cleanup(Reset)
	// The real alice account usually does not exist on the test host; either
	// a clear resolution error or a resolved identity is acceptable, but it
	// must be cached.
	err := Activate()
	if err2 := Activate(); err2 != err {
		t.Fatalf("Activate is not cached: %v then %v", err, err2)
	}
	if err == nil {
		if Active() == nil {
			t.Fatal("Activate succeeded without an active identity")
		}
	} else if Active() != nil {
		t.Fatalf("failed Activate left an identity: %+v", Active())
	}
}

// A symlinked ~/.config pointing outside the home must never become a root
// write target (XDG is ignored, but the home layout itself can be tampered).
func TestCheckPathRejectsSymlinkOutsideHome(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(home, ".config")); err != nil {
		t.Fatal(err)
	}
	ident := &Identity{User: "alice", UID: 1000, GID: 1000, Home: home}
	path := filepath.Join(home, ".config", "bastio")
	if err := ident.CheckPath(path); err == nil {
		t.Fatal("CheckPath accepted a symlink outside home")
	}
	if err := ident.MkdirAll(path, 0700); err == nil {
		t.Fatal("MkdirAll accepted a symlink outside home")
	}
	if _, err := os.Stat(filepath.Join(outside, "bastio")); !os.IsNotExist(err) {
		t.Fatalf("root created a directory outside the user's home: %v", err)
	}
}

// Adopt gives new files to SUDO_UID:SUDO_GID. The test is skipped when the
// process cannot chown (GitHub's unit-test runner is not root).
func TestAdoptAndMkdirAll(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	ident := &Identity{User: "alice", UID: 1000, GID: 1000}
	base := t.TempDir()
	ident.Home = base
	dir := filepath.Join(base, "a", "b")
	if err := ident.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Dir(dir)} {
		if uid, gid := statOwner(t, p); uid != 1000 || gid != 1000 {
			t.Fatalf("%s owner = %d:%d, want 1000:1000", p, uid, gid)
		}
	}
	// The pre-existing base directory is not touched.
	if uid, gid := statOwner(t, base); uid != os.Getuid() || gid != os.Getgid() {
		t.Fatalf("existing directory owner changed to %d:%d", uid, gid)
	}
	f := filepath.Join(dir, "state.json")
	if err := os.WriteFile(f, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ident.Adopt(f); err != nil {
		t.Fatal(err)
	}
	if uid, gid := statOwner(t, f); uid != 1000 || gid != 1000 {
		t.Fatalf("file owner = %d:%d, want 1000:1000", uid, gid)
	}
	// Leave nothing behind that t.TempDir cannot remove.
	for _, p := range []string{f, dir, filepath.Dir(dir)} {
		if err := os.Chown(p, os.Getuid(), os.Getgid()); err != nil {
			t.Fatal(err)
		}
	}
}
