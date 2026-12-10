// Package invoker resolves the user who invoked a root process through sudo
// and keeps the files that process writes for that user owned by them.
//
// The Bastio client needs CAP_NET_ADMIN to create a WireGuard interface, so
// `sudo bastio connect` runs as root. Without this package root would use its
// own $HOME (~root/.config/bastio), write root-owned state, and the user could
// no longer run `bastio status` or `bastio disconnect` without sudo.
package invoker

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Identity is the invoking user and the configuration directory that belongs
// to them.
type Identity struct {
	User      string
	UID       int
	GID       int
	Home      string
	ConfigDir string
}

var (
	active      *Identity
	activated   bool
	activateErr error
)

// Activate resolves the invoking user once per process. It is a no-op when the
// process is not root or was not started through sudo. The result (including a
// resolution error) is cached so every command sees the same identity.
func Activate() error {
	if activated {
		return activateErr
	}
	activated = true
	ident, err := Detect(os.Getenv, os.Geteuid(), user.Lookup, runtime.GOOS)
	if err != nil {
		activateErr = err
		return err
	}
	if ident != nil {
		// Never create a missing home as root for an unprivileged caller.
		if fi, statErr := os.Stat(ident.Home); statErr != nil || !fi.IsDir() {
			activateErr = fmt.Errorf("sudo: the invoking user %q has no usable home directory %s; run bastio as that user without sudo", ident.User, ident.Home)
			return activateErr
		}
	}
	active = ident
	return nil
}

// Active returns the resolved invoking user, or nil when the process is not
// running under sudo.
func Active() *Identity {
	return active
}

// SetActive installs an identity in-process. It exists for tests that cannot
// chown or become root; the CLI only ever calls Activate.
func SetActive(ident *Identity) {
	active = ident
	activated = ident != nil
	activateErr = nil
}

// Reset forgets the cached resolution. Tests use it between cases; the CLI
// resolves once at startup.
func Reset() {
	active = nil
	activated = false
	activateErr = nil
}

// Detect resolves the sudo invoker without touching package state. getenv,
// euid, lookup and goos are injected so the resolution can be unit-tested on
// any host. A nil Identity with a nil error means "not running under sudo".
func Detect(getenv func(string) string, euid int, lookup func(string) (*user.User, error), goos string) (*Identity, error) {
	sudoUser := getenv("SUDO_USER")
	if euid != 0 || sudoUser == "" {
		return nil, nil
	}
	u, err := lookup(sudoUser)
	if err != nil || u == nil {
		return nil, fmt.Errorf("sudo: the invoking user %q cannot be resolved (%v); run bastio as that user without sudo, or unset SUDO_USER to run it as root", sudoUser, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid < 0 {
		return nil, fmt.Errorf("sudo: the invoking user %q has an invalid uid %q; refusing to guess whose files to use", sudoUser, u.Uid)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid < 0 {
		return nil, fmt.Errorf("sudo: the invoking user %q has an invalid gid %q; refusing to guess whose files to use", sudoUser, u.Gid)
	}
	if raw := getenv("SUDO_UID"); raw != "" {
		want, convErr := strconv.Atoi(raw)
		if convErr != nil || want != uid {
			return nil, fmt.Errorf("sudo: SUDO_UID=%q does not match user %q (uid %d); refusing to mix identities", raw, sudoUser, uid)
		}
	}
	if raw := getenv("SUDO_GID"); raw != "" {
		want, convErr := strconv.Atoi(raw)
		if convErr != nil || want != gid {
			return nil, fmt.Errorf("sudo: SUDO_GID=%q does not match user %q (gid %d); refusing to mix identities", raw, sudoUser, gid)
		}
	}
	home := filepath.Clean(u.HomeDir)
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("sudo: the invoking user %q has no absolute home directory (%q); run bastio as that user without sudo", sudoUser, u.HomeDir)
	}
	// Never trust XDG_CONFIG_HOME here: it comes from the caller's
	// environment and root would follow it into any directory (including
	// /etc), chowning files on the user's behalf. Under sudo the config
	// directory is always the invoking user's platform default under home.
	configDir := platformConfigDir(home, goos)
	return &Identity{User: sudoUser, UID: uid, GID: gid, Home: home, ConfigDir: configDir}, nil
}

// platformConfigDir is os.UserConfigDir's layout for a given home directory.
// It is used for the sudo invoker because os.UserConfigDir would return root's
// directory.
func platformConfigDir(home, goos string) string {
	switch goos {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support")
	case "windows":
		return filepath.Join(home, "AppData", "Roaming")
	default:
		return filepath.Join(home, ".config")
	}
}

// Adopt gives path to the invoking user. It is a no-op outside sudo; a missing
// path is not an error so callers can adopt optional files.
func (i *Identity) Adopt(path string) error {
	if i == nil || path == "" {
		return nil
	}
	if err := i.CheckPath(path); err != nil {
		return err
	}
	if err := os.Lchown(path, i.UID, i.GID); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("hand %s to %s (uid %d): %w", path, i.User, i.UID, err)
	}
	return nil
}

// CheckPath refuses a path that resolves outside the invoking user's home
// (for example ~/.config being a symlink to /etc). Root must never create or
// chown files there on the user's behalf.
func (i *Identity) CheckPath(path string) error {
	if i == nil {
		return nil
	}
	home := i.Home
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	existing := filepath.Clean(path)
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			break
		}
		existing = parent
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return fmt.Errorf("refusing %s: cannot resolve %s: %w", path, existing, err)
	}
	rel, err := filepath.Rel(home, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("refusing %s: it resolves to %s outside the invoking user's home %s", path, real, i.Home)
	}
	return nil
}

// AdoptIfExists hands an existing path to the invoking user and ignores a
// missing one. Other errors (for example EPERM) are ignored as well: adopting
// pre-existing files is a repair, and the write that follows reports a real
// problem with a better message.
func (i *Identity) AdoptIfExists(path string) {
	if i == nil {
		return
	}
	if _, err := os.Lstat(path); err != nil {
		return
	}
	_ = i.Adopt(path)
}

// MkdirAll creates path and gives every directory it creates to the invoking
// user. Without the chown a root-created ~/.config (0700 root:root) would stop
// the user from running any later command.
func (i *Identity) MkdirAll(path string, perm os.FileMode) error {
	if i == nil {
		return os.MkdirAll(path, perm)
	}
	if err := i.CheckPath(path); err != nil {
		return err
	}
	var created []string
	for p := path; ; p = filepath.Dir(p) {
		if _, err := os.Lstat(p); err == nil {
			break
		}
		created = append(created, p)
		if parent := filepath.Dir(p); parent == p {
			break
		}
	}
	if err := os.MkdirAll(path, perm); err != nil {
		return err
	}
	for _, p := range created {
		if err := i.Adopt(p); err != nil {
			return err
		}
	}
	return nil
}

// Adopt hands path to the active sudo invoker. Outside sudo it does nothing.
func Adopt(path string) error {
	return active.Adopt(path)
}

// AdoptIfExists is Adopt for optional paths.
func AdoptIfExists(path string) {
	active.AdoptIfExists(path)
}
