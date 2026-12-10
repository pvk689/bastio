package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/pvk689/bastio/internal/invoker"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// privSession is the root-owned record of a live tunnel. Root teardown must
// never trust user-writable state.json/wg*.conf: a user allowed to run
// `sudo bastio connect` could otherwise point Interface at eth0 or supply a
// fake original gateway, and root would delete the wrong link or change the
// default route. connect (as root) writes this record; only root reads it.
type privSession struct {
	PublicKey  string         `json:"public_key"`
	AssignedIP string         `json:"assigned_ip,omitempty"`
	Profiles   []stateProfile `json:"profiles"`
}

// privStateRoot is a directory only root can write. Tests replace it with a
// temp directory; the production path is never taken from the environment.
var privStateRoot = "/run/bastio"

func privUID() int {
	if inv := invoker.Active(); inv != nil {
		return inv.UID
	}
	return currentEUID()
}

func privSessionPath(uid int) string {
	return filepath.Join(privStateRoot, strconv.Itoa(uid), "session.json")
}

// ensurePrivDir creates path 0700 and refuses symlinks or a non-root owner when
// the process really is root. A symlink planted by a user must never redirect
// root's privileged record.
func ensurePrivDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create privileged state directory %s: %w", path, err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect privileged state directory %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing privileged state directory %s: not a real directory", path)
	}
	if os.Geteuid() == 0 {
		if uid, _, ok := fileOwner(fi); !ok || uid != 0 {
			return fmt.Errorf("refusing privileged state directory %s: not owned by root", path)
		}
	}
	if err := os.Chmod(path, 0700); err != nil {
		return fmt.Errorf("secure privileged state directory %s: %w", path, err)
	}
	return nil
}

// savePrivSession atomically writes the root-owned teardown record for uid.
func savePrivSession(uid int, ps privSession) error {
	if _, err := wgtypes.ParseKey(ps.PublicKey); err != nil {
		return fmt.Errorf("privileged session has an invalid public key: %w", err)
	}
	if len(ps.Profiles) == 0 {
		return fmt.Errorf("privileged session has no profiles")
	}
	if err := ensurePrivDir(privStateRoot); err != nil {
		return err
	}
	dir := filepath.Dir(privSessionPath(uid))
	if err := ensurePrivDir(dir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "session-*.tmp")
	if err != nil {
		return fmt.Errorf("create privileged session: %w", err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, privSessionPath(uid)); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write privileged session: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// loadPrivSession reads the root-owned record. A missing record is
// os.ErrNotExist so the caller can distinguish "upgraded from an older client"
// from a tampered/invalid record.
func loadPrivSession(uid int) (privSession, error) {
	var ps privSession
	path := privSessionPath(uid)
	fi, err := os.Lstat(path)
	if err != nil {
		return ps, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ps, fmt.Errorf("refusing privileged session %s: not a regular file", path)
	}
	if os.Geteuid() == 0 {
		if uid, _, ok := fileOwner(fi); !ok || uid != 0 {
			return ps, fmt.Errorf("refusing privileged session %s: not owned by root", path)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ps, err
	}
	if err := json.Unmarshal(b, &ps); err != nil {
		return ps, fmt.Errorf("privileged session %s is corrupt: %w", path, err)
	}
	if _, err := wgtypes.ParseKey(ps.PublicKey); err != nil {
		return ps, fmt.Errorf("privileged session %s has an invalid public key: %w", path, err)
	}
	if len(ps.Profiles) == 0 {
		return ps, fmt.Errorf("privileged session %s has no profiles", path)
	}
	return ps, nil
}

// removePrivSession deletes the record and the now-empty per-user directory.
func removePrivSession(uid int) error {
	path := privSessionPath(uid)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(filepath.Dir(path))
	return nil
}
