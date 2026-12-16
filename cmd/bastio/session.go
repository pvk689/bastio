package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pvk689/bastio/internal/invoker"
	"github.com/pvk689/bastio/internal/keychain"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const refreshLockName = "refresh.lock"

var (
	// Bounded wait for another CLI process refreshing the same session.
	refreshLockTimeout = 5 * time.Second
	refreshLockRetry   = 25 * time.Millisecond
)

// sessionLock holds an OS lock on a persistent file. The file is deliberately
// never unlinked: unlinking a locked inode lets another process lock a new one.
type sessionLock struct {
	file *os.File
}

// acquireSessionLock serialises refresh-token rotation across CLI processes.
// The caller must release the lock with release() (normally via defer).
func acquireSessionLock() (*sessionLock, error) { return acquireLock(refreshLockName) }

// acquireLock takes the named lock file in the config directory. state.lock
// serialises every read-modify-write of state.json; refresh.lock serialises
// refresh-token rotation (and is held across a network round trip).
func acquireLock(name string) (*sessionLock, error) {
	dir := configDir()
	if err := invoker.Active().MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create config directory: %w", err)
	}
	path := filepath.Join(dir, name)
	deadline := time.Now().Add(refreshLockTimeout)
	for {
		inv := invoker.Active()
		if inv != nil {
			if err := inv.CheckPath(path); err != nil {
				return nil, err
			}
		}
		_, beforeErr := os.Lstat(path)
		if beforeErr != nil && !os.IsNotExist(beforeErr) {
			return nil, fmt.Errorf("inspect session lock %s: %w", path, beforeErr)
		}
		f, err := openNoFollow(path, os.O_CREATE|os.O_RDWR, 0600)
		if err == nil {
			fi, statErr := f.Stat()
			pathInfo, pathErr := os.Lstat(path)
			if statErr != nil || pathErr != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, pathInfo) {
				_ = f.Close()
				return nil, fmt.Errorf("refusing unsafe session lock %s", path)
			}
			expectedUID := -1
			if inv != nil {
				expectedUID = inv.UID
			}
			initialUID, err := validateLockFile(f, expectedUID)
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("refusing unsafe session lock %s: %w", path, err)
			}
			if inv != nil && initialUID != inv.UID && initialUID != 0 {
				_ = f.Close()
				return nil, fmt.Errorf("refusing session lock %s owned by uid %d", path, initialUID)
			}
			if err := lockFile(f); err == nil {
				uid, err := validateLockFile(f, expectedUID)
				if err != nil {
					_ = unlockFile(f)
					_ = f.Close()
					return nil, fmt.Errorf("refusing unsafe session lock %s: %w", path, err)
				}
				if inv != nil && uid != inv.UID && uid != 0 {
					_ = unlockFile(f)
					_ = f.Close()
					return nil, fmt.Errorf("refusing session lock %s owned by uid %d", path, uid)
				}
				if err := secureLockFile(f); err != nil {
					_ = unlockFile(f)
					_ = f.Close()
					return nil, fmt.Errorf("secure session lock: %w", err)
				}
				if inv := invoker.Active(); inv != nil {
					if uid == 0 {
						if err := chownLockFile(f, inv.UID, inv.GID); err != nil {
							_ = unlockFile(f)
							_ = f.Close()
							return nil, fmt.Errorf("set session lock ownership: %w", err)
						}
					}
				}
				return &sessionLock{file: f}, nil
			} else if !isLockBusy(err) {
				_ = f.Close()
				return nil, fmt.Errorf("lock session file: %w", err)
			}
			_ = f.Close()
		} else {
			return nil, fmt.Errorf("open session lock: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for another bastio process to refresh the session; retry shortly")
		}
		time.Sleep(refreshLockRetry)
	}
}

func (l *sessionLock) release() {
	if l != nil && l.file != nil {
		_ = unlockFile(l.file)
		_ = l.file.Close()
		l.file = nil
	}
}

// validRefreshToken rejects empty or malformed locally stored secrets before
// they are sent to the token endpoint. Such a value is a broken local secret,
// not evidence of token theft.
func validRefreshToken(token string) bool {
	token = strings.TrimSpace(token)
	if len(token) < 16 || len(token) > 4096 {
		return false
	}
	return !strings.ContainsAny(token, " \t\r\n")
}

// loadRefreshToken returns a usable refresh token, clearing an invalid local
// secret so later commands report "not logged in" instead of calling the API.
func loadRefreshToken() (string, error) {
	token, err := keychain.Get(serviceName, refreshKey)
	if err != nil {
		if errors.Is(err, keychain.ErrSudoKeyring) {
			inv := invoker.Active()
			user := "the invoking user"
			if inv != nil {
				user = inv.User
			}
			return "", fmt.Errorf("root cannot open %s's desktop keyring\nhint: sign in once as %s with 'BASTIO_KEYCHAIN=file bastio login'; that choice is remembered for 'sudo bastio connect'", user, user)
		}
		if !errors.Is(err, keychain.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("read the refresh token: %w", err)
		}
		if inv := invoker.Active(); inv != nil {
			return "", fmt.Errorf("%w: no refresh token in %s's config directory\nhint: sign in as %s (without sudo) with 'BASTIO_KEYCHAIN=file bastio login' so 'sudo bastio connect' can read the 0600 file", errNoSession, inv.User, inv.User)
		}
		return "", fmt.Errorf("%w: run 'bastio login' first", errNoSession)
	}
	token = strings.TrimSpace(token)
	if !validRefreshToken(token) {
		_ = keychain.Delete(serviceName, refreshKey)
		return "", fmt.Errorf("%w: run 'bastio login' first (invalid stored refresh token)", errNoSession)
	}
	return token, nil
}

// recoveredProfile is one WireGuard interface reconstructed from the config
// files left on disk after a connect. All profiles share the single peer key
// in wg.key, which is why only the key is returned separately.
type recoveredProfile struct {
	Interface  string
	AssignedIP string
}

// configProfileIndex maps wg.conf to profile 0 and wg-N.conf to profile N.
// Other wg*.conf files are ignored rather than torn down blindly.
func configProfileIndex(name string) (int, bool) {
	if name == "wg.conf" {
		return 0, true
	}
	if !strings.HasPrefix(name, "wg-") || !strings.HasSuffix(name, ".conf") {
		return 0, false
	}
	stem := strings.TrimSuffix(strings.TrimPrefix(name, "wg-"), ".conf")
	n, err := strconv.Atoi(stem)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// parseWGConfig extracts an explicit interface name (when present) and the
// IPv4 lease from one wg-quick config. wg-quick has no Interface key, so the
// usual case is to derive the interface from the file name instead.
func parseWGConfig(path string) (iface, address string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch key {
		case "Interface":
			if iface == "" {
				iface = value
			}
		case "Address":
			// A config may list both families on one line. The server's
			// disconnect API is keyed by the IPv4 lease, so prefer that.
			for _, addr := range strings.Split(value, ",") {
				addr = strings.TrimSpace(addr)
				if addr == "" {
					continue
				}
				if !strings.Contains(addr, ":") {
					address = addr
					break
				}
				if address == "" {
					address = addr
				}
			}
		}
	}
	return iface, address
}

// recoverConnectionFromFiles reconstructs every profile when state.json was
// deleted. wg.key holds the shared private key (its public half identifies the
// peer); wg.conf and wg-N.conf hold one address lease each.
func recoverConnectionFromFiles() (publicKey string, profiles []recoveredProfile, err error) {
	dir := configDir()
	var missing []string
	keyBytes, keyErr := os.ReadFile(filepath.Join(dir, "wg.key"))
	if keyErr == nil {
		if key, perr := wgtypes.ParseKey(strings.TrimSpace(string(keyBytes))); perr == nil {
			publicKey = key.PublicKey().String()
		}
	}
	if publicKey == "" {
		missing = append(missing, "wg.key")
	}

	type entry struct {
		index   int
		address string
		iface   string
	}
	var entries []entry
	matches, _ := filepath.Glob(filepath.Join(dir, "wg*.conf"))
	for _, path := range matches {
		index, ok := configProfileIndex(filepath.Base(path))
		if !ok {
			continue
		}
		confIface, address := parseWGConfig(path)
		if address == "" {
			continue
		}
		entries = append(entries, entry{index: index, address: address, iface: confIface})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].index < entries[j].index })

	// wg.conf carries the base interface when it has an explicit Interface
	// key; otherwise keep the historical "wg0" default. Later profiles append
	// their index to that name's stem, exactly as connect does.
	base := "wg0"
	for _, e := range entries {
		if e.index == 0 && e.iface != "" {
			base = e.iface
			break
		}
	}
	used := map[string]bool{}
	for _, e := range entries {
		name := e.iface
		if name == "" {
			if e.index == 0 {
				name = base
			} else {
				name = profileInterface(base, e.index)
			}
		}
		if used[name] {
			name = fmt.Sprintf("%s-%d", name, e.index)
		}
		used[name] = true
		profiles = append(profiles, recoveredProfile{Interface: name, AssignedIP: e.address})
	}
	if len(profiles) == 0 {
		missing = append(missing, "wg.conf")
	}
	if len(missing) > 0 {
		return "", nil, fmt.Errorf("cannot recover the peer from %s; run 'bastio connect' to establish a session", strings.Join(missing, " and "))
	}
	return publicKey, profiles, nil
}
