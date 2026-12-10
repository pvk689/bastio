// bastio is the WireGuard client CLI with Google OIDC login.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pvk689/bastio/internal/invoker"
	"github.com/pvk689/bastio/internal/keychain"
	"github.com/pvk689/bastio/internal/tunnel"
	"github.com/pvk689/bastio/pkg/client"
	"github.com/spf13/cobra"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gopkg.in/yaml.v3"
)

// newTunnelManager is overridden by unit tests to inject a fake netlink
// configurer instead of touching real WireGuard interfaces.
var newTunnelManager = func(out io.Writer) *tunnel.Manager {
	return &tunnel.Manager{Out: out}
}

const (
	serviceName   = "bastio"
	refreshKey    = "refresh-token"
	defaultAPIURL = "http://localhost:8080"
)

// clientVersion is overridden at release time:
// go build -ldflags "-X main.clientVersion=<version>".
var clientVersion = "0.2.0"

// stateProfile is the on-disk record of one WireGuard interface. The top-level
// state fields still mirror profile 0 so old clients (and E2E scripts) keep
// working with state.json files written by either version.
type stateProfile struct {
	Index        int      `json:"index"`
	GatewayID    string   `json:"gateway_id"`
	GatewayName  string   `json:"gateway_name"`
	Interface    string   `json:"interface"`
	PublicKey    string   `json:"public_key"`
	ServerPubKey string   `json:"server_public_key"`
	AssignedIP   string   `json:"assigned_ip"`
	AssignedIPv6 string   `json:"assigned_ipv6"`
	Endpoint     string   `json:"endpoint"`
	AllowedIPs   []string `json:"allowed_ips"`
	DNS          string   `json:"dns"`
	MTU          int      `json:"mtu"`

	// Recorded by connect so teardown can restore the pre-VPN routes without
	// resolving the endpoint hostname (ip route get rejects hostnames).
	EndpointIPs []string `json:"endpoint_ips,omitempty"`
	Gateway4    string   `json:"orig_gateway4,omitempty"`
	Dev4        string   `json:"orig_dev4,omitempty"`
	Gateway6    string   `json:"orig_gateway6,omitempty"`
	Dev6        string   `json:"orig_dev6,omitempty"`
	DNSService  string   `json:"dns_service,omitempty"`
	// DNSResolved: connect configured DNS via resolvectl on this link, so
	// teardown reverts it (absent = skipped, never revert).
	DNSResolved bool `json:"dns_resolved,omitempty"`
}

var (
	errNoSession = errors.New("no active session")
)

// currentEUID is injectable so unit tests can exercise the root-only teardown
// guard on a non-root CI runner.
var currentEUID = os.Geteuid

// privStateEnabled gates the root-owned teardown record to the verified Linux
// data plane. The macOS/Windows userland clients keep their previous teardown
// path and have no /run/bastio.
var privStateEnabled = runtime.GOOS == "linux"

// writeFileNoFollow writes path without following a final symlink, tightens the
// mode and fsyncs. A user-controlled wg.key/wg.conf symlink must never make root
// truncate an arbitrary file.
func writeFileNoFollow(path string, data []byte, perm os.FileMode) error {
	f, err := openNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	return f.Close()
}

// sessionGoneError reports that the server-side session can no longer be
// used (revoked, expired, reuse detected).
type sessionGoneError struct{ msg string }

func (e *sessionGoneError) Error() string { return e.msg }

// sessionDead reports whether err means the session is unusable for good, as
// opposed to a transient network failure worth retrying.
func sessionDead(err error) bool {
	var gone *sessionGoneError
	if errors.Is(err, errNoSession) || errors.As(err, &gone) {
		return true
	}
	var apiErr *client.Error
	if errors.As(err, &apiErr) {
		return apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden ||
			apiErr.Status == http.StatusBadRequest
	}
	return false
}

type state struct {
	AccessToken   string    `json:"access_token"`
	ExpiresAt     time.Time `json:"expires_at"`
	PolicyVersion int       `json:"policy_version"`
	PublicKey     string    `json:"public_key"`
	AssignedIP    string    `json:"assigned_ip"`
	Interface     string    `json:"interface"`
	Connected     bool      `json:"connected"`

	Profiles []stateProfile `json:"profiles,omitempty"`
}

// stateInterfaces returns every interface recorded in state.json. States
// written before multi-profile support only have the top-level interface.
func stateInterfaces(st state) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, p := range st.Profiles {
		add(p.Interface)
	}
	add(st.Interface)
	return out
}

// downState tears down every interface recorded in st. For a full-tunnel
// profile it restores the original default route first: Up replaces the
// default route, so deleting the interface otherwise leaves no route to the
// control plane and the revoke call that follows fails, leaking the peer and
// its IP lease. Teardown still happens before the revoke call.
func downState(ctx context.Context, errOut io.Writer, st state, dry bool) error {
	mgr := newTunnelManager(errOut)
	restores := map[string]tunnel.Restore{}
	for _, p := range st.Profiles {
		restores[p.Interface] = tunnel.Restore{Endpoint: p.Endpoint, UpInfo: tunnel.UpInfo{
			EndpointIPs: p.EndpointIPs, Gateway4: p.Gateway4, Dev4: p.Dev4,
			Gateway6: p.Gateway6, Dev6: p.Dev6, DNSService: p.DNSService,
			DNSResolved: p.DNSResolved,
		}}
	}
	var firstErr error
	for _, iface := range stateInterfaces(st) {
		if err := mgr.DownRestore(ctx, iface, restores[iface], dry); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// stateProfiles returns stored profiles, synthesising one from the legacy
// top-level fields when reading an older state.json.
func stateProfiles(st state) []stateProfile {
	if len(st.Profiles) > 0 {
		return st.Profiles
	}
	return []stateProfile{{
		Index:       0,
		GatewayID:   "",
		GatewayName: "embedded",
		Interface:   st.Interface,
		PublicKey:   st.PublicKey,
		AssignedIP:  st.AssignedIP,
	}}
}

// profileInterface derives the local interface name for a profile. Profile 0
// keeps the configured name ("wg0"); later profiles append their index to the
// name stem ("wg1", "wg2", ...).
func profileInterface(base string, index int) string {
	if index <= 0 {
		return base
	}
	stem := strings.TrimRight(base, "0123456789")
	if stem == "" {
		stem = "wg"
	}
	name := stem + strconv.Itoa(index)
	// A base that already ends in digits can regenerate itself (base "wg2",
	// index 2). Two profiles must never share an interface: the second
	// `wg setconf` would overwrite the first and teardown would leak one.
	for name == base {
		stem += "-"
		name = stem + strconv.Itoa(index)
	}
	return name
}

// localInterface is the interface name used on this machine. macOS only
// accepts utunN; elsewhere the (validated) name from the control plane is the
// stem. The name never selects an existing device: connect fails if the
// interface already exists and rollback only removes interfaces it created.
func localInterface(base string, index int) string {
	if runtime.GOOS == "darwin" {
		return fmt.Sprintf("utun%d", 200+index)
	}
	return profileInterface(base, index)
}

// profileConfigPath keeps wg.conf for profile 0 for backward compatibility
// (notably the peer-recovery path) and puts later profiles in wg-N.conf.
func profileConfigPath(index int) string {
	if index <= 0 {
		return filepath.Join(configDir(), "wg.conf")
	}
	return filepath.Join(configDir(), fmt.Sprintf("wg-%d.conf", index))
}

func removeProfileConfigs() {
	matches, _ := filepath.Glob(filepath.Join(configDir(), "wg*.conf"))
	for _, path := range matches {
		_ = os.Remove(path)
	}
}

// sessionProfiles normalises the server response: older servers send no
// profiles, and a partial profile 0 is completed from the flat fields.
func sessionProfiles(sc *client.SessionConfig) []client.SessionProfile {
	profiles := sc.EffectiveProfiles()
	if len(profiles) == 0 {
		return profiles
	}
	first := &profiles[0]
	first.Index = 0
	if first.Interface == "" {
		first.Interface = sc.Interface
	}
	if first.ServerPubKey == "" {
		first.ServerPubKey = sc.ServerPubKey
	}
	if first.Endpoint == "" {
		first.Endpoint = sc.Endpoint
	}
	if first.AssignedIP == "" {
		first.AssignedIP = sc.AssignedIP
	}
	if first.AssignedIPv6 == "" {
		first.AssignedIPv6 = sc.AssignedIPv6
	}
	if len(first.AllowedIPs) == 0 {
		first.AllowedIPs = sc.AllowedIPs
	}
	if first.DNS == "" {
		first.DNS = sc.DNS
	}
	if first.MTU == 0 {
		first.MTU = sc.MTU
	}
	if first.GatewayName == "" {
		first.GatewayName = "embedded"
	}
	return profiles
}

var jsonOutput bool

// newRootCmd builds the CLI command tree. Tests execute it in-process to check
// flags and the stdout/stderr split without spawning a binary.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "bastio",
		Short: "WireGuard Bastio client with Google sign-in",
		Long: "Bastio client: sign in with Google (browser + one-time code), then connect WireGuard " +
			"under user/group policy.\nConfig: BASTIO_API_URL or ~/.config/bastio/config.yaml (api_url).\n" +
			"Secrets are stored in the OS keychain; state, key and config files are mode 0600.",
		Example:       "  bastio login\n  bastio connect --dry-run\n  bastio status --json\n  bastio update --check\n  bastio disconnect",
		Version:       clientVersion,
		SilenceUsage:  true,
		SilenceErrors: true,
		// Resolve a sudo invoker before any command touches config/state.
		// `bastio --version` and `--help` do not need it and still work.
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return prepareInvoker(cmd.ErrOrStderr())
		},
	}
	root.PersistentFlags().BoolVar(&jsonOutput, "json", false, "print JSON for scripts")
	root.AddCommand(
		loginCmd(), logoutCmd(), connectCmd(), disconnectCmd(),
		statusCmd(), whoamiCmd(), renewCmd(), policyCmd(), gatewaysCmd(), updateCmd(),
	)
	return root
}

func main() {
	root := newRootCmd()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "bastio:", err)
		var apiErr *client.Error
		if errors.As(err, &apiErr) {
			switch {
			case apiErr.Status == http.StatusUnauthorized:
				fmt.Fprintln(os.Stderr, "hint: run 'bastio login' to sign in again.")
			case apiErr.Status == http.StatusForbidden:
				fmt.Fprintln(os.Stderr, "hint: ask an admin to add a rule for this user/group ('bastio whoami' to see your groups).")
			}
		}
		os.Exit(1)
	}
}

func printJSON(cmd *cobra.Command, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), string(b))
	return nil
}

func configDir() string {
	// Use the keychain helper so a relative XDG_CONFIG_HOME resolves the
	// same way for state/config files and for stored secrets.
	return filepath.Join(keychain.ConfigDir(), "bastio")
}

// prepareInvoker resolves the user behind sudo and hands their config
// directory back to them. It runs before any command reads or writes state, so
// `sudo bastio status` also repairs a directory left root-owned by an older
// client. It only adopts real files under the invoking user's home that are
// still owned by root: a symlink or another user's file is never followed.
// Ownership repairs are best-effort (a warning) because a read-only command
// may still work; an unsafe (symlinked) config directory is a hard error.
func prepareInvoker(warn io.Writer) error {
	if err := invoker.Activate(); err != nil {
		return err
	}
	inv := invoker.Active()
	if inv == nil {
		return nil
	}
	dir := configDir()
	fi, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// The leaf does not exist yet; still refuse a parent symlink
			// that points outside the user's home before any command reads
			// or writes through it.
			return inv.CheckPath(dir)
		}
		return fmt.Errorf("inspect %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing to use %s: it is not a real directory (symlinks are not followed when root writes for a user)", dir)
	}
	if err := inv.CheckPath(dir); err != nil {
		return err
	}
	if uid, _, ok := fileOwner(fi); ok {
		if uid != 0 && uid != inv.UID {
			return fmt.Errorf("refusing to use %s: it belongs to uid %d, not root or user %s", dir, uid, inv.User)
		}
		if uid == 0 {
			if err := inv.Adopt(dir); err != nil {
				fmt.Fprintln(warn, "warning:", err)
			}
		}
	}
	// The parent (~/.config or ~/Library/Application Support) must be
	// traversable by the user too; a root-created one is repaired as well.
	base := filepath.Dir(dir)
	if bfi, err := os.Lstat(base); err == nil && bfi.IsDir() && bfi.Mode()&os.ModeSymlink == 0 {
		if uid, _, ok := fileOwner(bfi); ok && uid == 0 {
			if err := inv.Adopt(base); err != nil {
				fmt.Fprintln(warn, "warning:", err)
			}
		}
	}
	for _, name := range []string{"state.json", "state.json.corrupt", "config.yaml", "wg.key", "state.lock", "refresh.lock", "keychain-backend"} {
		adoptRootOwnedFile(inv, warn, filepath.Join(dir, name))
	}
	if matches, err := filepath.Glob(filepath.Join(dir, "wg*.conf")); err == nil {
		for _, path := range matches {
			adoptRootOwnedFile(inv, warn, path)
		}
	}
	keychain.AdoptInvokerFiles(serviceName, refreshKey)
	return nil
}

// adoptRootOwnedFile hands a regular file still owned by root to the invoking
// user. Symlinks, devices and user-owned files are left untouched.
func adoptRootOwnedFile(inv *invoker.Identity, warn io.Writer, path string) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if uid, _, ok := fileOwner(fi); !ok || uid != 0 {
		return
	}
	if err := inv.Adopt(path); err != nil {
		fmt.Fprintln(warn, "warning:", err)
	}
}

func apiURL() string {
	if v := os.Getenv("BASTIO_API_URL"); v != "" {
		return strings.TrimRight(v, "/")
	}
	b, err := os.ReadFile(filepath.Join(configDir(), "config.yaml"))
	if err == nil {
		var cfg struct {
			APIURL string `yaml:"api_url"`
		}
		if yaml.Unmarshal(b, &cfg) == nil && cfg.APIURL != "" {
			return strings.TrimRight(cfg.APIURL, "/")
		}
	}
	return defaultAPIURL
}

func newClient() *client.Client {
	c := client.New(apiURL())
	c.RequireSecure = os.Getenv("BASTIO_ALLOW_INSECURE_HTTP") != "1"
	return c
}

func statePath() string { return filepath.Join(configDir(), "state.json") }

// loadStateErr reads state.json; a missing file is an empty state, a corrupt
// one is an error.
func loadStateErr() (state, error) {
	var st state
	b, err := os.ReadFile(statePath())
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return state{}, fmt.Errorf("state.json is corrupt: %w", err)
	}
	return st, nil
}

// loadState never fails: a corrupt state.json is moved aside to
// state.json.corrupt (kept for inspection, not silently overwritten) and a
// warning is printed. `bastio disconnect` can still recover the tunnel from
// wg.key/wg*.conf.
func loadState() state {
	st, err := loadStateErr()
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err, "- moved to state.json.corrupt")
		_ = os.Rename(statePath(), statePath()+".corrupt")
		invoker.AdoptIfExists(statePath() + ".corrupt")
		return state{}
	}
	return st
}

// saveState writes state.json atomically (temp file in the same directory,
// fsync, mode 0600, rename) so a crash never leaves a truncated file and a
// loose pre-existing mode is never inherited.
func saveState(st state) error {
	dir := configDir()
	if err := invoker.Active().MkdirAll(dir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "state-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	// Hand the temp file to the invoking user before writing any token into
	// it: a crash must not leave a root-owned state file behind.
	if err := invoker.Adopt(name); err != nil {
		return fail(err)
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
	if err := os.Rename(name, statePath()); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// updateState applies fn to the freshest state.json under state.lock. Every
// read-modify-write goes through it so a concurrent `bastio status` refreshing
// the token cannot overwrite the connection record written by `bastio connect`.
func updateState(fn func(*state)) error {
	lock, err := acquireLock("state.lock")
	if err != nil {
		return err
	}
	defer lock.release()
	st, err := loadStateErr()
	if err != nil {
		_ = os.Rename(statePath(), statePath()+".corrupt")
		invoker.AdoptIfExists(statePath() + ".corrupt")
		st = state{}
	}
	fn(&st)
	return saveState(st)
}

func clearState() {
	_ = os.Remove(statePath())
	removeProfileConfigs()
}

func ensureAccess(ctx context.Context, c *client.Client, st *state) (string, error) {
	if st.AccessToken != "" && time.Now().Add(30*time.Second).Before(st.ExpiresAt) {
		return st.AccessToken, nil
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return "", err
	}
	defer lock.release()

	// Re-read under the lock: another CLI process may already have rotated
	// the refresh token. Refreshing the stale value would trigger reuse
	// detection and revoke every session.
	disk := loadState()
	if disk.AccessToken != "" && time.Now().Add(30*time.Second).Before(disk.ExpiresAt) {
		st.AccessToken = disk.AccessToken
		st.ExpiresAt = disk.ExpiresAt
		return st.AccessToken, nil
	}
	refresh, err := loadRefreshToken()
	if err != nil {
		return "", err
	}
	tokens, err := c.Refresh(ctx, refresh)
	if err != nil {
		if isCode(err, "reuse_detected") {
			_ = keychain.Delete(serviceName, refreshKey)
			_ = updateState(func(d *state) { d.AccessToken = ""; d.ExpiresAt = time.Time{} })
			st.AccessToken = ""
			st.ExpiresAt = time.Time{}
			return "", &sessionGoneError{"refresh token reuse detected: all sessions revoked, run 'bastio login'"}
		}
		return "", fmt.Errorf("refresh failed: %w", err)
	}
	if err := keychain.Set(serviceName, refreshKey, tokens.RefreshToken); err != nil {
		return "", fmt.Errorf("store refresh token: %w", err)
	}
	expires := time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
	// Merge only the token fields into the current file: connect/disconnect
	// may have changed the connection record during the round trip.
	if err := updateState(func(d *state) { d.AccessToken = tokens.AccessToken; d.ExpiresAt = expires }); err != nil {
		return "", err
	}
	st.AccessToken = tokens.AccessToken
	st.ExpiresAt = expires
	return st.AccessToken, nil
}

func isCode(err error, code string) bool {
	var e *client.Error
	return errors.As(err, &e) && e.Code == code
}

// newKeyPair generates and stores a fresh key for each connect. Reusing a
// key after a dry run or an interrupted connect collides with the peer the
// server already registered for that public key.
func newKeyPair() (wgtypes.Key, string, error) {
	dir := configDir()
	if err := invoker.Active().MkdirAll(dir, 0700); err != nil {
		return wgtypes.Key{}, "", err
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, "", err
	}
	path := filepath.Join(dir, "wg.key")
	if err := writeFileNoFollow(path, []byte(k.String()+"\n"), 0600); err != nil {
		return wgtypes.Key{}, "", err
	}
	if err := invoker.Adopt(path); err != nil {
		return wgtypes.Key{}, "", err
	}
	return k, path, nil
}

// rollbackConnect removes the server-side peer/IP lease and revokes the
// session when a connect fails after the server accepted the peer. There is
// no API to remove only the peer, so the session must be re-established by a
// fresh login; the caller is told to do so explicitly. Only interfaces this
// connect created are removed, and they go through downState so a full-tunnel
// default route is restored before the interface disappears (otherwise the
// revoke call below has no route to the control plane).
func rollbackConnect(ctx context.Context, errOut io.Writer, c *client.Client,
	access, publicKey, assignedIP string, created []stateProfile, dry bool, cause error) error {
	var problems []string
	localTeardownOK := true
	if !dry && len(created) > 0 {
		// Teardown output belongs on stderr: stdout stays script-friendly.
		if err := downState(ctx, errOut, state{Profiles: created}, false); err != nil {
			problems = append(problems, fmt.Sprintf("local teardown: %v", err))
			localTeardownOK = false
		}
	}
	// Keep the root-owned record until the local teardown really succeeded: if
	// the process is interrupted mid-teardown, root disconnect can still find
	// and remove the leftovers.
	if !dry && privStateEnabled && localTeardownOK {
		_ = removePrivSession(privUID())
	}
	if err := c.Disconnect(ctx, access, publicKey, assignedIP); err != nil {
		problems = append(problems, fmt.Sprintf("server rollback: %v", err))
	}
	_ = keychain.Delete(serviceName, refreshKey)
	clearState()
	detail := ""
	if len(problems) > 0 {
		detail = " (" + strings.Join(problems, "; ") + ")"
	}
	return fmt.Errorf("bring up tunnel: %w; server-side peer and session rolled back, local state cleared: run 'bastio login' again%s", cause, detail)
}

func loginCmd() *cobra.Command {
	var noBrowser bool
	var code string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in with Google in your browser",
		Long: "Open the Bastio sign-in URL in your browser, finish the Google login,\n" +
			"then paste the one-time code the server shows back into the terminal.\n" +
			"The browser can be skipped with --no-browser (the URL is printed) and the\n" +
			"code supplied with --code or BASTIO_LOGIN_CODE for scripts.",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			// Login writes a fresh credential. Doing that as root for another
			// user would either write into root's keyring or leave root-owned
			// files in the user's config; the user signs in themselves, then
			// `sudo bastio connect` uses the token they stored.
			if inv := invoker.Active(); inv != nil {
				return fmt.Errorf("bastio login must run as %s, not under sudo\nhint: run 'bastio login' as %s (without sudo), then 'sudo bastio connect'; if your session uses a desktop keyring, run the login with BASTIO_KEYCHAIN=file so the root connect can read the 0600 fallback", inv.User, inv.User)
			}
			if cur := loadState(); cur.Connected || cur.PublicKey != "" || len(cur.Profiles) > 0 {
				// A new login would not tear the tunnel down, and replacing the
				// token files while a peer is registered orphans it.
				return fmt.Errorf("already connected; run bastio disconnect first\nhint: bastio disconnect (works even when the session has expired)")
			}
			c := newClient()
			loginURL := c.LoginURL("cli")
			// Instructions are progress, not result: in --json mode stdout must
			// contain only the JSON object so scripts can pipe to jq.
			errOut := cmd.ErrOrStderr()
			fmt.Fprintf(errOut, "Open this URL to sign in:\n  %s\n", loginURL)
			if !noBrowser && os.Getenv("BASTIO_NO_BROWSER") != "1" {
				if err := openBrowser(loginURL); err != nil {
					fmt.Fprintf(errOut, "could not open a browser (%v); open the URL above yourself.\n", err)
				}
			}
			loginCode, err := resolveLoginCode(cmd, code)
			if err != nil {
				return err
			}
			tokens, err := c.Login(ctx, loginCode)
			if err != nil {
				return fmt.Errorf("login failed: %w", err)
			}
			if err := keychain.Set(serviceName, refreshKey, tokens.RefreshToken); err != nil {
				return fmt.Errorf("store refresh token: %w", err)
			}
			expires := time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
			if err := updateState(func(d *state) {
				*d = state{AccessToken: tokens.AccessToken, ExpiresAt: expires}
			}); err != nil {
				return err
			}
			if jsonOutput {
				out := map[string]any{"logged_in": true}
				if tokens.User != nil {
					out["user"] = tokens.User.Email
					out["groups"] = tokens.User.Groups
				}
				return printJSON(cmd, out)
			}
			if tokens.User != nil {
				groups := strings.Join(tokens.User.Groups, ", ")
				if groups == "" {
					groups = "no groups yet (ask an admin to assign one)"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Logged in: %s (%s)\n", tokens.User.Email, groups)
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "Logged in.")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the URL instead of opening a browser")
	cmd.Flags().StringVar(&code, "code", "", "one-time login code from the browser (skips the prompt)")
	return cmd
}

func logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke tokens and clear local session",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			uid := privUID()
			var ps privSession
			privErr := error(os.ErrNotExist)
			if privStateEnabled && currentEUID() == 0 {
				ps, privErr = loadPrivSession(uid)
			}
			st := loadState()
			if privErr == nil {
				// The root-owned record is authoritative for the peer identity;
				// user state may have been edited.
				st.PublicKey, st.AssignedIP = ps.PublicKey, ps.AssignedIP
				st.Profiles = ps.Profiles
				st.Interface = ps.Profiles[0].Interface
				st.Connected = true
			}
			refresh, refreshErr := loadRefreshToken()
			shouldRevoke := st.AccessToken != "" || refreshErr == nil
			warn := cmd.ErrOrStderr()

			// A connected peer must be torn down before the credentials are
			// revoked, otherwise later commands cannot clean it up. Local
			// teardown never depends on the token: it must still run when the
			// session already expired, was revoked, or the user was disabled.
			// Every profile has its own interface, so all of them come down.
			if st.Connected || st.PublicKey != "" || st.AssignedIP != "" || st.Interface != "" || len(st.Profiles) > 0 {
				if privStateEnabled && currentEUID() != 0 && len(liveRecordedInterfaces(st)) > 0 {
					return fmt.Errorf("the tunnel is up; run 'sudo bastio logout' to remove it and revoke the session\nhint: deleting the WireGuard device needs root, and sudo reads the root-owned teardown record")
				}
				switch {
				case !privStateEnabled:
					if err := downState(ctx, cmd.ErrOrStderr(), st, false); err != nil {
						fmt.Fprintln(warn, "warning: teardown:", err)
					}
				case privErr == nil:
					if err := verifiedTeardown(ctx, cmd.ErrOrStderr(), ps, false); err != nil {
						return fmt.Errorf("logout: local teardown: %w\nhint: fix the interface or remove it manually with 'sudo ip link del <iface>', then retry; the session is kept", err)
					}
				case errors.Is(privErr, os.ErrNotExist):
					if st.Connected {
						if live := liveRecordedInterfaces(st); len(live) > 0 {
							return fmt.Errorf("logout: refusing to tear down %s without the root-owned session record\nhint: remove it manually with 'sudo ip link del %s', then retry 'sudo bastio logout'", strings.Join(live, ", "), live[0])
						}
					} else {
						// A dry-run/stale record never created a live device.
						_ = downState(ctx, cmd.ErrOrStderr(), st, true)
					}
				default:
					return fmt.Errorf("read the privileged session record: %w", privErr)
				}
				if st.PublicKey != "" || st.AssignedIP != "" {
					c := newClient()
					access, err := ensureAccess(ctx, c, &st)
					if err != nil {
						fmt.Fprintln(warn, "warning: server-side peer not removed (session unusable):", err)
					} else if err := c.Disconnect(ctx, access, st.PublicKey, st.AssignedIP); err != nil {
						fmt.Fprintln(warn, "warning: teardown:", err)
					}
				}
				// ensureAccess may have rotated the refresh token.
				refresh, refreshErr = loadRefreshToken()
			}

			if shouldRevoke {
				c := newClient()
				token := st.AccessToken
				if refreshErr == nil {
					// /logout accepts a refresh token as the bearer and
					// revokes the whole session, even after Disconnect.
					token = refresh
				}
				if token != "" {
					if err := c.Logout(ctx, token); err != nil {
						fmt.Fprintln(warn, "warning: revoke:", err)
					}
				}
			}
			_ = keychain.Delete(serviceName, refreshKey)
			clearState()
			if privStateEnabled && currentEUID() == 0 {
				if err := removePrivSession(uid); err != nil {
					fmt.Fprintln(warn, "warning: could not remove the privileged session record:", err)
				}
			}
			if jsonOutput {
				return printJSON(cmd, map[string]any{"logged_out": true})
			}
			fmt.Println("Logged out.")
			return nil
		},
	}
}

// connectionStatePresent reports whether state.json records a tunnel or a peer
// that must be torn down before a new connect. A token-only login state is not
// a connection: leaving it alone lets `bastio connect` work right after login.
func connectionStatePresent(st state) bool {
	return st.Connected || st.PublicKey != "" || st.AssignedIP != "" ||
		st.Interface != "" || len(st.Profiles) > 0
}

// replaceExistingSession tears down the recorded tunnel in the same order as
// disconnect: data plane -> server-side peer removal -> clear local state.
// The server keeps the access token valid (DisconnectKeepSession), so the new
// connect can continue with the same login. Any failure aborts the
// replacement and keeps state.json so the user can retry.
func replaceExistingSession(ctx context.Context, cmd *cobra.Command, c *client.Client, st state) error {
	fmt.Fprintln(cmd.ErrOrStderr(), "Replacing the existing tunnel...")
	var ps privSession
	privErr := error(os.ErrNotExist)
	if privStateEnabled && currentEUID() == 0 {
		ps, privErr = loadPrivSession(privUID())
	}
	switch {
	case !privStateEnabled:
		if err := downState(ctx, cmd.ErrOrStderr(), st, !st.Connected); err != nil {
			return fmt.Errorf("replace existing tunnel: local teardown: %w", err)
		}
	case privErr == nil:
		// Root-owned teardown data: verify each interface is WireGuard with
		// this session's key before deleting it or touching routes.
		if err := verifiedTeardown(ctx, cmd.ErrOrStderr(), ps, false); err != nil {
			return fmt.Errorf("replace existing tunnel: local teardown: %w", err)
		}
	case errors.Is(privErr, os.ErrNotExist):
		if st.Connected {
			if live := liveRecordedInterfaces(st); len(live) > 0 {
				return fmt.Errorf("replace existing tunnel: refusing to tear down %s without the root-owned session record\nhint: remove it manually with 'sudo ip link del %s' and retry 'sudo bastio connect'", strings.Join(live, ", "), live[0])
			}
			// The interface is already gone; only the server session and the
			// user's records remain.
		} else {
			// A dry-run state never created an interface: render the
			// teardown commands instead of deleting an unrelated device.
			if err := downState(ctx, cmd.ErrOrStderr(), st, true); err != nil {
				return fmt.Errorf("replace existing tunnel: local teardown: %w", err)
			}
		}
	default:
		return fmt.Errorf("replace existing tunnel: %w", privErr)
	}
	publicKey, assignedIP := st.PublicKey, st.AssignedIP
	if publicKey == "" && len(st.Profiles) > 0 {
		publicKey, assignedIP = st.Profiles[0].PublicKey, st.Profiles[0].AssignedIP
	}
	if privErr == nil && ps.PublicKey != "" {
		publicKey, assignedIP = ps.PublicKey, ps.AssignedIP
	}
	if publicKey != "" || assignedIP != "" {
		access, err := ensureAccess(ctx, c, &st)
		switch {
		case err != nil && sessionDead(err):
			// The old session is already gone; local cleanup was enough.
			fmt.Fprintln(cmd.ErrOrStderr(), "note: the old server session was already gone:", err)
		case err != nil:
			return fmt.Errorf("replace existing tunnel: could not revoke the old session: %w\nhint: retry 'bastio connect' when the control plane is reachable", err)
		default:
			if err := c.DisconnectKeepSession(ctx, access, publicKey, assignedIP); err != nil {
				if !sessionDead(err) {
					return fmt.Errorf("replace existing tunnel: server teardown: %w", err)
				}
				fmt.Fprintln(cmd.ErrOrStderr(), "note: the old server session was already gone:", err)
			}
		}
	}
	if err := updateState(func(d *state) {
		d.Connected = false
		d.PublicKey = ""
		d.AssignedIP = ""
		d.Interface = ""
		d.PolicyVersion = 0
		d.Profiles = nil
	}); err != nil {
		return err
	}
	if privStateEnabled && currentEUID() == 0 {
		if err := removePrivSession(privUID()); err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning: could not remove the privileged session record:", err)
		}
	}
	removeProfileConfigs()
	fmt.Fprintln(cmd.ErrOrStderr(), "Previous tunnel replaced.")
	return nil
}

func connectCmd() *cobra.Command {
	var dry bool
	var gateways []string
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Establish a WireGuard tunnel",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c := newClient()
			st := loadState()
			if privStateEnabled && currentEUID() != 0 && len(liveRecordedInterfaces(st)) > 0 {
				return fmt.Errorf("the tunnel is up; run 'sudo bastio connect' to replace it\nhint: the WireGuard device needs root and root keeps the trusted teardown record")
			}
			// A recorded peer (including one left by --dry-run) must be torn
			// down before a new session can be opened: POST /sessions keeps
			// returning 409 while any peer of this session exists. Continue
			// only when every step of the old teardown succeeded.
			if connectionStatePresent(st) {
				if err := replaceExistingSession(ctx, cmd, c, st); err != nil {
					return err
				}
				st = loadState()
			}
			access, err := ensureAccess(ctx, c, &st)
			if err != nil {
				return err
			}
			// A fresh key avoids colliding with a peer left by a dry run or
			// an interrupted connect on the server.
			key, _, err := newKeyPair()
			if err != nil {
				return err
			}
			selection := make([]string, 0, len(gateways))
			for _, name := range gateways {
				name = strings.TrimSpace(name)
				if name != "" {
					selection = append(selection, name)
				}
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "Requesting peer configuration from the control plane...")
			sc, err := c.ConnectWithGateways(ctx, access, key.PublicKey().String(), selection)
			if err != nil {
				return fmt.Errorf("connect: %w", err)
			}
			profiles := sessionProfiles(sc)
			base := profiles[0].Interface
			if base == "" {
				base = "wg0"
			}
			publicKey := key.PublicKey().String()
			// One keypair is shared by every profile; only the interface,
			// address and allowed destinations differ between gateways.
			cfgFor := func(index int, p client.SessionProfile) tunnel.Config {
				return tunnel.Config{
					Interface: localInterface(base, index), PrivateKey: key.String(),
					Address: p.AssignedIP, AddressIPv6: p.AssignedIPv6,
					ServerKey: p.ServerPubKey, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs,
					DNS: p.DNS, MTU: p.MTU, Keepalive: 25,
				}
			}
			var created []stateProfile
			rollback := func(cause error) error {
				return rollbackConnect(ctx, cmd.ErrOrStderr(), c, access, publicKey,
					profiles[0].AssignedIP, created, dry, cause)
			}
			// Nothing from the server is trusted: validate every value before
			// it reaches wg.conf or a command line (a newline in DNS would
			// inject PostUp into the wg-quick file).
			for i, p := range profiles {
				if err := tunnel.Validate(cfgFor(i, p)); err != nil {
					return rollback(fmt.Errorf("invalid configuration from server (profile %d): %w", i, err))
				}
			}
			mgr := newTunnelManager(cmd.OutOrStdout())
			mgr.Warn = cmd.ErrOrStderr() // warnings never pollute stdout/--json
			mgr.AdoptFile = invoker.Adopt
			for i, p := range profiles {
				cfg := cfgFor(i, p)
				confPath := profileConfigPath(i)
				if err := writeFileNoFollow(confPath, []byte(tunnel.Render(cfg)), 0600); err != nil {
					return rollback(err)
				}
				if err := invoker.Adopt(confPath); err != nil {
					return rollback(err)
				}
				sp := stateProfile{
					Index: i, GatewayID: p.GatewayID, GatewayName: p.GatewayName,
					Interface: cfg.Interface, PublicKey: publicKey,
					ServerPubKey: p.ServerPubKey, AssignedIP: p.AssignedIP,
					AssignedIPv6: p.AssignedIPv6, Endpoint: p.Endpoint,
					AllowedIPs: p.AllowedIPs, DNS: p.DNS, MTU: p.MTU,
				}
				err := mgr.Up(ctx, cfg, confPath, dry)
				if info, ok := mgr.Info[cfg.Interface]; ok {
					sp.EndpointIPs, sp.Gateway4, sp.Dev4 = info.EndpointIPs, info.Gateway4, info.Dev4
					sp.Gateway6, sp.Dev6, sp.DNSService = info.Gateway6, info.Dev6, info.DNSService
					sp.DNSResolved = info.DNSResolved
				}
				if err != nil {
					// Up removed an interface it created before returning a
					// non-ErrNotCreated error (restoring the default route of
					// a full tunnel first), so the rollback must not tear it
					// down again. The macOS/Windows backends have no such
					// guarantee and still need the caller's teardown;
					// ErrNotCreated devices are never touched.
					if !errors.Is(err, tunnel.ErrNotCreated) && !tunnel.InterfaceRemoved(err) {
						created = append(created, sp)
					}
					return rollback(err)
				}
				created = append(created, sp)
			}

			if !dry && privStateEnabled && currentEUID() == 0 {
				// Root-only teardown data. Without this record a later
				// `sudo bastio disconnect` refuses to touch user-named
				// interfaces, so a tampered state.json cannot delete eth0 or
				// rewrite the default route.
				ps := privSession{PublicKey: publicKey, AssignedIP: profiles[0].AssignedIP, Profiles: created}
				if err := savePrivSession(privUID(), ps); err != nil {
					return rollback(err)
				}
			}
			if err := updateState(func(d *state) {
				d.Connected = !dry
				d.PublicKey = publicKey
				// Top-level fields continue to describe profile 0 exactly.
				d.AssignedIP = profiles[0].AssignedIP
				d.Interface = created[0].Interface
				d.PolicyVersion = sc.PolicyVersion
				d.Profiles = created
				// Keep the tokens another process may have just refreshed.
				if d.AccessToken == "" {
					d.AccessToken, d.ExpiresAt = st.AccessToken, st.ExpiresAt
				}
			}); err != nil {
				return rollback(err)
			}
			if jsonOutput {
				return printJSON(cmd, map[string]any{
					"connected": !dry, "assigned_ip": profiles[0].AssignedIP,
					"policy_version": sc.PolicyVersion, "endpoint": profiles[0].Endpoint,
					"profiles": created, "selection": sc.Selection,
				})
			}
			fmt.Printf("Connected · %s · policy v%d · %s\n", profiles[0].AssignedIP, sc.PolicyVersion, profiles[0].Endpoint)
			if len(profiles[0].AllowedIPs) == 0 {
				fmt.Println("Policy allows no destinations.")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&dry, "dry-run", false, "write the config and print commands without changing the network")
	cmd.Flags().StringSliceVar(&gateways, "gateway", nil,
		"gateway to use (repeatable or comma-separated); 'embedded' selects the local gateway")
	return cmd
}

func disconnectCmd() *cobra.Command {
	var dry bool
	cmd := &cobra.Command{
		Use:   "disconnect",
		Short: "Tear down the tunnel and revoke the session",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			uid := privUID()
			var ps privSession
			privErr := error(os.ErrNotExist)
			if privStateEnabled && currentEUID() == 0 {
				ps, privErr = loadPrivSession(uid)
			}
			st := loadState()
			if privErr == nil {
				// state.json may be lost or edited; root has the trusted
				// record of the live tunnel.
				st.PublicKey, st.AssignedIP = ps.PublicKey, ps.AssignedIP
				st.Profiles = ps.Profiles
				st.Interface = ps.Profiles[0].Interface
				st.Connected = true
			}
			if st.PublicKey == "" && st.AssignedIP == "" {
				// state.json may have been deleted after a failed connect.
				// Recover every profile from the local WireGuard files so all
				// interfaces come down, not just profile 0's. The API call
				// below still uses the shared peer key and first IPv4 lease.
				publicKey, recovered, err := recoverConnectionFromFiles()
				if err != nil {
					return err
				}
				st.PublicKey = publicKey
				st.Profiles = make([]stateProfile, 0, len(recovered))
				for i, p := range recovered {
					st.Profiles = append(st.Profiles, stateProfile{
						Index: i, Interface: p.Interface, PublicKey: publicKey,
						AssignedIP: p.AssignedIP,
					})
				}
				st.AssignedIP = recovered[0].AssignedIP
				st.Interface = recovered[0].Interface
			}
			if privStateEnabled && currentEUID() != 0 && len(liveRecordedInterfaces(st)) > 0 {
				return fmt.Errorf("the tunnel is up; run 'sudo bastio disconnect' to remove it\nhint: deleting the WireGuard device needs root, and sudo reads the root-owned teardown record")
			}
			// Local teardown comes first and never depends on the token: when
			// the session expired, was revoked or the user was disabled the
			// refresh fails, yet wg and (for a full tunnel) the default route
			// must still be undone. Every profile has its own interface.
			// Progress goes to stderr so stdout stays unchanged.
			switch {
			case !privStateEnabled:
				if err := downState(ctx, cmd.ErrOrStderr(), st, dry); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "warning: teardown:", err)
				}
			case dry:
				if err := downState(ctx, cmd.ErrOrStderr(), st, true); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "warning: teardown:", err)
				}
			case privErr == nil:
				if err := verifiedTeardown(ctx, cmd.ErrOrStderr(), ps, false); err != nil {
					return fmt.Errorf("local teardown: %w\nhint: fix the interface or remove it manually with 'sudo ip link del <iface>', then retry; the session is kept", err)
				}
			case errors.Is(privErr, os.ErrNotExist):
				if st.Connected {
					if live := liveRecordedInterfaces(st); len(live) > 0 {
						return fmt.Errorf("refusing to tear down %s without the root-owned session record\nhint: remove it manually with 'sudo ip link del %s', then retry 'sudo bastio disconnect'", strings.Join(live, ", "), live[0])
					}
					// The interface is already gone; finish the server side.
				} else {
					// A dry-run/stale record never created a live device:
					// render the teardown instead of deleting something else.
					_ = downState(ctx, cmd.ErrOrStderr(), st, true)
				}
			default:
				return fmt.Errorf("read the privileged session record: %w", privErr)
			}
			c := newClient()
			access, err := ensureAccess(ctx, c, &st)
			switch {
			case err != nil && sessionDead(err):
				// Nothing left to revoke server-side (the reaper/admin already
				// removed the peer): finish the local cleanup.
				fmt.Fprintln(cmd.ErrOrStderr(), "note: the server session is no longer valid:", err)
			case err != nil:
				return fmt.Errorf("tunnel removed locally, but the server session could not be revoked: %w\nhint: retry 'bastio disconnect' when the control plane is reachable", err)
			default:
				if err := c.Disconnect(ctx, access, st.PublicKey, st.AssignedIP); err != nil {
					if !sessionDead(err) {
						return fmt.Errorf("disconnect: %w", err)
					}
					// The cached access token still looked valid locally but the
					// server already revoked the session (admin revoke, user
					// disabled): nothing left to revoke, finish locally.
					fmt.Fprintln(cmd.ErrOrStderr(), "note: the server session is no longer valid:", err)
				}
			}
			if err := updateState(func(d *state) {
				d.Connected = false
				d.PublicKey = ""
				d.AssignedIP = ""
				d.Interface = ""
				d.Profiles = nil
				d.AccessToken = ""
				d.ExpiresAt = time.Time{}
			}); err != nil {
				return err
			}
			if privStateEnabled && currentEUID() == 0 {
				if err := removePrivSession(uid); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "warning: could not remove the privileged session record:", err)
				}
			}
			// The session is gone; a leftover refresh token would only
			// produce invalid_grant on the next command.
			_ = keychain.Delete(serviceName, refreshKey)
			removeProfileConfigs()
			if jsonOutput {
				return printJSON(cmd, map[string]any{"disconnected": true})
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Disconnected; session revoked.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&dry, "dry-run", false, "do not change the network")
	return cmd
}

func statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show connection, expiry and policy version",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c := newClient()
			st := loadState()
			access, err := ensureAccess(ctx, c, &st)
			if err != nil {
				return err
			}
			info, err := c.Current(ctx, access)
			if err != nil {
				return err
			}
			if jsonOutput {
				return printJSON(cmd, map[string]any{
					"user":           info["user"],
					"policy_version": info["policy_version"],
					"expires_at":     st.ExpiresAt.Format(time.RFC3339),
					"connected":      st.Connected,
					"interface":      st.Interface,
					"assigned_ip":    st.AssignedIP,
					"profiles":       stateProfiles(st),
				})
			}
			printIdentity(cmd.OutOrStdout(), info)
			fmt.Fprintf(cmd.OutOrStdout(), "policy version : %s\n", formatVersion(info["policy_version"]))
			fmt.Fprintf(cmd.OutOrStdout(), "session expires: %s\n", st.ExpiresAt.Format(time.RFC3339))
			if st.Connected {
				fmt.Fprintf(cmd.OutOrStdout(), "tunnel         : %s (%s)\n", st.Interface, st.AssignedIP)
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "tunnel         : not connected")
			}
			// The lines above are parsed by scripts: only append extra detail
			// when more than one gateway profile is present.
			profiles := stateProfiles(st)
			if len(profiles) > 1 {
				for _, p := range profiles {
					name := p.GatewayName
					if name == "" {
						name = p.GatewayID
					}
					if name == "" {
						name = "embedded"
					}
					label := fmt.Sprintf("profile %d", p.Index)
					fmt.Fprintf(cmd.OutOrStdout(), "%-15s: %s (%s) via %s [%s]\n",
						label, p.Interface, p.AssignedIP, name, strings.Join(p.AllowedIPs, ","))
				}
			}
			return nil
		},
	}
}

func whoamiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show current user, groups and permissions",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c := newClient()
			st := loadState()
			access, err := ensureAccess(ctx, c, &st)
			if err != nil {
				return err
			}
			info, err := c.Current(ctx, access)
			if err != nil {
				return err
			}
			if jsonOutput {
				return printJSON(cmd, info)
			}
			printIdentity(cmd.OutOrStdout(), info)
			return nil
		},
	}
}

func formatVersion(v any) string {
	switch n := v.(type) {
	case float64:
		return fmt.Sprintf("%d", int64(n))
	case int:
		return fmt.Sprintf("%d", n)
	case int64:
		return fmt.Sprintf("%d", n)
	case nil:
		return "0"
	default:
		return fmt.Sprint(v)
	}
}

func printIdentity(w io.Writer, info map[string]any) {
	user, _ := info["user"].(map[string]any)
	if user == nil {
		return
	}
	var groups string
	switch g := user["groups"].(type) {
	case []any:
		parts := make([]string, 0, len(g))
		for _, v := range g {
			parts = append(parts, fmt.Sprint(v))
		}
		groups = strings.Join(parts, ", ")
	default:
		groups = fmt.Sprint(g)
	}
	fmt.Fprintf(w, "user           : %v\n", user["email"])
	fmt.Fprintf(w, "id             : %v\n", user["user_id"])
	fmt.Fprintf(w, "groups         : %s\n", groups)
}

func renewCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "renew",
		Short: "Rotate the session and its token",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c := newClient()
			st := loadState()
			lock, err := acquireSessionLock()
			if err != nil {
				return err
			}
			defer lock.release()
			refresh, err := loadRefreshToken()
			if err != nil {
				return err
			}
			tokens, err := c.Refresh(ctx, refresh)
			if err != nil {
				if isCode(err, "reuse_detected") {
					_ = keychain.Delete(serviceName, refreshKey)
					_ = updateState(func(d *state) { d.AccessToken = ""; d.ExpiresAt = time.Time{} })
					return fmt.Errorf("refresh token reuse detected: all sessions revoked, run 'bastio login'")
				}
				return err
			}
			if err := keychain.Set(serviceName, refreshKey, tokens.RefreshToken); err != nil {
				return err
			}
			expires := time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
			if err := updateState(func(d *state) { d.AccessToken = tokens.AccessToken; d.ExpiresAt = expires }); err != nil {
				return err
			}
			st.AccessToken, st.ExpiresAt = tokens.AccessToken, expires
			if jsonOutput {
				return printJSON(cmd, map[string]any{"renewed": true, "expires_at": expires.Format(time.RFC3339)})
			}
			fmt.Printf("Session renewed; expires %s\n", st.ExpiresAt.Format(time.RFC3339))
			return nil
		},
	}
}

func gatewaysCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "gateways",
		Short: "List gateways your policy can use",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c := newClient()
			st := loadState()
			access, err := ensureAccess(ctx, c, &st)
			if err != nil {
				return err
			}
			list, err := c.Gateways(ctx, access)
			if err != nil {
				return fmt.Errorf("gateways: %w", err)
			}
			if jsonOutput {
				return printJSON(cmd, list)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tREGION\tSTATUS\tAUTO\tCOVERS")
			for _, g := range list.Gateways {
				region, covers := g.Region, strings.Join(g.Covered, ",")
				if region == "" {
					region = "-"
				}
				if covers == "" {
					covers = "-"
				}
				auto := "no"
				if g.AutoConnect {
					auto = "yes"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", g.Name, region, g.Status, auto, covers)
			}
			return tw.Flush()
		},
	}
}

func policyCmd() *cobra.Command {
	var dest, proto string
	var port int
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Evaluate policy for a destination",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c := newClient()
			st := loadState()
			access, err := ensureAccess(ctx, c, &st)
			if err != nil {
				return err
			}
			decision, err := c.Policy(ctx, access, dest, port, proto)
			if err != nil {
				return err
			}
			b, _ := json.MarshalIndent(decision, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	cmd.Flags().StringVar(&dest, "dest", "", "destination IP to check")
	cmd.Flags().IntVar(&port, "port", 0, "destination port")
	cmd.Flags().StringVar(&proto, "proto", "", "protocol (tcp/udp)")
	return cmd
}
