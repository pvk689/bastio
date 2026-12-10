// Package tunnel renders WireGuard client configs and brings interfaces up/down.
// The kernel path is Linux-first; macOS uses wireguard-go plus ifconfig/route.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Config struct {
	Interface   string
	PrivateKey  string
	Address     string
	AddressIPv6 string
	ServerKey   string
	Endpoint    string
	AllowedIPs  []string
	DNS         string
	MTU         int
	Keepalive   int
}

// Render produces a wg-quick compatible configuration.
func Render(c Config) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	addresses := make([]string, 0, 2)
	if c.Address != "" {
		addresses = append(addresses, c.Address)
	}
	if c.AddressIPv6 != "" {
		addresses = append(addresses, c.AddressIPv6)
	}
	if len(addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(addresses, ", "))
	}
	if c.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", c.DNS)
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerKey)
	if c.Endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	}
	if len(c.AllowedIPs) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(c.AllowedIPs, ", "))
	}
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	return b.String()
}

var (
	ifaceNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.=+-]{0,14}$`)
	hostNameRE  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// ErrNotCreated is returned (wrapped) by Up when it did not create the
// interface, for example because a device with that name already exists.
// Callers must not delete such an interface during rollback.
var ErrNotCreated = errors.New("interface was not created by this client")

// cleanedUpError marks an Up error after Up removed the interface it created.
// Its message is the original error's, so the failure text does not change.
type cleanedUpError struct{ err error }

func (e *cleanedUpError) Error() string { return e.err.Error() }
func (e *cleanedUpError) Unwrap() error { return e.err }

// InterfaceRemoved reports whether Up removed the interface it created before
// returning err. The call still failed (err is unchanged), but the caller's
// rollback must not tear the interface down a second time.
func InterfaceRemoved(err error) bool {
	var c *cleanedUpError
	return errors.As(err, &c)
}

// ValidInterfaceName reports whether name is safe to pass to ip/wg/netsh.
func ValidInterfaceName(name string) bool { return ifaceNameRE.MatchString(name) }

// Validate checks every value that may come from the control plane before it
// is rendered into wg.conf or passed to a command. A newline in DNS would
// otherwise inject keys such as PostUp into the wg-quick file.
func Validate(c Config) error {
	if !ValidInterfaceName(c.Interface) {
		return fmt.Errorf("invalid interface name %q", c.Interface)
	}
	if _, err := wgtypes.ParseKey(c.ServerKey); err != nil {
		return fmt.Errorf("invalid server public key: %w", err)
	}
	if c.PrivateKey != "" {
		if _, err := wgtypes.ParseKey(c.PrivateKey); err != nil {
			return fmt.Errorf("invalid private key: %w", err)
		}
	}
	for label, addr := range map[string]string{"address": c.Address, "ipv6 address": c.AddressIPv6} {
		if addr == "" {
			continue
		}
		if _, err := netip.ParsePrefix(addr); err != nil {
			return fmt.Errorf("invalid %s %q", label, addr)
		}
	}
	if c.Address == "" {
		return fmt.Errorf("missing address")
	}
	for _, cidr := range c.AllowedIPs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid allowed IP %q", cidr)
		}
	}
	if c.DNS != "" {
		for _, d := range strings.Split(c.DNS, ",") {
			if _, err := netip.ParseAddr(strings.TrimSpace(d)); err != nil {
				return fmt.Errorf("invalid DNS server %q", d)
			}
		}
	}
	if c.Endpoint != "" {
		host, port, err := net.SplitHostPort(c.Endpoint)
		if err != nil {
			return fmt.Errorf("invalid endpoint %q", c.Endpoint)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid endpoint port %q", port)
		}
		if _, err := netip.ParseAddr(host); err != nil && !hostNameRE.MatchString(host) {
			return fmt.Errorf("invalid endpoint host %q", host)
		}
	}
	if c.MTU != 0 && (c.MTU < 576 || c.MTU > 9000) {
		return fmt.Errorf("invalid MTU %d", c.MTU)
	}
	if c.Keepalive < 0 || c.Keepalive > 65535 {
		return fmt.Errorf("invalid keepalive %d", c.Keepalive)
	}
	return nil
}

// RenderWG produces a file accepted by `wg setconf` (macOS/Windows): only the
// keys wg understands. wg-quick keys (Address, DNS, MTU) make it fail.
func RenderWG(c Config) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerKey)
	if c.Endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	}
	if len(c.AllowedIPs) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(c.AllowedIPs, ", "))
	}
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	return b.String()
}

// UpInfo records what Up learned about the pre-VPN network so teardown can put
// it back without resolving the endpoint hostname again.
type UpInfo struct {
	EndpointIPs []string
	Gateway4    string
	Dev4        string
	Gateway6    string
	Dev6        string
	// DNSService is the macOS network service whose DNS was changed.
	DNSService string
	// DNSResolved is true when Up configured DNS through resolvectl (Linux),
	// so teardown reverts exactly that link and nothing else.
	DNSResolved bool
}

// Restore is the data Down needs to undo a full tunnel.
type Restore struct {
	Endpoint string
	UpInfo
}

// resolveHost is replaced in tests.
var resolveHost = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// deviceConfig builds the netlink configuration applied directly to the
// kernel WireGuard device. This avoids `wg setconf`, which is both unable to
// parse wg-quick keys (Address/DNS/MTU) and restricted by AppArmor profiles
// to reading /etc/wireguard on common Linux distributions.
func deviceConfig(c Config) (wgtypes.Config, error) {
	privateKey, err := wgtypes.ParseKey(c.PrivateKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("client: invalid private key: %w", err)
	}
	serverKey, err := wgtypes.ParseKey(c.ServerKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("client: invalid server public key: %w", err)
	}
	allowed := make([]net.IPNet, 0, len(c.AllowedIPs))
	for _, cidr := range c.AllowedIPs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return wgtypes.Config{}, fmt.Errorf("client: invalid allowed IP %q: %w", cidr, err)
		}
		allowed = append(allowed, *network)
	}
	var endpoint *net.UDPAddr
	if c.Endpoint != "" {
		endpoint, err = net.ResolveUDPAddr("udp", c.Endpoint)
		if err != nil {
			return wgtypes.Config{}, fmt.Errorf("client: invalid endpoint %q: %w", c.Endpoint, err)
		}
	}
	keepalive := time.Duration(c.Keepalive) * time.Second
	return wgtypes.Config{
		PrivateKey: &privateKey,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   serverKey,
			Endpoint:                    endpoint,
			AllowedIPs:                  allowed,
			ReplaceAllowedIPs:           true,
			PersistentKeepaliveInterval: &keepalive,
		}},
	}, nil
}

// Manager applies the configuration to the local networking stack.
type Manager struct {
	Out io.Writer // receives the commands in dry-run mode
	// Warn receives warnings (stderr in the CLI); defaults to Out.
	Warn io.Writer
	// Configure is used instead of the netlink client when set (unit tests).
	Configure func(iface string, cfg wgtypes.Config) error
	// AdoptFile, when set, is called on temporary files that contain secrets
	// before wg reads them. The CLI sets it to hand the file (for its short
	// life) to SUDO_UID, so a crash cannot leave a root-owned private key in
	// the user's config directory.
	AdoptFile func(string) error
	// Info is filled by Up for full-tunnel interfaces, keyed by interface.
	Info map[string]UpInfo
}

func (m *Manager) setInfo(iface string, f func(*UpInfo)) {
	if m.Info == nil {
		m.Info = map[string]UpInfo{}
	}
	i := m.Info[iface]
	f(&i)
	m.Info[iface] = i
}

func (m *Manager) configureDevice(iface string, cfg wgtypes.Config) error {
	if m.Configure != nil {
		return m.Configure(iface, cfg)
	}
	wc, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("client: wireguard netlink client: %w", err)
	}
	err = wc.ConfigureDevice(iface, cfg)
	_ = wc.Close()
	return err
}

func (m *Manager) run(ctx context.Context, dry bool, name string, args ...string) error {
	if m.Out != nil {
		fmt.Fprintf(m.Out, "+ %s %s\n", name, strings.Join(args, " "))
	}
	if dry {
		return nil
	}
	return exec.CommandContext(ctx, name, args...).Run()
}

// Up creates (if needed) and configures the local WireGuard interface. When
// it fails after creating the interface, it removes that interface before
// returning the original error, so a failed connect leaves no stale device
// behind; ErrNotCreated means the interface was not created by this call.
func (m *Manager) Up(ctx context.Context, cfg Config, configPath string, dry bool) error {
	if cfg.Interface == "" {
		return fmt.Errorf("interface name is empty")
	}
	if err := Validate(cfg); err != nil {
		return fmt.Errorf("refusing configuration from server: %w", err)
	}
	switch runtime.GOOS {
	case "linux":
		return m.upLinux(ctx, cfg, configPath, dry)
	case "darwin":
		return m.upDarwin(ctx, cfg, configPath, dry)
	case "windows":
		return m.upWindows(ctx, cfg, configPath, dry)
	default:
		if _, err := exec.LookPath("wireguard-go"); err != nil {
			return fmt.Errorf("unsupported OS %s and wireguard-go not found", runtime.GOOS)
		}
		return m.upDarwin(ctx, cfg, configPath, dry)
	}
}

func (m *Manager) upLinux(ctx context.Context, cfg Config, path string, dry bool) error {
	// A failing `ip link add` (name already in use, no privileges, no ip
	// binary) must stop here: carrying on would configure and later delete a
	// device this client does not own (for example eth0 or another wg0).
	if err := m.run(ctx, dry, "ip", "link", "add", cfg.Interface, "type", "wireguard"); err != nil {
		return fmt.Errorf("create %s: %v\nhint: a device with this name already exists; if it is a tunnel left behind by a failed connect, remove it with \"sudo ip link del %s\": %w",
			cfg.Interface, err, cfg.Interface, ErrNotCreated)
	}
	// The device exists because of this call. state.json is written only after
	// Up succeeds, so a later failure must not rely on the caller's rollback:
	// remove the device here before returning. removeCreatedLinux is the same
	// teardown the caller uses; for a full tunnel it restores the original
	// default route first, because deleting the interface would otherwise cut
	// the route to the control plane and leak the peer and its IP lease.
	if err := m.upLinuxDevice(ctx, cfg, path, dry); err != nil {
		if cleanupErr := m.removeCreatedLinux(ctx, cfg, dry); cleanupErr != nil {
			m.warn("could not remove %s after a failed connect: %v", cfg.Interface, cleanupErr)
			m.warn("hint: remove it manually with \"sudo ip link del %s\"", cfg.Interface)
			return err
		}
		return &cleanedUpError{err: err}
	}
	return nil
}

// removeCreatedLinux tears down a device created by the current Up call after
// a later step failed. In dry-run mode it only prints the commands. Teardown
// progress goes to Warn (stderr) like downState, never to Out (stdout): a
// failed connect must not print command output into a script's stdout.
func (m *Manager) removeCreatedLinux(ctx context.Context, cfg Config, dry bool) error {
	cleanup := *m
	if m.Warn != nil {
		cleanup.Out = m.Warn
	}
	return cleanup.DownRestore(ctx, cfg.Interface,
		Restore{Endpoint: cfg.Endpoint, UpInfo: m.Info[cfg.Interface]}, dry)
}

// upLinuxDevice configures a WireGuard device that upLinux has just created.
func (m *Manager) upLinuxDevice(ctx context.Context, cfg Config, path string, dry bool) error {
	if dry {
		// Keep the documented dry-run output stable (E2E parses it).
		_ = m.run(ctx, true, "wg", "setconf", cfg.Interface, path)
	} else {
		devCfg, err := deviceConfig(cfg)
		if err != nil {
			return err
		}
		if err := m.configureDevice(cfg.Interface, devCfg); err != nil {
			return fmt.Errorf("client: configure %s: %w", cfg.Interface, err)
		}
	}
	_ = m.run(ctx, dry, "ip", "addr", "add", cfg.Address, "dev", cfg.Interface)
	if cfg.AddressIPv6 != "" {
		_ = m.run(ctx, dry, "ip", "-6", "addr", "add", cfg.AddressIPv6, "dev", cfg.Interface)
	}
	if cfg.MTU > 0 {
		_ = m.run(ctx, dry, "ip", "link", "set", "dev", cfg.Interface, "mtu", fmt.Sprint(cfg.MTU))
	}
	if err := m.run(ctx, dry, "ip", "link", "set", "up", "dev", cfg.Interface); err != nil {
		return err
	}
	v4, v6 := defaultCIDRs(cfg.AllowedIPs)
	if v4 || v6 {
		if m.Out != nil {
			fmt.Fprintf(m.Out, "# full tunnel: 0.0.0.0/0 and ::/0 become default routes via %s\n", cfg.Interface)
		}
		if err := m.preserveEndpointLinux(ctx, cfg, dry, v4, v6); err != nil {
			return err
		}
	}
	for _, cidr := range cfg.AllowedIPs {
		if isDefaultCIDR(cidr) {
			continue // full tunnel is installed by replacing the default route below
		}
		_ = m.run(ctx, dry, "ip", "route", "add", cidr, "dev", cfg.Interface)
	}
	if v4 {
		if err := m.run(ctx, dry, "ip", "route", "replace", "default", "dev", cfg.Interface); err != nil {
			return err
		}
	}
	if v6 {
		if err := m.run(ctx, dry, "ip", "-6", "route", "replace", "default", "dev", cfg.Interface); err != nil {
			return err
		}
	}
	if cfg.DNS != "" {
		if ok, why := resolvedSharesNetns(); !ok {
			// resolvectl talks to the host's systemd-resolved over D-Bus and
			// names links by ifindex, which is per network namespace: from
			// another netns it would rewrite DNS of an unrelated host link.
			m.warn("tunnel DNS %s was NOT applied to %s: %s", cfg.DNS, cfg.Interface, why)
			m.warn("hint: inside a separate network namespace configure DNS yourself, e.g. /etc/netns/<ns>/resolv.conf")
			return nil
		}
		m.setInfo(cfg.Interface, func(i *UpInfo) { i.DNSResolved = true })
		args := append([]string{"dns", cfg.Interface}, splitDNS(cfg.DNS)...)
		if err := m.run(ctx, dry, "resolvectl", args...); err != nil {
			m.warn("resolvectl dns failed: %v", err)
		}
		if v4 || v6 {
			// Route every lookup through the tunnel resolver, otherwise a
			// full tunnel still leaks queries to the LAN resolver.
			if err := m.run(ctx, dry, "resolvectl", "domain", cfg.Interface, "~."); err != nil {
				m.warn("resolvectl domain failed: %v", err)
			}
			if err := m.run(ctx, dry, "resolvectl", "default-route", cfg.Interface, "yes"); err != nil {
				m.warn("resolvectl default-route failed: %v", err)
			}
		}
	}
	return nil
}

func splitDNS(dns string) []string {
	var out []string
	for _, d := range strings.Split(dns, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func (m *Manager) warn(format string, args ...any) {
	w := m.Warn
	if w == nil {
		w = m.Out
	}
	if w != nil {
		fmt.Fprintf(w, "warning: "+format+"\n", args...)
	}
}

// Overridable in tests.
var (
	readNetns   = func(path string) (string, error) { return os.Readlink(path) }
	resolvedPID = findResolvedPIDs
)

// findResolvedPIDs lists the processes named systemd-resolved (comm is
// truncated to 15 characters by the kernel).
func findResolvedPIDs() ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err == nil && strings.TrimSpace(string(b)) == "systemd-resolve" {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// resolvedSharesNetns reports whether resolvectl may be used for an interface
// created by this process: systemd-resolved must run in the same network
// namespace. Anything uncertain answers false with a reason; never guess.
func resolvedSharesNetns() (bool, string) {
	if runtime.GOOS != "linux" {
		return true, ""
	}
	self, err := readNetns("/proc/self/ns/net")
	if err != nil || self == "" {
		return false, "cannot determine this process's network namespace"
	}
	pids, err := resolvedPID()
	if err != nil {
		return false, "cannot look for systemd-resolved: " + err.Error()
	}
	if len(pids) == 0 {
		return false, "systemd-resolved is not running"
	}
	for _, pid := range pids {
		ns, err := readNetns("/proc/" + strconv.Itoa(pid) + "/ns/net")
		if err != nil || ns == "" {
			return false, "cannot read the network namespace of systemd-resolved (run as root?)"
		}
		if ns != self {
			return false, "systemd-resolved runs in a different network namespace"
		}
	}
	return true, ""
}

// setconf applies the peer configuration with `wg setconf`. wg rejects the
// wg-quick keys of the stored wg.conf, so a wg-format file is written beside it
// for the duration of the call. A random CreateTemp name (O_EXCL) prevents a
// pre-created symlink from redirecting root's write; AdoptFile hands it to the
// invoking user for its short life. Dry-run prints the documented command only.
func (m *Manager) setconf(ctx context.Context, cfg Config, path string, dry bool) error {
	if dry {
		return m.run(ctx, true, "wg", "setconf", cfg.Interface, path)
	}
	f, err := os.CreateTemp(filepath.Dir(path), "wg-*.setconf")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0600); err != nil {
		return fail(err)
	}
	if m.AdoptFile != nil {
		if err := m.AdoptFile(tmp); err != nil {
			return fail(err)
		}
	}
	if _, err := f.WriteString(RenderWG(cfg)); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	defer os.Remove(tmp)
	return m.run(ctx, false, "wg", "setconf", cfg.Interface, tmp)
}

var utunRE = regexp.MustCompile(`^utun[0-9]+$`)

// darwinServiceForDevice maps a BSD device (en0) to its network service name
// using `networksetup -listallhardwareports` output.
func darwinServiceForDevice(out, dev string) string {
	port := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			port = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Device:"); ok && strings.TrimSpace(v) == dev {
			return port
		}
	}
	return ""
}

// upDarwin: EXPERIMENTAL, not verified on a real macOS host (see
// e2e/README.md). The command builders are unit-tested.
func (m *Manager) upDarwin(ctx context.Context, cfg Config, path string, dry bool) error {
	if !dry {
		if _, err := exec.LookPath("wireguard-go"); err != nil {
			return fmt.Errorf("wireguard-go not found; install it or use --dry-run: %w", ErrNotCreated)
		}
		// The macOS kernel only accepts utun[0-9]+ interface names.
		if !utunRE.MatchString(cfg.Interface) {
			return fmt.Errorf("macOS interface must be named utunN, got %q: %w", cfg.Interface, ErrNotCreated)
		}
	}
	if err := m.run(ctx, dry, "wireguard-go", cfg.Interface); err != nil {
		return fmt.Errorf("start wireguard-go: %v: %w", err, ErrNotCreated)
	}
	if err := m.setconf(ctx, cfg, path, dry); err != nil {
		return err
	}
	ip4 := strings.TrimSuffix(cfg.Address, "/32")
	_ = m.run(ctx, dry, "ifconfig", cfg.Interface, "inet", ip4, ip4, "up")
	if cfg.AddressIPv6 != "" {
		addr6 := strings.TrimSuffix(cfg.AddressIPv6, "/128")
		_ = m.run(ctx, dry, "ifconfig", cfg.Interface, "inet6", addr6, "prefixlen", "128", "up")
	}
	v4, v6 := defaultCIDRs(cfg.AllowedIPs)
	if v4 || v6 {
		if m.Out != nil {
			fmt.Fprintf(m.Out, "# full tunnel: 0.0.0.0/0 and ::/0 become default routes via %s\n", cfg.Interface)
		}
		if err := m.preserveEndpointDarwin(ctx, cfg, dry, v4, v6); err != nil {
			return err
		}
	}
	for _, cidr := range cfg.AllowedIPs {
		if isDefaultCIDR(cidr) {
			continue // full tunnel is installed by replacing the default route below
		}
		_ = m.run(ctx, dry, "route", "-n", "add", "-interface", cfg.Interface, cidr)
	}
	if v4 {
		_ = m.run(ctx, dry, "route", "-n", "delete", "default")
		if err := m.run(ctx, dry, "route", "-n", "add", "default", "-interface", cfg.Interface); err != nil {
			return err
		}
	}
	if v6 {
		_ = m.run(ctx, dry, "route", "-n", "delete", "-inet6", "default")
		_ = m.run(ctx, dry, "route", "-n", "add", "-inet6", "default", "-interface", cfg.Interface)
	}
	if cfg.DNS != "" {
		svc := os.Getenv("BASTIO_NETWORK_SERVICE")
		if svc == "" {
			_, dev := darwinDefaultGateway(ctx, false)
			if hw, err := exec.CommandContext(ctx, "networksetup", "-listallhardwareports").Output(); err == nil {
				svc = darwinServiceForDevice(string(hw), dev)
			}
			if svc == "" && dry {
				svc = "<network-service>"
			}
		}
		if svc == "" {
			m.warn("cannot determine the active macOS network service; set BASTIO_NETWORK_SERVICE to apply DNS")
		} else {
			m.setInfo(cfg.Interface, func(i *UpInfo) { i.DNSService = svc })
			_ = m.run(ctx, dry, "networksetup", append([]string{"-setdnsservers", svc}, splitDNS(cfg.DNS)...)...)
		}
	}
	return nil
}

func (m *Manager) downDarwin(ctx context.Context, iface string, r Restore, dry bool) error {
	if r.Gateway4 != "" || r.Gateway6 != "" || len(r.EndpointIPs) > 0 {
		if r.Gateway4 != "" {
			_ = m.run(ctx, dry, "route", "-n", "delete", "default")
			_ = m.run(ctx, dry, "route", "-n", "add", "default", r.Gateway4)
		}
		if r.Gateway6 != "" {
			_ = m.run(ctx, dry, "route", "-n", "delete", "-inet6", "default")
			_ = m.run(ctx, dry, "route", "-n", "add", "-inet6", "default", r.Gateway6)
		}
		for _, ip := range r.EndpointIPs {
			if strings.Contains(ip, ":") {
				_ = m.run(ctx, dry, "route", "-n", "delete", "-inet6", "-host", ip)
			} else {
				_ = m.run(ctx, dry, "route", "-n", "delete", "-host", ip)
			}
		}
	}
	if r.DNSService != "" {
		_ = m.run(ctx, dry, "networksetup", "-setdnsservers", r.DNSService, "Empty")
	}
	_ = m.run(ctx, dry, "ifconfig", iface, "down")
	// wireguard-go exits when its UAPI socket disappears.
	return m.run(ctx, dry, "rm", "-f", "/var/run/wireguard/"+iface+".sock")
}

// isDefaultCIDR reports whether cidr is an IPv4 or IPv6 default route.
func isDefaultCIDR(cidr string) bool {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	ones, bits := ipnet.Mask.Size()
	return ones == 0 && (bits == 32 || bits == 128)
}

// defaultCIDRs returns which default routes a full-tunnel configuration
// requires. Anything else (including a split tunnel) stays unchanged.
func defaultCIDRs(allowed []string) (v4, v6 bool) {
	for _, cidr := range allowed {
		if !isDefaultCIDR(cidr) {
			continue
		}
		if strings.Contains(cidr, ":") {
			v6 = true
		} else {
			v4 = true
		}
	}
	return v4, v6
}

func endpointHost(endpoint string) string {
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return host
	}
	return strings.TrimSpace(endpoint)
}

// endpointIPs resolves the WireGuard endpoint to a small set of addresses
// (IPv4 first). A literal IP needs no DNS lookup.
func endpointIPs(ctx context.Context, endpoint string) []net.IP {
	host := endpointHost(endpoint)
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	addrs, err := resolveHost(ctx, host)
	if err != nil {
		return nil
	}
	var v4, v6 net.IP
	for _, addr := range addrs {
		if addr.IP.To4() != nil {
			if v4 == nil {
				v4 = addr.IP
			}
		} else if v6 == nil {
			v6 = addr.IP
		}
	}
	var out []net.IP
	if v4 != nil {
		out = append(out, v4)
	}
	if v6 != nil {
		out = append(out, v6)
	}
	return out
}

func routeValue(value, placeholder string) string {
	if value != "" {
		return value
	}
	return placeholder
}

// linuxDefaultGateway reads the default route of the requested address family
// that is in place before the VPN connects. It is a read-only command, so it is
// also safe in dry-run mode. An IPv6 endpoint needs the IPv6 nexthop: passing
// the IPv4 gateway to `ip -6 route add` is rejected by the kernel.
func linuxDefaultGateway(ctx context.Context, ipv6 bool) (gateway, dev string) {
	args := []string{"route", "show", "default"}
	if ipv6 {
		args = []string{"-6", "route", "show", "default"}
	}
	out, err := exec.CommandContext(ctx, "ip", args...).Output()
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "default" {
			continue
		}
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				gateway = fields[i+1]
			case "dev":
				dev = fields[i+1]
			}
		}
		if gateway != "" {
			return gateway, dev
		}
	}
	return "", ""
}

// darwinDefaultGateway is the macOS equivalent of linuxDefaultGateway.
func darwinDefaultGateway(ctx context.Context, ipv6 bool) (gateway, dev string) {
	args := []string{"-n", "get", "default"}
	if ipv6 {
		args = []string{"-n", "get", "-inet6", "default"}
	}
	out, err := exec.CommandContext(ctx, "route", args...).Output()
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "gateway:":
			gateway = fields[1]
		case "interface:":
			dev = fields[1]
		}
	}
	return gateway, dev
}

// preserveEndpointLinux installs a host route for the WireGuard endpoint via
// the original default gateway before the default route is replaced, so the
// encrypted tunnel itself keeps working.
func (m *Manager) preserveEndpointLinux(ctx context.Context, cfg Config, dry, v4, v6 bool) error {
	ips := endpointIPs(ctx, cfg.Endpoint)
	if len(ips) == 0 {
		if !dry {
			return fmt.Errorf("resolve Bastio endpoint %q: no IP address; refusing to replace the default route", endpointHost(cfg.Endpoint))
		}
		// Record the intended host routes even when DNS is unavailable.
		if v4 {
			_ = m.run(ctx, dry, "ip", "route", "add", endpointHost(cfg.Endpoint)+"/32", "via", "<gateway>", "dev", "<default-iface>")
		}
		if v6 {
			_ = m.run(ctx, dry, "ip", "-6", "route", "add", endpointHost(cfg.Endpoint)+"/128", "via", "<gateway6>", "dev", "<default-iface>")
		}
		return nil
	}
	gw4, dev4 := linuxDefaultGateway(ctx, false)
	gw6, dev6 := linuxDefaultGateway(ctx, true)
	m.setInfo(cfg.Interface, func(i *UpInfo) {
		for _, ip := range ips {
			i.EndpointIPs = append(i.EndpointIPs, ip.String())
		}
		i.Gateway4, i.Dev4, i.Gateway6, i.Dev6 = gw4, dev4, gw6, dev6
	})
	if m.Out != nil {
		fmt.Fprintf(m.Out, "# default route before full tunnel: via %s dev %s\n",
			routeValue(gw4, "<gateway>"), routeValue(dev4, "<default-iface>"))
		if gw6 != "" || dev6 != "" {
			fmt.Fprintf(m.Out, "# IPv6 default route before full tunnel: via %s dev %s\n",
				gw6, routeValue(dev6, "<default-iface>"))
		}
	}
	for _, ip := range ips {
		isV4 := ip.To4() != nil
		if isV4 && !v4 || !isV4 && !v6 {
			continue
		}
		gateway, dev := gw4, dev4
		prefixLen := "/128"
		args := []string{"-6", "route", "add"}
		gwPlaceholder := "<gateway6>"
		if isV4 {
			prefixLen = "/32"
			args = []string{"route", "add"}
			gwPlaceholder = "<gateway>"
		} else {
			gateway, dev = gw6, dev6
		}
		if gateway == "" && dev == "" && !dry {
			return fmt.Errorf("cannot determine the original %s default gateway; refusing to replace the default route",
				map[bool]string{true: "IPv6", false: "IPv4"}[isV4])
		}
		args = append(args, ip.String()+prefixLen)
		if gateway != "" {
			args = append(args, "via", gateway)
		} else if dry {
			// Make the intent visible in dry-run output even when no
			// default gateway exists on this machine.
			args = append(args, "via", gwPlaceholder)
		}
		// With no gateway the host route is on-link via the original
		// interface (for example a point-to-point link).
		if dev != "" {
			args = append(args, "dev", dev)
		} else if dry {
			args = append(args, "dev", "<default-iface>")
		}
		if err := m.run(ctx, dry, "ip", args...); err != nil {
			return err
		}
	}
	return nil
}

// preserveEndpointDarwin is the macOS counterpart of preserveEndpointLinux.
func (m *Manager) preserveEndpointDarwin(ctx context.Context, cfg Config, dry, v4, v6 bool) error {
	ips := endpointIPs(ctx, cfg.Endpoint)
	if len(ips) == 0 {
		if !dry {
			return fmt.Errorf("resolve Bastio endpoint %q: no IP address; refusing to replace the default route", endpointHost(cfg.Endpoint))
		}
		if v4 {
			_ = m.run(ctx, dry, "route", "-n", "add", "-host", endpointHost(cfg.Endpoint), "<gateway>")
		}
		if v6 {
			_ = m.run(ctx, dry, "route", "-n", "add", "-inet6", "-host", endpointHost(cfg.Endpoint), "<gateway6>")
		}
		return nil
	}
	gw4, dev4 := darwinDefaultGateway(ctx, false)
	gw6, dev6 := darwinDefaultGateway(ctx, true)
	m.setInfo(cfg.Interface, func(i *UpInfo) {
		for _, ip := range ips {
			i.EndpointIPs = append(i.EndpointIPs, ip.String())
		}
		i.Gateway4, i.Dev4, i.Gateway6, i.Dev6 = gw4, dev4, gw6, dev6
	})
	if m.Out != nil {
		fmt.Fprintf(m.Out, "# default route before full tunnel: gateway %s interface %s\n",
			routeValue(gw4, "<gateway>"), routeValue(dev4, "<default-iface>"))
	}
	for _, ip := range ips {
		isV4 := ip.To4() != nil
		if isV4 && !v4 || !isV4 && !v6 {
			continue
		}
		gateway, dev := gw4, dev4
		if !isV4 {
			gateway, dev = gw6, dev6
		}
		if gateway == "" && dev == "" && !dry {
			return fmt.Errorf("cannot determine the original %s default gateway; refusing to replace the default route",
				map[bool]string{true: "IPv6", false: "IPv4"}[isV4])
		}
		args := []string{"-n", "add"}
		if !isV4 {
			args = append(args, "-inet6")
		}
		args = append(args, "-host", ip.String())
		if gateway != "" {
			args = append(args, gateway)
		} else {
			args = append(args, "-interface", routeValue(dev, "<default-iface>"))
		}
		if err := m.run(ctx, dry, "route", args...); err != nil {
			return err
		}
	}
	return nil
}

// cidrToNetworkMask converts a CIDR into the dotted network address and mask
// expected by Windows `route add` (and the mask used by `netsh set address`).
func cidrToNetworkMask(cidr string) (network, mask string, err error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", "", fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	return ipnet.IP.String(), net.IP(ipnet.Mask).String(), nil
}

// addressIPMask returns the client IP and its netmask. Addresses from the
// control plane normally carry a prefix, but a bare IP is accepted too.
func addressIPMask(addr string) (ip, mask string, err error) {
	parsed, ipnet, cidrErr := net.ParseCIDR(addr)
	if cidrErr != nil {
		parsed = net.ParseIP(addr)
		if parsed == nil {
			return "", "", fmt.Errorf("invalid address %q: %w", addr, cidrErr)
		}
		if parsed.To4() != nil {
			return parsed.String(), "255.255.255.255", nil
		}
		return parsed.String(), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil
	}
	return parsed.String(), net.IP(ipnet.Mask).String(), nil
}

// windowsDefaultGateway parses `route print -4 0.0.0.0` for the best default
// gateway (lowest metric).
func windowsDefaultGateway(out string) string {
	best, bestMetric := "", int(^uint(0)>>1)
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		if net.ParseIP(f[2]) == nil {
			continue // "On-link"
		}
		if metric, err := strconv.Atoi(f[4]); err == nil && metric < bestMetric {
			best, bestMetric = f[2], metric
		}
	}
	return best
}

// upWindows: EXPERIMENTAL, not verified on a real Windows host (see
// e2e/README.md). wireguard-go runs as a background process owning a wintun
// adapter; routes are installed by interface name through netsh.
func (m *Manager) upWindows(ctx context.Context, cfg Config, path string, dry bool) error {
	clientIP, mask, err := addressIPMask(cfg.Address)
	if err != nil {
		return err
	}
	if !dry {
		bin, err := exec.LookPath("wireguard-go")
		if err != nil {
			return fmt.Errorf("wireguard-go not found; install it or use --dry-run: %w", ErrNotCreated)
		}
		// wireguard-go stays in the foreground on Windows: start it without
		// waiting, then wait for the adapter.
		if m.Out != nil {
			fmt.Fprintf(m.Out, "+ wireguard-go %s\n", cfg.Interface)
		}
		cmd := exec.Command(bin, cfg.Interface)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start wireguard-go: %v: %w", err, ErrNotCreated)
		}
		go func() { _ = cmd.Wait() }()
		ready := false
		for i := 0; i < 40 && !ready; i++ {
			if exec.CommandContext(ctx, "netsh", "interface", "show", "interface", "name="+cfg.Interface).Run() == nil {
				ready = true
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if !ready {
			return fmt.Errorf("adapter %s did not appear: %w", cfg.Interface, ErrNotCreated)
		}
	} else {
		_ = m.run(ctx, true, "wireguard-go", cfg.Interface)
	}
	if err := m.setconf(ctx, cfg, path, dry); err != nil {
		return err
	}
	_ = m.run(ctx, dry, "netsh", "interface", "ipv4", "set", "address",
		"name="+cfg.Interface, "static", clientIP, mask)
	if cfg.AddressIPv6 != "" {
		if p, err := netip.ParsePrefix(cfg.AddressIPv6); err == nil {
			_ = m.run(ctx, dry, "netsh", "interface", "ipv6", "add", "address",
				"interface="+cfg.Interface, "address="+p.Addr().String()+"/128")
		}
	}
	if cfg.MTU > 0 {
		_ = m.run(ctx, dry, "netsh", "interface", "ipv4", "set", "subinterface",
			cfg.Interface, fmt.Sprintf("mtu=%d", cfg.MTU), "store=persistent")
	}
	v4Full, v6Full := defaultCIDRs(cfg.AllowedIPs)
	if v4Full {
		// Keep the encrypted tunnel itself outside the VPN.
		gw := ""
		if !dry {
			if out, err := exec.CommandContext(ctx, "route", "print", "-4", "0.0.0.0").Output(); err == nil {
				gw = windowsDefaultGateway(string(out))
			}
			if gw == "" {
				return fmt.Errorf("cannot determine the original default gateway; refusing to replace the default route")
			}
		} else {
			gw = "<gateway>"
		}
		for _, ip := range endpointIPs(ctx, cfg.Endpoint) {
			if ip.To4() == nil {
				continue
			}
			m.setInfo(cfg.Interface, func(i *UpInfo) { i.EndpointIPs = append(i.EndpointIPs, ip.String()); i.Gateway4 = gw })
			if err := m.run(ctx, dry, "route", "add", ip.String(), "mask", "255.255.255.255", gw); err != nil {
				return err
			}
		}
		if dry && len(endpointIPs(ctx, cfg.Endpoint)) == 0 {
			_ = m.run(ctx, true, "route", "add", endpointHost(cfg.Endpoint), "mask", "255.255.255.255", gw)
		}
	}
	for _, cidr := range cfg.AllowedIPs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return err
		}
		metric := "metric=5"
		if p.Bits() == 0 {
			metric = "metric=1" // full tunnel must beat the physical default
		}
		if p.Addr().Is4() {
			_ = m.run(ctx, dry, "netsh", "interface", "ipv4", "add", "route",
				"prefix="+p.String(), "interface="+cfg.Interface, "nexthop=0.0.0.0", metric, "store=active")
		} else {
			// IPv6 must be routed into the tunnel too, otherwise a full
			// tunnel leaks IPv6 traffic through the physical adapter.
			_ = m.run(ctx, dry, "netsh", "interface", "ipv6", "add", "route",
				"prefix="+p.String(), "interface="+cfg.Interface, metric, "store=active")
		}
	}
	if v4Full && !v6Full {
		// A full tunnel that carries no IPv6 default must still capture
		// IPv6: routed into the tunnel it is dropped instead of leaking out
		// of the physical adapter.
		_ = m.run(ctx, dry, "netsh", "interface", "ipv6", "add", "route",
			"prefix=::/0", "interface="+cfg.Interface, "metric=1", "store=active")
	}
	if cfg.DNS != "" {
		dns := splitDNS(cfg.DNS)
		for i, d := range dns {
			if strings.Contains(d, ":") {
				continue // only IPv4 resolvers are configured here
			}
			if i == 0 {
				_ = m.run(ctx, dry, "netsh", "interface", "ipv4", "set", "dnsservers",
					"name="+cfg.Interface, "static", d, "primary")
			} else {
				_ = m.run(ctx, dry, "netsh", "interface", "ipv4", "add", "dnsservers",
					"name="+cfg.Interface, d, fmt.Sprintf("index=%d", i+1))
			}
		}
	}
	return nil
}

// downWindows removes the endpoint host routes and disables the adapter.
// Routes installed by name vanish with the adapter.
func (m *Manager) downWindows(ctx context.Context, iface string, r Restore, dry bool) error {
	for _, ip := range r.EndpointIPs {
		if !strings.Contains(ip, ":") {
			_ = m.run(ctx, dry, "route", "delete", ip)
		}
	}
	return m.run(ctx, dry, "netsh", "interface", "set", "interface", iface, "admin=disable")
}

// Down removes the local interface.
func (m *Manager) Down(ctx context.Context, iface string, dry bool) error {
	return m.DownRestore(ctx, iface, Restore{}, dry)
}

// DownWithEndpoint is DownRestore for callers that only know the endpoint.
func (m *Manager) DownWithEndpoint(ctx context.Context, iface, endpoint string, dry bool) error {
	return m.DownRestore(ctx, iface, Restore{Endpoint: endpoint}, dry)
}

// DownRestore tears down iface and, when the interface currently owns a
// default route, restores the route that was in place before Up. The values
// saved by Up (endpoint IPs, original gateways) are preferred; an endpoint
// hostname is only resolved as a fallback, because `ip route get` rejects
// hostnames. Without the restore a full-tunnel client has no route to the
// control plane after teardown and cannot revoke its session, leaking the peer
// and its IP lease.
func (m *Manager) DownRestore(ctx context.Context, iface string, r Restore, dry bool) error {
	if iface == "" {
		return nil
	}
	if !ValidInterfaceName(iface) {
		return fmt.Errorf("refusing to tear down invalid interface name %q", iface)
	}
	switch runtime.GOOS {
	case "darwin":
		return m.downDarwin(ctx, iface, r, dry)
	case "windows":
		return m.downWindows(ctx, iface, r, dry)
	default:
		if !dry && (r.Endpoint != "" || len(r.EndpointIPs) > 0 || r.Gateway4 != "" || r.Dev4 != "") {
			m.restoreDefaultLinux(ctx, iface, r)
		}
		if r.DNSResolved {
			if ok, why := resolvedSharesNetns(); ok {
				_ = m.run(ctx, dry, "resolvectl", "revert", iface)
			} else {
				m.warn("not reverting DNS of %s: %s", iface, why)
			}
		}
		_ = m.run(ctx, dry, "wg", "set", iface, "private-key", "/dev/null")
		return m.run(ctx, dry, "ip", "link", "del", iface)
	}
}

func parseIPs(ss []string) []net.IP {
	var out []net.IP
	for _, s := range ss {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

func (m *Manager) restoreDefaultLinux(ctx context.Context, iface string, r Restore) {
	out, err := exec.CommandContext(ctx, "ip", "route", "show", "default").CombinedOutput()
	via4 := err == nil && defaultRouteVia(string(out), iface)
	out6, err6 := exec.CommandContext(ctx, "ip", "-6", "route", "show", "default").CombinedOutput()
	via6 := err6 == nil && defaultRouteVia(string(out6), iface)
	if !via4 && !via6 {
		return
	}
	ips := parseIPs(r.EndpointIPs)
	if len(ips) == 0 {
		ips = endpointIPs(ctx, r.Endpoint)
	}
	if via4 {
		gw, dev := r.Gateway4, r.Dev4
		if gw == "" || dev == "" {
			for _, ip := range ips {
				if ip.To4() == nil {
					continue
				}
				route, _ := exec.CommandContext(ctx, "ip", "route", "get", ip.String()).CombinedOutput()
				if g, d, ok := parseViaDev(string(route)); ok {
					gw, dev = g, d
					break
				}
			}
		}
		switch {
		case gw != "" && dev != "":
			_ = m.run(ctx, false, "ip", "route", "replace", "default", "via", gw, "dev", dev)
		case dev != "":
			_ = m.run(ctx, false, "ip", "route", "replace", "default", "dev", dev)
		}
	}
	if via6 {
		gw, dev := r.Gateway6, r.Dev6
		if gw == "" {
			for _, ip := range ips {
				if ip.To4() != nil {
					continue
				}
				route, _ := exec.CommandContext(ctx, "ip", "-6", "route", "get", ip.String()).CombinedOutput()
				if g, d, ok := parseViaDev(string(route)); ok {
					gw, dev = g, d
					break
				}
			}
		}
		if gw != "" && dev != "" {
			_ = m.run(ctx, false, "ip", "-6", "route", "replace", "default", "via", gw, "dev", dev)
		} else {
			// Nothing to restore to: fall back to the host's own IPv6 routes.
			_ = m.run(ctx, false, "ip", "-6", "route", "delete", "default", "dev", iface)
		}
	}
	// Drop the endpoint host routes installed by Up.
	for _, ip := range ips {
		if ip.To4() != nil {
			_ = m.run(ctx, false, "ip", "route", "del", ip.String()+"/32")
		} else {
			_ = m.run(ctx, false, "ip", "-6", "route", "del", ip.String()+"/128")
		}
	}
}

func defaultRouteVia(out, iface string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "default") && strings.Contains(line, "dev "+iface) {
			return true
		}
	}
	return false
}

func parseViaDev(out string) (gw, dev string, ok bool) {
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			gw = fields[i+1]
		}
		if f == "dev" && i+1 < len(fields) {
			dev = fields[i+1]
		}
	}
	return gw, dev, gw != "" && dev != ""
}

// DownAll tears down every interface in reverse order. A failure on one
// interface does not prevent the remaining ones from being removed; the first
// error is returned so the caller can report it. Empty names are ignored.
func (m *Manager) DownAll(ctx context.Context, ifaces []string, dry bool) error {
	var firstErr error
	for i := len(ifaces) - 1; i >= 0; i-- {
		if ifaces[i] == "" {
			continue
		}
		if err := m.Down(ctx, ifaces[i], dry); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
