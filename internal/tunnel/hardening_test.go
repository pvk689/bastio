package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func validCfg() Config {
	return Config{
		Interface: "wg0", PrivateKey: testPriv, Address: "10.42.0.4/32", ServerKey: testPub,
		Endpoint: "bastio.example.com:51820", AllowedIPs: []string{"10.0.0.0/8"}, DNS: "10.0.0.53", MTU: 1420,
	}
}

// fakeIP installs a fake `ip` (and `wg`) that logs its arguments. `ip route
// get` rejects hostnames exactly like iproute2.
func fakeIP(t *testing.T, defaultV4, defaultV6 string, failLinkAdd bool) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("uses the Linux restore path")
	}
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("PATH", bin)
	t.Setenv("FAKE_LOG", log)
	script := "#!/bin/sh\necho \"ip $*\" >> \"$FAKE_LOG\"\ncase \"$*\" in\n" +
		"  \"route show default\") echo \"" + defaultV4 + "\" ;;\n" +
		"  \"-6 route show default\") echo \"" + defaultV6 + "\" ;;\n" +
		"  \"route get \"*) case \"$3\" in *[a-z]*) echo \"Error: any valid prefix is expected rather than \\\"$3\\\".\" >&2; exit 1;; *) echo \"$3 via 192.168.1.1 dev eth0\";; esac ;;\n" +
		"  \"-6 route get \"*) echo \"$4 via fe80::1 dev eth0\" ;;\n"
	if failLinkAdd {
		script += "  \"link add \"*) echo \"RTNETLINK answers: File exists\" >&2; exit 2 ;;\n"
	}
	script += "esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "ip"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "wg"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	return log
}

func logOf(t *testing.T, p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

// the default route must be restored when the endpoint is a hostname.
func TestRestoreDefaultWithHostnameEndpoint(t *testing.T) {
	old := resolveHost
	resolveHost = func(_ context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}, nil
	}
	defer func() { resolveHost = old }()

	for _, tc := range []struct {
		name string
		r    Restore
		want []string
	}{
		{"hostname resolved at teardown", Restore{Endpoint: "bastio.example.com:51820"},
			[]string{"route get 203.0.113.7", "route replace default via 192.168.1.1 dev eth0", "route del 203.0.113.7/32"}},
		{"saved gateway and IPs (no DNS needed)", Restore{Endpoint: "bastio.example.com:51820",
			UpInfo: UpInfo{EndpointIPs: []string{"198.51.100.9"}, Gateway4: "10.9.0.1", Dev4: "ens3"}},
			[]string{"route replace default via 10.9.0.1 dev ens3", "route del 198.51.100.9/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := fakeIP(t, "default dev wg0 scope link", "", false)
			m := &Manager{}
			if err := m.DownRestore(context.Background(), "wg0", tc.r, false); err != nil {
				t.Fatal(err)
			}
			got := logOf(t, log)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
			if strings.Index(got, "route replace default via") > strings.Index(got, "link del wg0") {
				t.Errorf("default route must be restored before the interface is deleted:\n%s", got)
			}
		})
	}
}

// the IPv6 default is restored (not just dropped) when it was saved.
func TestRestoreDefaultIPv6(t *testing.T) {
	log := fakeIP(t, "default dev wg0 scope link", "default dev wg0 metric 1024", false)
	m := &Manager{}
	r := Restore{UpInfo: UpInfo{EndpointIPs: []string{"2001:db8::5"}, Gateway4: "10.9.0.1", Dev4: "ens3", Gateway6: "fe80::1", Dev6: "ens3"}}
	if err := m.DownRestore(context.Background(), "wg0", r, false); err != nil {
		t.Fatal(err)
	}
	got := logOf(t, log)
	for _, w := range []string{"-6 route replace default via fe80::1 dev ens3", "-6 route del 2001:db8::5/128"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}

// a failing `ip link add` aborts Up and is reported as "not created", so
// the caller never configures or deletes a pre-existing device.
func TestUpFailsWhenInterfaceExists(t *testing.T) {
	log := fakeIP(t, "", "", true)
	m := &Manager{Configure: nil}
	cfg := validCfg()
	cfg.Interface = "eth0"
	err := m.Up(context.Background(), cfg, filepath.Join(t.TempDir(), "wg.conf"), false)
	if !errors.Is(err, ErrNotCreated) {
		t.Fatalf("err = %v, want ErrNotCreated", err)
	}
	if !strings.Contains(err.Error(), "eth0") || !strings.Contains(err.Error(), "sudo ip link del eth0") {
		t.Errorf("error does not name the interface and how to remove a stale one: %v", err)
	}
	if got := logOf(t, log); strings.Contains(got, "addr add") || strings.Contains(got, "link del") {
		t.Errorf("Up kept configuring or deleting a device it did not create:\n%s", got)
	}
}

// Regression:: a failure after `ip link add` must remove the interface this
// call created. Otherwise it stays on the host and every later connect fails
// at `ip link add` with "File exists" (seen on WSL), hiding the real cause.
func TestUpRemovesInterfaceWhenConfigureFails(t *testing.T) {
	log := fakeIP(t, "", "", false)
	boom := errors.New("netlink configure failed")
	var out bytes.Buffer
	m := &Manager{Out: &out, Configure: func(iface string, _ wgtypes.Config) error {
		if iface != "wg0" {
			t.Errorf("configured %q, want wg0", iface)
		}
		return boom
	}}
	cfg := validCfg()
	cfg.Endpoint = "203.0.113.7:51820" // no DNS lookup in the sandbox
	err := m.Up(context.Background(), cfg, filepath.Join(t.TempDir(), "wg.conf"), false)
	if err == nil {
		t.Fatal("Up succeeded, want the configure error")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the original configure error", err)
	}
	if want := "client: configure wg0: " + boom.Error(); err.Error() != want {
		t.Errorf("error text changed:\n got %q\nwant %q", err, want)
	}
	if !InterfaceRemoved(err) {
		t.Error("InterfaceRemoved(err) = false after the created interface was removed")
	}
	got := logOf(t, log)
	if n := strings.Count(got, "ip link del wg0"); n != 1 {
		t.Errorf("ip link del wg0 ran %d times, want exactly once:\n%s", n, got)
	}
	if add, del := strings.Index(got, "ip link add wg0"), strings.Index(got, "ip link del wg0"); add < 0 || del < add {
		t.Errorf("cleanup must follow the successful add:\n%s", got)
	}
	if strings.Contains(got, "addr add") {
		t.Errorf("Up kept configuring a device after configureDevice failed:\n%s", got)
	}
}

// The cleanup only prints its commands in dry-run mode and never runs them.
func TestUpCleanupDryRunOnlyPrintsCommands(t *testing.T) {
	log := fakeIP(t, "", "", false)
	var out bytes.Buffer
	m := &Manager{Out: &out}
	cfg := validCfg()
	if err := m.removeCreatedLinux(context.Background(), cfg, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "+ ip link del wg0") {
		t.Errorf("dry-run cleanup missing the delete command:\n%s", out.String())
	}
	if got := logOf(t, log); got != "" {
		t.Errorf("dry-run cleanup executed commands:\n%s", got)
	}

	// A successful dry run must not print a cleanup delete at all.
	out.Reset()
	if err := m.Up(context.Background(), cfg, "/tmp/bastio.conf", true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "link del wg0") {
		t.Errorf("successful dry run removed the interface:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "+ ip link add wg0 type wireguard") {
		t.Errorf("dry run missing the add command:\n%s", out.String())
	}
	if got := logOf(t, log); got != "" {
		t.Errorf("dry-run Up executed commands:\n%s", got)
	}
}

// server-provided values are validated before use.
func TestConfigRejectsInjectedFields(t *testing.T) {
	if err := Validate(validCfg()); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := map[string]func(*Config){
		"dns newline (PostUp injection)": func(c *Config) { c.DNS = "10.0.0.53\nPostUp = sh -c 'id'" },
		"dns hostname":                   func(c *Config) { c.DNS = "evil.example" },
		"interface eth0;x":               func(c *Config) { c.Interface = "eth0;x" },
		"interface option-like":          func(c *Config) { c.Interface = "-f" },
		"interface too long":             func(c *Config) { c.Interface = "abcdefghijklmnop" },
		"interface empty":                func(c *Config) { c.Interface = "" },
		"address garbage":                func(c *Config) { c.Address = "10.0.0.1\nPostUp=x" },
		"allowed ip garbage":             func(c *Config) { c.AllowedIPs = []string{"10.0.0.0/8, 0.0.0.0/0"} },
		"endpoint newline":               func(c *Config) { c.Endpoint = "h:1\nPostUp=x" },
		"endpoint no port":               func(c *Config) { c.Endpoint = "bastio.example.com" },
		"endpoint port 0":                func(c *Config) { c.Endpoint = "bastio.example.com:0" },
		"mtu too small":                  func(c *Config) { c.MTU = 100 },
		"mtu too big":                    func(c *Config) { c.MTU = 70000 },
		"server key":                     func(c *Config) { c.ServerKey = "pub" },
	}
	for name, mut := range bad {
		c := validCfg()
		mut(&c)
		if err := Validate(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Up refuses before running any command.
	c := validCfg()
	c.DNS = "10.0.0.53\nPostUp = id"
	var buf bytes.Buffer
	if err := (&Manager{Out: &buf}).Up(context.Background(), c, "wg.conf", true); err == nil || buf.Len() != 0 {
		t.Errorf("Up accepted injected DNS (err=%v out=%q)", err, buf.String())
	}
}

// macOS/Windows: wg setconf must get a wg-format file (no wg-quick keys).
func TestRenderWGHasNoQuickKeys(t *testing.T) {
	out := RenderWG(validCfg())
	for _, bad := range []string{"Address", "DNS", "MTU", "PostUp"} {
		if strings.Contains(out, bad) {
			t.Errorf("RenderWG contains %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{"PrivateKey = " + testPriv, "PublicKey = " + testPub, "Endpoint = bastio.example.com:51820", "AllowedIPs = 10.0.0.0/8"} {
		if !strings.Contains(out, want) {
			t.Errorf("RenderWG missing %q:\n%s", want, out)
		}
	}
}

// a full tunnel makes the tunnel resolver the default DNS route.
func TestLinuxFullTunnelDNSDefaultRoute(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux backend")
	}
	var buf bytes.Buffer
	cfg := validCfg()
	cfg.Endpoint = "127.0.0.1:51820"
	cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	cfg.DNS = "10.0.0.53, 10.0.0.54"
	fakeResolved(t, "net:[1]", "net:[1]")
	if err := (&Manager{Out: &buf}).Up(context.Background(), cfg, "/tmp/x.conf", true); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"resolvectl dns wg0 10.0.0.53 10.0.0.54", "resolvectl domain wg0 ~.", "resolvectl default-route wg0 yes"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("missing %q:\n%s", w, buf.String())
		}
	}
}

// Windows full tunnel must also capture IPv6, otherwise it leaks.
func TestWindowsFullTunnelRoutesIPv6(t *testing.T) {
	for _, allowed := range [][]string{{"0.0.0.0/0"}, {"0.0.0.0/0", "::/0"}} {
		var buf bytes.Buffer
		cfg := validCfg()
		cfg.Endpoint = "127.0.0.1:51820"
		cfg.AllowedIPs = allowed
		if err := (&Manager{Out: &buf}).upWindows(context.Background(), cfg, `C:\bastio\wg.conf`, true); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		for _, w := range []string{
			"netsh interface ipv4 add route prefix=0.0.0.0/0 interface=wg0 nexthop=0.0.0.0 metric=1 store=active",
			"netsh interface ipv6 add route prefix=::/0 interface=wg0 metric=1 store=active",
			"route add 127.0.0.1 mask 255.255.255.255",
		} {
			if !strings.Contains(out, w) {
				t.Errorf("allowed=%v missing %q:\n%s", allowed, w, out)
			}
		}
		if strings.Index(out, "route add 127.0.0.1") > strings.Index(out, "add route prefix=0.0.0.0/0") {
			t.Errorf("endpoint host route must precede the default route:\n%s", out)
		}
	}
}

func TestWindowsDefaultGateway(t *testing.T) {
	out := `
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.254   192.168.1.10     50
          0.0.0.0          0.0.0.0         10.0.0.1       10.0.0.5     25
          0.0.0.0          0.0.0.0         On-link        10.0.0.5     5
`
	if got := windowsDefaultGateway(out); got != "10.0.0.1" {
		t.Errorf("gateway = %q, want 10.0.0.1", got)
	}
	if windowsDefaultGateway("nothing") != "" {
		t.Error("expected empty gateway")
	}
}

func TestDarwinHelpers(t *testing.T) {
	hw := "Hardware Port: Ethernet\nDevice: en5\n\nHardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa\n"
	if got := darwinServiceForDevice(hw, "en0"); got != "Wi-Fi" {
		t.Errorf("service = %q", got)
	}
	if got := darwinServiceForDevice(hw, "en9"); got != "" {
		t.Errorf("service = %q, want empty", got)
	}
	var buf bytes.Buffer
	r := Restore{UpInfo: UpInfo{EndpointIPs: []string{"203.0.113.7"}, Gateway4: "192.168.1.1", DNSService: "Wi-Fi"}}
	if err := (&Manager{Out: &buf}).downDarwin(context.Background(), "utun200", r, true); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"route -n add default 192.168.1.1", "route -n delete -host 203.0.113.7",
		"networksetup -setdnsservers Wi-Fi Empty", "rm -f /var/run/wireguard/utun200.sock",
	} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("darwin down missing %q:\n%s", w, buf.String())
		}
	}
	if strings.Contains(buf.String(), "wireguard-go -f") {
		t.Errorf("darwin down still uses the no-op 'wireguard-go -f <if> down':\n%s", buf.String())
	}
}
