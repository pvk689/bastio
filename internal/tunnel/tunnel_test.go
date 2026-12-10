package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestRender(t *testing.T) {
	cfg := Config{
		Interface: "wg0", PrivateKey: testPriv, Address: "10.42.0.2/32", ServerKey: testPub,
		Endpoint: "bastio.example.com:51820", AllowedIPs: []string{"10.10.0.0/16"},
		DNS: "10.42.0.1", MTU: 1420, Keepalive: 25,
	}
	got := Render(cfg)
	for _, want := range []string{
		"[Interface]", "PrivateKey = " + testPriv, "Address = 10.42.0.2/32", "DNS = 10.42.0.1",
		"MTU = 1420", "[Peer]", "PublicKey = " + testPub, "Endpoint = bastio.example.com:51820",
		"AllowedIPs = 10.10.0.0/16", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Render missing %q:\n%s", want, got)
		}
	}
}

// TestDeviceConfig checks the Linux kernel path builds the WireGuard device
// configuration directly, without a `wg setconf` file (which rejects wg-quick
// keys and is AppArmor-restricted to /etc/wireguard).
func TestDeviceConfig(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		PrivateKey: priv.String(), Address: "10.42.0.2/32",
		ServerKey: server.PublicKey().String(), Endpoint: "203.0.113.1:51820",
		AllowedIPs: []string{"10.10.0.0/16", "fd00:7670:6e00::/64"},
		DNS:        "10.42.0.1", MTU: 1420, Keepalive: 25,
	}
	got, err := deviceConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got.PrivateKey == nil || got.PrivateKey.String() != priv.String() {
		t.Errorf("private key lost: %+v", got.PrivateKey)
	}
	if len(got.Peers) != 1 {
		t.Fatalf("got %d peers, want 1", len(got.Peers))
	}
	peer := got.Peers[0]
	if peer.PublicKey != server.PublicKey() {
		t.Error("server public key mismatch")
	}
	if peer.Endpoint == nil || peer.Endpoint.String() != "203.0.113.1:51820" {
		t.Errorf("endpoint mismatch: %v", peer.Endpoint)
	}
	if len(peer.AllowedIPs) != 2 || peer.AllowedIPs[0].String() != "10.10.0.0/16" ||
		peer.AllowedIPs[1].String() != "fd00:7670:6e00::/64" {
		t.Errorf("allowed IPs mismatch: %v", peer.AllowedIPs)
	}
	if peer.PersistentKeepaliveInterval == nil || *peer.PersistentKeepaliveInterval != 25*time.Second {
		t.Errorf("keepalive mismatch: %v", peer.PersistentKeepaliveInterval)
	}
}

// TestRenderMultipleProfiles checks that each profile gets its own address,
// peer key and allowed destinations, with no leakage between configs.
func TestRenderMultipleProfiles(t *testing.T) {
	profiles := []Config{
		{
			Interface: "wg0", PrivateKey: "shared-private", Address: "10.43.0.4/32",
			AddressIPv6: "fd00:7670:6e00::4/128", ServerKey: "pub0",
			Endpoint: "gw0.example:51820", AllowedIPs: []string{"10.10.0.0/16"},
			DNS: "10.43.0.1", MTU: 1420, Keepalive: 25,
		},
		{
			Interface: "wg1", PrivateKey: "shared-private", Address: "10.43.1.5/32",
			AddressIPv6: "fd00:7670:6e00::105/128", ServerKey: "pub1",
			Endpoint: "gw1.example:51820", AllowedIPs: []string{"10.20.0.0/16", "10.30.0.0/16"},
			DNS: "10.43.1.1", MTU: 1380, Keepalive: 25,
		},
	}
	rendered := make([]string, len(profiles))
	for i, cfg := range profiles {
		rendered[i] = Render(cfg)
	}
	for i, cfg := range profiles {
		for _, want := range []string{
			"PrivateKey = shared-private", "Address = " + cfg.Address + ", " + cfg.AddressIPv6,
			"PublicKey = " + cfg.ServerKey, "Endpoint = " + cfg.Endpoint,
			"AllowedIPs = " + strings.Join(cfg.AllowedIPs, ", "),
			"DNS = " + cfg.DNS, "MTU = " + fmt.Sprint(cfg.MTU),
		} {
			if !strings.Contains(rendered[i], want) {
				t.Errorf("profile %d render missing %q:\n%s", i, want, rendered[i])
			}
		}
	}
	if strings.Contains(rendered[0], "10.20.0.0/16") || strings.Contains(rendered[0], "pub1") {
		t.Errorf("profile 0 leaked profile 1 settings:\n%s", rendered[0])
	}
	if strings.Contains(rendered[1], "10.10.0.0/16") || strings.Contains(rendered[1], "pub0") {
		t.Errorf("profile 1 leaked profile 0 settings:\n%s", rendered[1])
	}
}

// TestDownAllRemovesEveryInterface verifies that all profile interfaces are
// removed, in reverse order, even when a teardown command fails.
func TestDownAllRemovesEveryInterface(t *testing.T) {
	ifaces := []string{"wg0", "wg1", "wg2"}
	var buf bytes.Buffer
	mgr := &Manager{Out: &buf}
	if err := mgr.DownAll(context.Background(), ifaces, true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, iface := range ifaces {
		if !strings.Contains(out, iface) {
			t.Errorf("DownAll output missing %q:\n%s", iface, out)
		}
	}
	if runtime.GOOS == "linux" {
		pos := func(iface string) int { return strings.Index(out, "ip link del "+iface) }
		if pos("wg2") < 0 || pos("wg1") < 0 || pos("wg0") < 0 {
			t.Fatalf("DownAll did not remove every interface:\n%s", out)
		}
		if !(pos("wg2") < pos("wg1") && pos("wg1") < pos("wg0")) {
			t.Errorf("DownAll did not tear down in reverse order:\n%s", out)
		}
	}
	buf.Reset()
	if err := mgr.DownAll(context.Background(), nil, true); err != nil {
		t.Errorf("DownAll(nil) = %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("DownAll(nil) printed %q", buf.String())
	}
}

func TestCIDRToNetworkMask(t *testing.T) {
	for _, tc := range []struct {
		cidr, network, mask string
	}{
		{"10.10.0.0/16", "10.10.0.0", "255.255.0.0"},
		{"10.42.0.7/32", "10.42.0.7", "255.255.255.255"},
		{"192.0.2.9/24", "192.0.2.0", "255.255.255.0"},
		{"0.0.0.0/0", "0.0.0.0", "0.0.0.0"},
	} {
		network, mask, err := cidrToNetworkMask(tc.cidr)
		if err != nil {
			t.Errorf("cidrToNetworkMask(%q): %v", tc.cidr, err)
			continue
		}
		if network != tc.network || mask != tc.mask {
			t.Errorf("cidrToNetworkMask(%q) = %q, %q; want %q, %q", tc.cidr, network, mask, tc.network, tc.mask)
		}
	}
	if _, _, err := cidrToNetworkMask("not-a-cidr"); err == nil {
		t.Error("cidrToNetworkMask accepted an invalid CIDR")
	}
	network, mask, err := cidrToNetworkMask("2001:db8::/32")
	if err != nil || network != "2001:db8::" || mask != "ffff:ffff::" {
		t.Errorf("cidrToNetworkMask(IPv6) = %q, %q, %v", network, mask, err)
	}
}

// TestUpDryRunPortable only asserts behaviour shared by every OS backend.
func TestUpDryRunPortable(t *testing.T) {
	cfg := Config{
		Interface: "wg0", PrivateKey: testPriv, Address: "10.42.0.2/32", ServerKey: testPub,
		AllowedIPs: []string{"10.10.0.0/16"}, DNS: "10.42.0.1", MTU: 1420,
	}
	var buf bytes.Buffer
	mgr := &Manager{Out: &buf}
	if err := mgr.Up(context.Background(), cfg, "C:\\bastio\\wg.conf", true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "wg setconf wg0 C:\\bastio\\wg.conf") {
		t.Errorf("dry run missing shared wg setconf command:\n%s", out)
	}
	if strings.Contains(out, testPriv) {
		t.Errorf("dry run printed the private key:\n%s", out)
	}
	if !strings.Contains(Render(cfg), "PrivateKey = "+testPriv) {
		t.Error("Render does not contain the private key")
	}
	if err := mgr.Up(context.Background(), Config{}, "wg.conf", true); err == nil {
		t.Error("Up with an empty interface succeeded")
	}
}

// TestWindowsHelpersDryRun calls the Windows helpers directly so it can run
// on any host OS.
func TestWindowsHelpersDryRun(t *testing.T) {
	cfg := Config{
		Interface: "wg0", Address: "10.42.0.2/32", DNS: "10.42.0.1", MTU: 1420,
		AllowedIPs: []string{"10.10.0.0/16", "2001:db8::/32"},
	}
	var buf bytes.Buffer
	mgr := &Manager{Out: &buf}
	if err := mgr.upWindows(context.Background(), cfg, "C:\\bastio\\wg.conf", true); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"wireguard-go wg0",
		"wg setconf wg0 C:\\bastio\\wg.conf",
		"netsh interface ipv4 set address name=wg0 static 10.42.0.2 255.255.255.255",
		"netsh interface ipv4 set subinterface wg0 mtu=1420 store=persistent",
		"netsh interface ipv4 add route prefix=10.10.0.0/16 interface=wg0 nexthop=0.0.0.0 metric=5 store=active",
		"netsh interface ipv6 add route prefix=2001:db8::/32 interface=wg0 metric=5 store=active",
		"netsh interface ipv4 set dnsservers name=wg0 static 10.42.0.1 primary",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("windows dry run missing %q:\n%s", want, buf.String())
		}
	}
	buf.Reset()
	if err := mgr.downWindows(context.Background(), "wg0", Restore{UpInfo: UpInfo{EndpointIPs: []string{"203.0.113.7"}}}, true); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"route delete 203.0.113.7",
		"netsh interface set interface wg0 admin=disable",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("windows down dry run missing %q:\n%s", want, buf.String())
		}
	}
}

func TestUpDryRunPrintsCommands(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("asserts the Linux networking commands")
	}
	var buf bytes.Buffer
	mgr := &Manager{Out: &buf}
	cfg := Config{
		Interface: "wg0", PrivateKey: testPriv, Address: "10.42.0.2/32", ServerKey: testPub,
		AllowedIPs: []string{"10.10.0.0/16"}, DNS: "10.42.0.1", MTU: 1420,
	}
	if err := mgr.Up(context.Background(), cfg, "/tmp/bastio.conf", true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"ip link add wg0 type wireguard", "wg setconf wg0 /tmp/bastio.conf", "ip route add 10.10.0.0/16 dev wg0"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "default") {
		t.Errorf("split-tunnel dry run installed a default route:\n%s", out)
	}
}

func TestDefaultCIDRs(t *testing.T) {
	for _, tc := range []struct {
		allowed []string
		wantV4  bool
		wantV6  bool
	}{
		{[]string{"10.10.0.0/16"}, false, false},
		{[]string{"0.0.0.0/0"}, true, false},
		{[]string{"::/0"}, false, true},
		{[]string{"0.0.0.0/0", "::/0"}, true, true},
		{[]string{"0.0.0.0/8"}, false, false},
	} {
		v4, v6 := defaultCIDRs(tc.allowed)
		if v4 != tc.wantV4 || v6 != tc.wantV6 {
			t.Errorf("defaultCIDRs(%v) = %v, %v; want %v, %v", tc.allowed, v4, v6, tc.wantV4, tc.wantV6)
		}
	}
}

// An IPv6 endpoint must get its host route via the IPv6 default gateway. Using
// the IPv4 nexthop with `ip -6 route add` fails with "Nexthop has invalid
// gateway", so a full tunnel with an AAAA endpoint could never connect.
func TestPreserveEndpointLinuxUsesIPv6Gateway(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("asserts the Linux route commands")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ip.log")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$FAKE_IP_LOG\"\n" +
		"case \"$*\" in\n" +
		"  \"-6 route show default\") echo 'default via 2001:db8::1 dev eth0' ;;\n" +
		"  \"route show default\") echo 'default via 192.168.1.1 dev eth0' ;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_IP_LOG", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var out bytes.Buffer
	mgr := &Manager{Out: &out}
	cfg := Config{Interface: "wg0", Endpoint: "[2001:db8::5]:51820"}
	if err := mgr.preserveEndpointLinux(context.Background(), cfg, false, false, true); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "-6 route add 2001:db8::5/128 via 2001:db8::1 dev eth0"
	if !strings.Contains(string(logged), want) {
		t.Fatalf("IPv6 host route missing or wrong nexthop:\n%s", logged)
	}
	if strings.Contains(string(logged), "via 192.168.1.1 dev eth0\n-6 route") {
		t.Fatalf("IPv4 gateway leaked into the IPv6 route:\n%s", logged)
	}
}

// TestFullTunnelDryRunInstallsDefaultRoutes verifies that a full tunnel
// installs a host route to the endpoint before replacing the defaults.
func TestFullTunnelDryRunInstallsDefaultRoutes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("asserts the Linux route commands")
	}
	var buf bytes.Buffer
	mgr := &Manager{Out: &buf}
	cfg := Config{
		Interface: "wg0", PrivateKey: testPriv, Address: "10.42.0.2/32", ServerKey: testPub,
		Endpoint: "127.0.0.1:51820", AllowedIPs: []string{"0.0.0.0/0", "::/0"}, MTU: 1420,
	}
	if err := mgr.Up(context.Background(), cfg, "/tmp/bastio.conf", true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"# full tunnel: 0.0.0.0/0 and ::/0 become default routes via wg0",
		"# default route before full tunnel:",
		"ip route add 127.0.0.1/32 via",
		"ip route replace default dev wg0",
		"ip -6 route replace default dev wg0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("full-tunnel dry run missing %q:\n%s", want, out)
		}
	}
	hostRoute := strings.Index(out, "127.0.0.1/32")
	defaultRoute := strings.Index(out, "ip route replace default")
	if hostRoute < 0 || defaultRoute < 0 || hostRoute > defaultRoute {
		t.Errorf("endpoint host route must precede the default route replacement:\n%s", out)
	}
	for _, cidr := range cfg.AllowedIPs {
		if strings.Contains(out, "ip route add "+cidr+" dev") {
			t.Errorf("default CIDR %q must not be added as a normal route:\n%s", cidr, out)
		}
	}
}

func TestDefaultRouteVia(t *testing.T) {
	for _, tc := range []struct {
		name, out, iface string
		want             bool
	}{
		{"full tunnel owned by wg", "default dev wgbastio0 scope link\n", "wgbastio0", true},
		{"original route intact", "default via 10.0.0.1 dev eth0\n", "wgbastio0", false},
		{"another tunnel owns it", "default dev wg1 scope link\n", "wgbastio0", false},
		{"no default route", "", "wgbastio0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultRouteVia(tc.out, tc.iface); got != tc.want {
				t.Fatalf("defaultRouteVia = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseViaDev(t *testing.T) {
	gw, dev, ok := parseViaDev("203.0.113.10 via 10.0.0.1 dev eth0 src 10.0.0.250 uid 1000\n")
	if !ok || gw != "10.0.0.1" || dev != "eth0" {
		t.Fatalf("parseViaDev = (%q, %q, %v)", gw, dev, ok)
	}
	if _, _, ok := parseViaDev("203.0.113.10 dev wgbastio0 src 10.43.0.2\n"); ok {
		t.Fatal("a host route without via must not be treated as the original gateway")
	}
}

// Valid WireGuard keys for tests that pass tunnel.Validate.
var (
	testPriv = mustKey(false)
	testPub  = mustKey(true)
)

func mustKey(public bool) string {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		panic(err)
	}
	if public {
		return k.PublicKey().String()
	}
	return k.String()
}

// setconf writes a temporary file with the private key for wg. It must be
// created with a random O_EXCL name (a pre-created symlink cannot redirect it),
// handed to AdoptFile before wg reads it, and removed afterwards.
func TestSetconfAdoptsAndRemovesTemporaryFile(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "wg"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfg := Config{Interface: "wg0", PrivateKey: testPriv, ServerKey: testPub,
		Endpoint: "203.0.113.7:51820", AllowedIPs: []string{"10.10.0.0/16"}, MTU: 1420}
	path := filepath.Join(dir, "wg.conf")
	var adopted string
	m := &Manager{AdoptFile: func(p string) error {
		adopted = p
		if _, err := os.Stat(p); err != nil {
			return err
		}
		return nil
	}}
	if err := m.setconf(context.Background(), cfg, path, false); err != nil {
		t.Fatal(err)
	}
	if adopted == "" {
		t.Fatal("setconf did not call AdoptFile")
	}
	if filepath.Dir(adopted) != dir {
		t.Errorf("temporary setconf file %q is outside %q", adopted, dir)
	}
	if _, err := os.Stat(adopted); !os.IsNotExist(err) {
		t.Errorf("temporary setconf file was not removed: %v", err)
	}
}
