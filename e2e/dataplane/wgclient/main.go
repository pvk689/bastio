//go:build linux

// Command wgclient is a test-only helper that brings up a Linux WireGuard
// interface from the configuration returned by the Bastio API. It uses the same
// netlink/wgctrl libraries as the production peer manager, but takes values
// from flags instead of a wg-quick file: the `wg setconf` CLI cannot open key
// files in some sandboxes, while Go can.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	if len(os.Args) < 2 {
		fatal(fmt.Errorf("usage: wgclient up|status|down [flags]"))
	}
	var err error
	switch os.Args[1] {
	case "up":
		err = up(os.Args[2:])
	case "status":
		err = status(os.Args[2:])
	case "down":
		err = down(os.Args[2:])
	case "setkey":
		err = setkey(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "wgclient:", err)
	os.Exit(1)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func ensureLink(iface string, mtu int) (netlink.Link, error) {
	link, err := netlink.LinkByName(iface)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		link = &netlink.GenericLink{
			LinkAttrs: netlink.LinkAttrs{Name: iface, MTU: mtu},
			LinkType:  "wireguard",
		}
		if err := netlink.LinkAdd(link); err != nil {
			return nil, fmt.Errorf("create %s: %w", iface, err)
		}
		link, err = netlink.LinkByName(iface)
	}
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", iface, err)
	}
	return link, nil
}

func up(args []string) error {
	fs := newFlags("up")
	iface := fs.String("iface", "wg0", "interface name")
	address := fs.String("address", "", "tunnel address as CIDR, e.g. 10.42.0.2/32")
	address6 := fs.String("address6", "", "tunnel IPv6 address as CIDR, e.g. fd00:7670:6e00::a2a:2/128")
	privateKey := fs.String("private-key", "", "client private key (base64)")
	serverKey := fs.String("server-key", "", "server public key (base64)")
	endpoint := fs.String("endpoint", "", "server UDP endpoint host:port")
	allowed := fs.String("allowed", "", "comma-separated allowed CIDRs")
	mtu := fs.Int("mtu", 1420, "interface MTU")
	keepalive := fs.Int("keepalive", 25, "persistent keepalive in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"address": *address, "private-key": *privateKey,
		"server-key": *serverKey, "endpoint": *endpoint, "allowed": *allowed,
	} {
		if value == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}

	link, err := ensureLink(*iface, *mtu)
	if err != nil {
		return err
	}
	addr, err := netlink.ParseAddr(*address)
	if err != nil {
		return fmt.Errorf("parse address: %w", err)
	}
	existing, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	found := false
	for _, a := range existing {
		if a.Equal(*addr) {
			found = true
		}
	}
	if !found {
		if err := netlink.AddrAdd(link, addr); err != nil {
			return fmt.Errorf("assign address: %w", err)
		}
	}
	if *address6 != "" {
		addr6, err := netlink.ParseAddr(*address6)
		if err != nil {
			return fmt.Errorf("parse IPv6 address: %w", err)
		}
		existing6, err := netlink.AddrList(link, netlink.FAMILY_V6)
		if err != nil {
			return err
		}
		found6 := false
		for _, a := range existing6 {
			if a.Equal(*addr6) {
				found6 = true
			}
		}
		if !found6 {
			if err := netlink.AddrAdd(link, addr6); err != nil {
				return fmt.Errorf("assign IPv6 address: %w", err)
			}
		}
	}
	if err := netlink.LinkSetMTU(link, *mtu); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}

	var allowedNets []net.IPNet
	for _, cidr := range strings.Split(*allowed, ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("parse allowed CIDR %q: %w", cidr, err)
		}
		allowedNets = append(allowedNets, *n)
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index, Dst: n, Scope: netlink.SCOPE_LINK,
		}); err != nil && !errors.Is(err, os.ErrExist) {
			// EEXIST on repeated up is fine; everything else is not.
			if !strings.Contains(err.Error(), "file exists") {
				return fmt.Errorf("add route %s: %w", cidr, err)
			}
		}
	}

	priv, err := wgtypes.ParseKey(*privateKey)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	server, err := wgtypes.ParseKey(*serverKey)
	if err != nil {
		return fmt.Errorf("parse server key: %w", err)
	}
	udpEndpoint, err := net.ResolveUDPAddr("udp", *endpoint)
	if err != nil {
		return fmt.Errorf("parse endpoint: %w", err)
	}
	keepaliveDuration := time.Duration(*keepalive) * time.Second
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	cfg := wgtypes.Config{
		PrivateKey: &priv,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   server,
			Endpoint:                    udpEndpoint,
			AllowedIPs:                  allowedNets,
			PersistentKeepaliveInterval: &keepaliveDuration,
		}},
	}
	if err := wc.ConfigureDevice(*iface, cfg); err != nil {
		return fmt.Errorf("configure wireguard: %w", err)
	}
	out, err := json.Marshal(map[string]any{
		"interface": *iface, "address": *address,
		"allowed_ips": allowedNets, "endpoint": *endpoint,
	})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

type peerStatus struct {
	PublicKey            string `json:"public_key"`
	Endpoint             string `json:"endpoint"`
	LastHandshakeSeconds int    `json:"last_handshake_seconds"`
	TransferRx           int64  `json:"rx_bytes"`
	TransferTx           int64  `json:"tx_bytes"`
}

func status(args []string) error {
	fs := newFlags("status")
	iface := fs.String("iface", "wg0", "interface name")
	wait := fs.Int("wait", 0, "wait up to N seconds for a recent handshake (0 = no wait)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()

	deadline := time.Now().Add(time.Duration(*wait) * time.Second)
	for {
		dev, err := wc.Device(*iface)
		if err != nil {
			return err
		}
		peers := make([]peerStatus, 0, len(dev.Peers))
		handshaken := false
		for _, p := range dev.Peers {
			age := 1 << 30
			if !p.LastHandshakeTime.IsZero() {
				age = int(time.Since(p.LastHandshakeTime).Seconds())
				if age < 10 {
					handshaken = true
				}
			}
			endpoint := ""
			if p.Endpoint != nil {
				endpoint = p.Endpoint.String()
			}
			peers = append(peers, peerStatus{
				PublicKey: p.PublicKey.String(), Endpoint: endpoint,
				LastHandshakeSeconds: age,
				TransferRx:           p.ReceiveBytes, TransferTx: p.TransmitBytes,
			})
		}
		if *wait == 0 || handshaken || time.Now().After(deadline) {
			out, err := json.Marshal(map[string]any{
				"interface": *iface, "listen_port": dev.ListenPort, "peers": peers,
			})
			if err != nil {
				return err
			}
			fmt.Println(string(out))
			if *wait > 0 && !handshaken {
				return fmt.Errorf("no recent handshake after %ds", *wait)
			}
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// setkey seeds a pre-created interface with the same private key bastiod will
// read from its key file, so its manager does not replace it with a new key.
func setkey(args []string) error {
	fs := newFlags("setkey")
	iface := fs.String("iface", "wg0", "interface name")
	privateKey := fs.String("private-key", "", "private key (base64)")
	listenPort := fs.Int("listen-port", 0, "UDP listen port (0 keeps current)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *privateKey == "" {
		return fmt.Errorf("--private-key is required")
	}
	key, err := wgtypes.ParseKey(*privateKey)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	wc, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wc.Close()
	cfg := wgtypes.Config{PrivateKey: &key}
	if *listenPort > 0 {
		cfg.ListenPort = listenPort
	}
	if err := wc.ConfigureDevice(*iface, cfg); err != nil {
		return fmt.Errorf("configure wireguard: %w", err)
	}
	out, err := json.Marshal(map[string]any{
		"interface": *iface, "public_key": key.PublicKey().String(), "listen_port": *listenPort,
	})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func down(args []string) error {
	fs := newFlags("down")
	iface := fs.String("iface", "wg0", "interface name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	link, err := netlink.LinkByName(*iface)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return netlink.LinkDel(link)
}
