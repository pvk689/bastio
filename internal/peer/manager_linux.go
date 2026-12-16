//go:build linux

// Package peer provides WireGuard peer management, IP address allocation and
// firewall enforcement for the Bastio control plane.
package peer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// defaultMTU leaves room for WireGuard, UDP, IP and TCP headers.
	defaultMTU = 1420
	// gatewayAddr is the first usable address of the tunnel subnet and is
	// reserved for the gateway itself (the IPAM allocator skips it).
	gatewayAddr = "10.42.0.1/24"
	wgLinkType  = "wireguard"
)

// wgctrlManager is the production Manager backed by wgctrl and netlink.
type wgctrlManager struct {
	iface           string
	client          wgctrlClient
	peerIDs         map[wgtypes.Key]string
	telemetryCursor int

	mu     sync.Mutex
	closed bool
}

type wgctrlClient interface {
	Device(string) (*wgtypes.Device, error)
	ConfigureDevice(string, wgtypes.Config) error
	Close() error
}

// NewWgctrlManager opens a wgctrl client and makes sure the WireGuard
// interface exists, has the gateway address, is up and uses the desired MTU.
// It never panics: any failure (including a malformed interface name or a
// missing CAP_NET_ADMIN) is reported as an error.
func NewWgctrlManager(iface string) (Manager, error) {
	if !validIfaceName(iface) {
		return nil, fmt.Errorf("peer: invalid interface name %q", iface)
	}

	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("peer: create wgctrl client: %w", err)
	}

	m := &wgctrlManager{iface: iface, client: client, peerIDs: make(map[wgtypes.Key]string)}
	if err := m.ensureInterface(); err != nil {
		_ = client.Close()
		return nil, err
	}
	return m, nil
}

// validIfaceName rejects names that cannot be used as a Linux network
// interface name. Checking this first keeps malformed input away from the
// kernel (and away from netlink) entirely.
func validIfaceName(name string) bool {
	if name == "" || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '_', r == '-', r == '.':
		default:
			return false
		}
	}
	return true
}

func (m *wgctrlManager) ensureInterface() error {
	link, err := netlink.LinkByName(m.iface)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		link = &netlink.GenericLink{
			LinkAttrs: netlink.LinkAttrs{Name: m.iface, MTU: defaultMTU},
			LinkType:  wgLinkType,
		}
		if err := netlink.LinkAdd(link); err != nil {
			return fmt.Errorf("peer: create interface %q: %w", m.iface, err)
		}
		link, err = netlink.LinkByName(m.iface)
	}
	if err != nil {
		return fmt.Errorf("peer: lookup interface %q: %w", m.iface, err)
	}

	if link.Attrs().MTU != defaultMTU {
		if err := netlink.LinkSetMTU(link, defaultMTU); err != nil {
			return fmt.Errorf("peer: set MTU on %q: %w", m.iface, err)
		}
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("peer: list addresses on %q: %w", m.iface, err)
	}
	if len(addrs) == 0 {
		gw, err := netlink.ParseAddr(gatewayAddr)
		if err != nil {
			return fmt.Errorf("peer: parse gateway address: %w", err)
		}
		if err := netlink.AddrAdd(link, gw); err != nil {
			return fmt.Errorf("peer: assign gateway address on %q: %w", m.iface, err)
		}
	}
	// The peer IPv6 addresses are derived from the IPv4 leases. Without an
	// address in that prefix the kernel has no route back to an IPv6 peer,
	// and WireGuard would drop its packets before nftables could enforce them.
	v6addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return fmt.Errorf("peer: list IPv6 addresses on %q: %w", m.iface, err)
	}
	if len(v6addrs) == 0 {
		gw6, err := netlink.ParseAddr(IPv6GatewayAddress)
		if err != nil {
			return fmt.Errorf("peer: parse IPv6 gateway address: %w", err)
		}
		if err := netlink.AddrAdd(link, gw6); err != nil {
			return fmt.Errorf("peer: assign IPv6 gateway address on %q: %w", m.iface, err)
		}
	}

	if link.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(link); err != nil {
			return fmt.Errorf("peer: bring up %q: %w", m.iface, err)
		}
	}

	dev, err := m.client.Device(m.iface)
	if err != nil {
		return fmt.Errorf("peer: inspect wireguard device %q: %w", m.iface, err)
	}
	if dev.PrivateKey == (wgtypes.Key{}) {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return fmt.Errorf("peer: generate private key: %w", err)
		}
		if err := m.client.ConfigureDevice(m.iface, wgtypes.Config{PrivateKey: &key}); err != nil {
			return fmt.Errorf("peer: configure private key on %q: %w", m.iface, err)
		}
	}
	return nil
}

// AddPeer installs (or updates) a peer. The leased tunnel address is always
// part of AllowedIPs so that return traffic is routed to the right peer; the
// caller supplied destinations are included as well.
func (m *wgctrlManager) AddPeer(ctx context.Context, p Peer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := parsePublicKey(p.PublicKey)
	if err != nil {
		return err
	}
	allowed, err := allowedIPNets(p)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("peer: manager is closed")
	}
	cfg := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey:         key,
			ReplaceAllowedIPs: true,
			AllowedIPs:        allowed,
		}},
	}
	if err := m.client.ConfigureDevice(m.iface, cfg); err != nil {
		return fmt.Errorf("peer: add peer %q: %w", p.PublicKey, err)
	}
	if p.ID == "" {
		delete(m.peerIDs, key)
	} else {
		m.peerIDs[key] = p.ID
	}
	m.telemetryCursor = 0
	return nil
}

// SyncPeers makes the interface carry exactly the given peers: missing ones
// are added, existing ones get their AllowedIPs replaced and every other peer
// is removed. Peers that stay are updated IN PLACE (no ReplacePeers): that
// would reset every established session and endpoint, cutting all connected
// users off for a handshake interval each time bastiod restarts. The interface
// private key and listen port are untouched.
func (m *wgctrlManager) SyncPeers(ctx context.Context, peers []Peer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	want := make(map[wgtypes.Key]bool, len(peers))
	nextIDs := make(map[wgtypes.Key]string, len(peers))
	cfgs := make([]wgtypes.PeerConfig, 0, len(peers))
	for _, p := range peers {
		key, err := parsePublicKey(p.PublicKey)
		if err != nil {
			return err
		}
		allowed, err := allowedIPNets(p)
		if err != nil {
			return err
		}
		want[key] = true
		if p.ID != "" {
			nextIDs[key] = p.ID
		}
		cfgs = append(cfgs, wgtypes.PeerConfig{
			PublicKey: key, ReplaceAllowedIPs: true, AllowedIPs: allowed,
		})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("peer: manager is closed")
	}
	dev, err := m.client.Device(m.iface)
	if err != nil {
		return fmt.Errorf("peer: inspect %q: %w", m.iface, err)
	}
	active := make(map[wgtypes.Key]bool, len(dev.Peers))
	for _, current := range dev.Peers {
		active[current.PublicKey] = true
	}
	for key := range want {
		if !active[key] {
			delete(nextIDs, key)
		} else if oldID := m.peerIDs[key]; oldID != "" && nextIDs[key] == "" {
			// State from an older control plane omitted peer IDs. Keep the
			// existing mapping for a key that remains desired.
			nextIDs[key] = oldID
		} else if oldID := m.peerIDs[key]; oldID != "" && oldID != nextIDs[key] {
			// Reset kernel counters before binding this key to a replacement row.
			delete(nextIDs, key)
			cfgs = append(cfgs, wgtypes.PeerConfig{PublicKey: key, Remove: true})
			for _, p := range peers {
				candidate, _ := parsePublicKey(p.PublicKey)
				if candidate == key {
					allowed, _ := allowedIPNets(p)
					cfgs = append(cfgs, wgtypes.PeerConfig{PublicKey: key, ReplaceAllowedIPs: true, AllowedIPs: allowed})
					want[key] = true
					break
				}
			}
		}
	}
	for _, existing := range dev.Peers {
		if !want[existing.PublicKey] {
			cfgs = append(cfgs, wgtypes.PeerConfig{PublicKey: existing.PublicKey, Remove: true})
		}
	}
	if len(cfgs) > 0 {
		if err := m.client.ConfigureDevice(m.iface, wgtypes.Config{Peers: cfgs}); err != nil {
			return fmt.Errorf("peer: sync peers: %w", err)
		}
	}
	m.peerIDs = nextIDs
	m.telemetryCursor = 0
	return nil
}

// RemovePeer deletes a peer from the WireGuard interface.
func (m *wgctrlManager) RemovePeer(ctx context.Context, publicKey string) error {
	return m.RemovePeerByID(ctx, publicKey, "")
}

func (m *wgctrlManager) RemovePeerByID(ctx context.Context, publicKey, peerID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("peer: manager is closed")
	}
	cfg := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{PublicKey: key, Remove: true}},
	}
	if peerID != "" && m.peerIDs[key] != peerID {
		return nil
	}
	if err := m.client.ConfigureDevice(m.iface, cfg); err != nil {
		return fmt.Errorf("peer: remove peer %q: %w", publicKey, err)
	}
	if peerID == "" || m.peerIDs[key] == peerID {
		delete(m.peerIDs, key)
		m.telemetryCursor = 0
	}
	return nil
}

// Telemetry snapshots all identified peers, rotating the first page between
// calls so a fixed server-side limit cannot starve later peers.
func (m *wgctrlManager) Telemetry(ctx context.Context, limit int) ([]Telemetry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return []Telemetry{}, nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("peer: manager is closed")
	}
	ids := make(map[wgtypes.Key]string, len(m.peerIDs))
	for k, id := range m.peerIDs {
		ids[k] = id
	}
	cursor := m.telemetryCursor
	m.mu.Unlock()
	dev, err := m.client.Device(m.iface)
	if err != nil {
		return nil, fmt.Errorf("peer: inspect telemetry on %q: %w", m.iface, err)
	}
	identifiedPeers := make([]wgtypes.Peer, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		if ids[p.PublicKey] != "" {
			identifiedPeers = append(identifiedPeers, p)
		}
	}
	if len(identifiedPeers) == 0 {
		m.mu.Lock()
		m.telemetryCursor = 0
		m.mu.Unlock()
		return []Telemetry{}, nil
	}
	start := cursor % len(identifiedPeers)
	result := telemetryPage(identifiedPeers, ids, limit, start)
	tried := len(result)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("peer: manager is closed")
	}
	filtered := result[:0]
	for _, sample := range result {
		keep := false
		for k, id := range ids {
			if id == sample.PeerID && m.peerIDs[k] == id {
				keep = true
				break
			}
		}
		if keep {
			filtered = append(filtered, sample)
		}
	}
	// Advance only across peers whose samples were returned for an attempted
	// report batch; a cancelled later batch must not skip the unvisited tail.
	m.telemetryCursor = (start + tried) % len(identifiedPeers)
	return filtered, nil
}

func telemetryForPeers(peers []wgtypes.Peer, ids map[wgtypes.Key]string, limit int) []Telemetry {
	return telemetryPage(peers, ids, limit, 0)
}

func telemetryPage(peers []wgtypes.Peer, ids map[wgtypes.Key]string, limit, start int) []Telemetry {
	if limit <= 0 {
		return []Telemetry{}
	}
	identified := make([]wgtypes.Peer, 0, len(peers))
	for _, p := range peers {
		if ids[p.PublicKey] != "" {
			identified = append(identified, p)
		}
	}
	if len(identified) == 0 {
		return []Telemetry{}
	}
	start %= len(identified)
	out := make([]Telemetry, 0, min(limit, len(identified)))
	for i := 0; i < min(limit, len(identified)); i++ {
		p := identified[(start+i)%len(identified)]
		if id := ids[p.PublicKey]; id != "" {
			out = append(out, Telemetry{PeerID: id, ReceiveBytes: p.ReceiveBytes, TransmitBytes: p.TransmitBytes, LastHandshakeTime: p.LastHandshakeTime})
		}
	}
	return out
}

func (m *wgctrlManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	if err := m.client.Close(); err != nil {
		return fmt.Errorf("peer: close wgctrl client: %w", err)
	}
	return nil
}

func parsePublicKey(s string) (wgtypes.Key, error) {
	key, err := wgtypes.ParseKey(s)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("peer: invalid public key %q: %w", s, err)
	}
	return key, nil
}

func allowedIPNets(p Peer) ([]net.IPNet, error) {
	seen := make(map[string]struct{})
	var out []net.IPNet
	add := func(n net.IPNet) {
		k := n.String()
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, n)
	}

	if ip := p.AssignedIP; ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			add(net.IPNet{IP: ip4.Mask(net.CIDRMask(32, 32)), Mask: net.CIDRMask(32, 32)})
		} else if ip16 := ip.To16(); ip16 != nil {
			add(net.IPNet{IP: ip16.Mask(net.CIDRMask(128, 128)), Mask: net.CIDRMask(128, 128)})
		} else {
			return nil, fmt.Errorf("peer: invalid assigned IP %q", ip.String())
		}
	}

	for _, s := range p.AllowedIPs {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			if ip := net.ParseIP(s); ip != nil {
				if ip4 := ip.To4(); ip4 != nil {
					n = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
				} else {
					n = &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}
				}
			} else {
				return nil, fmt.Errorf("peer: invalid allowed IP %q", s)
			}
		}
		add(*n)
	}
	if len(out) == 0 {
		return nil, errors.New("peer: peer has no allowed IPs")
	}
	return out, nil
}
