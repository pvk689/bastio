package peer

import "net"

// ipv6PeerPrefix is a private ULA prefix reserved for tunnel addresses. Each
// peer's IPv6 address is derived deterministically from its IPv4 lease, so the
// IPAM, the database column and the gateway command payload need no changes.
var ipv6PeerPrefix = net.IPNet{
	IP:   net.ParseIP("fd00:7670:6e00::"),
	Mask: net.CIDRMask(64, 128),
}

// IPv6GatewayAddress is the gateway address in the same prefix, added to wg0
// by the peer manager so the kernel has a route back to tunneled peers.
const IPv6GatewayAddress = "fd00:7670:6e00::1/64"

// PeerIPv6 derives the peer's IPv6 address from its IPv4 lease by copying the
// four IPv4 bytes into the low 32 bits of the ULA prefix. For example
// 10.42.0.2 becomes fd00:7670:6e00::a2a:2. It returns nil for a non-IPv4
// address so callers can skip IPv6 configuration safely.
func PeerIPv6(ip4 net.IP) net.IP {
	v4 := ip4.To4()
	if v4 == nil {
		return nil
	}
	out := make(net.IP, net.IPv6len)
	copy(out, ipv6PeerPrefix.IP.To16())
	copy(out[12:], v4)
	return out
}
