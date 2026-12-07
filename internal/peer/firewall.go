package peer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pvk689/bastio/internal/policy"
)

// ClientPolicy is the complete enforcement state of one client tunnel
// address. Owner is the client's WireGuard public key: Remove requests that
// carry an owner are ignored when the address now belongs to somebody else
// (a stale removal must never strip the rules of a newer client that was
// leased the same address).
//
// Grants and Denies are evaluated per rule, highest priority first, first
// match wins. They are never merged into flat destination/port/protocol sets:
// that would open combinations no single rule grants.
type ClientPolicy struct {
	IP     net.IP
	Owner  string
	Grants []policy.Grant
	Denies []policy.Grant
}

// Firewall enforces the destination policy for client tunnel addresses.
type Firewall interface {
	// ApplyClient installs or replaces the policy of one client.
	ApplyClient(ctx context.Context, p ClientPolicy) error
	// Sync replaces the policy of every client at once. It is used on start:
	// the in-memory client list is lost on restart while peers survive in the
	// kernel, so the control plane / agent must push the full desired state.
	Sync(ctx context.Context, policies []ClientPolicy) error
	// Remove deletes the client unconditionally; RemoveOwned only when the
	// address is still owned by owner (an empty owner behaves like Remove).
	Remove(ctx context.Context, clientIP net.IP) error
	RemoveOwned(ctx context.Context, clientIP net.IP, owner string) error

	// Apply and ApplyPolicy install a single-grant policy (one destination
	// list with optional ports/protocols and no owner).
	Apply(ctx context.Context, clientIP net.IP, destinations []string) error
	ApplyPolicy(ctx context.Context, clientIP net.IP, destinations []string, ports []int, protocols []string) error
	Render(clientIP net.IP, destinations []string) string
}

const nftTable = "bastio"

var nftNameReplacer = strings.NewReplacer(".", "_", ":", "_", "%", "_", "-", "_", "/", "_")

// nftEntry is one rendered rule line of a client: accept or drop traffic to
// a destination set, optionally limited to ports/protocols.
type nftEntry struct {
	deny      bool
	priority  int
	dests4    []string
	dests6    []string
	ports     []int
	protocols []string
}

// nftClient is the validated, render-ready form of a ClientPolicy.
type nftClient struct {
	ip      string
	ip6     string
	owner   string
	entries []nftEntry // already in evaluation order
}

// NftablesFirewall renders nftables rulesets for the "bastio" tables and applies
// them through `nft -f -` when apply is true. When apply is false it is a pure
// dry-run helper: no process is ever started.
//
// Every ruleset ends in `iifname "<iface>" drop` inside the forward chain of
// both tables: traffic entering from the VPN interface that no client rule
// accepted is dropped even for a client the process has never heard of (for
// example one whose peer survived a restart). The chain itself is rendered
// even with zero clients, and a table is never destroyed without being
// recreated inside the same atomic `nft -f` transaction.
type NftablesFirewall struct {
	iface string
	apply bool

	mu      sync.Mutex
	clients map[string]nftClient
}

// NewNftablesFirewall creates a firewall enforcer for iface. Set apply to
// false for dry-run/test usage; no external command is executed in that case.
func NewNftablesFirewall(iface string, apply bool) Firewall {
	return &NftablesFirewall{
		iface:   iface,
		apply:   apply,
		clients: make(map[string]nftClient),
	}
}

// validNftIface keeps the interface name safe to place inside the ruleset.
func validNftIface(name string) bool {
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

// Render returns a complete ruleset for a single client.
func (f *NftablesFirewall) Render(clientIP net.IP, destinations []string) string {
	return f.RenderPolicy(clientIP, destinations, nil, nil)
}

// RenderPolicy renders a single-grant client ruleset. Empty ports/protocols
// mean "any".
func (f *NftablesFirewall) RenderPolicy(clientIP net.IP, destinations []string, ports []int, protocols []string) string {
	// Dry-run preview: keep whatever parses; there is no error channel.
	c, _ := buildClient(singleGrantPolicy(clientIP, destinations, ports, protocols))
	return f.render([]nftClient{c})
}

// RenderClients renders the ruleset for a set of client policies (dry-run
// helper used by tests and diagnostics).
func (f *NftablesFirewall) RenderClients(policies []ClientPolicy) string {
	clients := make([]nftClient, 0, len(policies))
	for _, p := range policies {
		c, _ := buildClient(p)
		clients = append(clients, c)
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ip < clients[j].ip })
	return f.render(clients)
}

func singleGrantPolicy(clientIP net.IP, destinations []string, ports []int, protocols []string) ClientPolicy {
	return ClientPolicy{IP: clientIP, Grants: []policy.Grant{{
		Destinations: append([]string(nil), destinations...),
		Ports:        append([]int(nil), ports...),
		Protocols:    append([]string(nil), protocols...),
	}}}
}

// Apply installs the rendered ruleset. With apply == false it validates the
// input and returns without executing anything.
func (f *NftablesFirewall) Apply(ctx context.Context, clientIP net.IP, destinations []string) error {
	return f.ApplyPolicy(ctx, clientIP, destinations, nil, nil)
}

// ApplyPolicy enforces one destination list with optional ports and
// protocols for one client, for both IPv4 and IPv6.
func (f *NftablesFirewall) ApplyPolicy(ctx context.Context, clientIP net.IP, destinations []string, ports []int, protocols []string) error {
	return f.ApplyClient(ctx, singleGrantPolicy(clientIP, destinations, ports, protocols))
}

// ApplyClient enforces a full per-rule policy for one client. A client with
// no IPv6 destinations still gets a drop rule for its derived IPv6 address
// (defence in depth for split tunnel).
func (f *NftablesFirewall) ApplyClient(ctx context.Context, p ClientPolicy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.IP == nil {
		return errors.New("peer: client IP is nil")
	}
	c, err := buildClient(p)
	if err != nil {
		return err
	}
	if !f.apply {
		return nil
	}
	if err := f.ifaceErr(); err != nil {
		return err
	}

	// Keep the mutex across render AND apply: two concurrent connects must
	// not execute stale full rulesets out of order and drop each other's
	// clients.
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients[p.IP.String()] = c
	return runNft(ctx, f.renderLocked())
}

// Sync replaces every client with the given policies in one nft transaction.
// A policy that fails validation is installed as "drop everything" for that
// client (never skipped, which would leave it unfiltered) and its error is
// returned after the ruleset has been applied.
func (f *NftablesFirewall) Sync(ctx context.Context, policies []ClientPolicy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	next := make(map[string]nftClient, len(policies))
	var errs []error
	for _, p := range policies {
		if p.IP == nil {
			errs = append(errs, errors.New("peer: sync: client IP is nil"))
			continue
		}
		c, err := buildClient(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("client %s: %w", p.IP, err))
			c.entries = nil
		}
		next[p.IP.String()] = c
	}
	if !f.apply {
		return errors.Join(errs...)
	}
	if err := f.ifaceErr(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients = next
	if err := runNft(ctx, f.renderLocked()); err != nil {
		return err
	}
	return errors.Join(errs...)
}

func (f *NftablesFirewall) ifaceErr() error {
	if !validNftIface(f.iface) {
		return fmt.Errorf("peer: invalid firewall interface name %q", f.iface)
	}
	return nil
}

// Remove deletes the client's sets and rules from both tables. With apply ==
// false it is a no-op.
func (f *NftablesFirewall) Remove(ctx context.Context, clientIP net.IP) error {
	return f.RemoveOwned(ctx, clientIP, "")
}

// RemoveOwned deletes the client unless the address is now owned by a
// different public key than owner. An empty owner, or an address that has no
// recorded owner, removes unconditionally.
func (f *NftablesFirewall) RemoveOwned(ctx context.Context, clientIP net.IP, owner string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if clientIP == nil {
		return errors.New("peer: client IP is nil")
	}
	if !f.apply {
		return nil
	}
	if err := f.ifaceErr(); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	key := clientIP.String()
	if cur, ok := f.clients[key]; ok && owner != "" && cur.owner != "" && cur.owner != owner {
		return nil // stale removal of a recycled address
	}
	delete(f.clients, key)
	return runNft(ctx, f.renderLocked())
}

// renderLocked renders the ruleset for every known client.
func (f *NftablesFirewall) renderLocked() string {
	clients := make([]nftClient, 0, len(f.clients))
	for _, c := range f.clients {
		clients = append(clients, c)
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ip < clients[j].ip })
	return f.render(clients)
}

// buildClient validates a policy and orders its entries: priority descending,
// deny before allow on a tie. Invalid destinations, ports or protocols are an
// error; the entries that were valid are still returned for dry-run previews.
func buildClient(p ClientPolicy) (nftClient, error) {
	c := nftClient{ip: clientIPString(p.IP), ip6: clientIPv6String(p.IP), owner: p.Owner}
	var firstErr error
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	add := func(g policy.Grant, deny bool) {
		v4, v6, err := splitDestinations(g.Destinations)
		if err != nil {
			note(err)
		}
		ports, err := normalizePorts(g.Ports)
		if err != nil {
			note(err)
			return
		}
		protocols, err := normalizeProtocols(g.Protocols)
		if err != nil {
			note(err)
			return
		}
		c.entries = append(c.entries, nftEntry{
			deny: deny, priority: g.Priority,
			dests4: CollapseCIDRs(v4), dests6: CollapseCIDRs(v6),
			ports: ports, protocols: protocols,
		})
	}
	for _, g := range p.Grants {
		add(g, false)
	}
	for _, g := range p.Denies {
		add(g, true)
	}
	sort.SliceStable(c.entries, func(i, j int) bool {
		a, b := c.entries[i], c.entries[j]
		if a.priority != b.priority {
			return a.priority > b.priority
		}
		return a.deny && !b.deny
	})
	return c, firstErr
}

func (f *NftablesFirewall) render(clients []nftClient) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# managed by bastio control plane (interface %s)\n", f.iface))
	for _, v6 := range []bool{false, true} {
		f.renderTable(&b, clients, v6)
	}
	return b.String()
}

// renderTable writes one family's table. "destroy" is like "delete" but
// succeeds when the table does not exist yet, so the very first apply on a
// fresh host works; the table is recreated in the same transaction, so there
// is no instant without the default drop for the VPN interface.
func (f *NftablesFirewall) renderTable(b *strings.Builder, clients []nftClient, v6 bool) {
	family, addrType, saddr, daddr := "ip", "ipv4_addr", "ip saddr", "ip daddr"
	if v6 {
		family, addrType, saddr, daddr = "ip6", "ipv6_addr", "ip6 saddr", "ip6 daddr"
	}
	addrOf := func(c nftClient) string {
		if v6 {
			return c.ip6
		}
		return c.ip
	}
	b.WriteString(fmt.Sprintf("destroy table %s %s\n", family, nftTable))
	b.WriteString(fmt.Sprintf("table %s %s {\n", family, nftTable))

	type line struct {
		c      nftClient
		entry  nftEntry
		setIdx int
		dests  []string
	}
	var lines []line
	perClient := map[string]int{}
	for _, c := range clients {
		if addrOf(c) == "" {
			continue
		}
		for _, e := range c.entries {
			dests := e.dests4
			if v6 {
				dests = e.dests6
			}
			if len(dests) == 0 {
				continue // nothing of this family to match
			}
			lines = append(lines, line{c: c, entry: e, setIdx: perClient[addrOf(c)], dests: dests})
			perClient[addrOf(c)]++
		}
	}
	setName := func(l line) string { return fmt.Sprintf("%s_%d", sanitizeSetName(addrOf(l.c)), l.setIdx) }
	for _, l := range lines {
		b.WriteString(fmt.Sprintf("    set %s {\n", setName(l)))
		b.WriteString(fmt.Sprintf("        type %s\n", addrType))
		b.WriteString("        flags interval\n")
		b.WriteString("        elements = { " + setElements(l.dests) + " }\n")
		b.WriteString("    }\n\n")
	}

	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority 0; policy accept;\n")
	byClient := map[string][]line{}
	for _, l := range lines {
		byClient[addrOf(l.c)] = append(byClient[addrOf(l.c)], l)
	}
	for _, c := range clients {
		addr := addrOf(c)
		if addr == "" {
			continue
		}
		b.WriteString(fmt.Sprintf("        # client %s\n", addr))
		for _, l := range byClient[addr] {
			verdict := "accept"
			if l.entry.deny {
				verdict = "drop"
			}
			for _, match := range matchRules(l.entry, v6) {
				out := "        " + saddr + " " + addr + " " + daddr + " @" + setName(l)
				if match != "" {
					out += " " + match
				}
				b.WriteString(out + " " + verdict + "\n")
			}
		}
		b.WriteString(fmt.Sprintf("        %s %s drop\n", saddr, addr))
	}
	// Default deny for the VPN interface: whatever no client rule accepted
	// above is dropped, including clients unknown to this process.
	if validNftIface(f.iface) {
		b.WriteString(fmt.Sprintf("        iifname \"%s\" drop\n", f.iface))
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")
}

// matchRules renders the protocol/port part of an entry. Empty lists mean
// every port and protocol. Ports are always scoped to tcp/udp, since nft port
// matches require a transport protocol; an explicit protocol list without
// ports matches that protocol itself. v6 selects ip6-safe protocol
// expressions (`meta l4proto` instead of the IPv4-only `ip protocol`).
func matchRules(e nftEntry, v6 bool) []string {
	if len(e.ports) == 0 && len(e.protocols) == 0 {
		return []string{""}
	}
	ports := make([]string, 0, len(e.ports))
	for _, p := range e.ports {
		ports = append(ports, strconv.Itoa(p))
	}
	var out []string
	for _, proto := range e.protocols {
		switch proto {
		case "tcp", "udp":
			if len(ports) > 0 {
				out = append(out, proto+" dport { "+strings.Join(ports, ", ")+" }")
			} else if v6 {
				out = append(out, "meta l4proto "+proto)
			} else {
				out = append(out, "ip protocol "+proto)
			}
		case "icmp", "icmpv6":
			if v6 {
				out = append(out, "meta l4proto ipv6-icmp")
			} else {
				out = append(out, "ip protocol "+proto)
			}
		default:
			if v6 {
				out = append(out, "meta l4proto "+proto)
			} else {
				out = append(out, "ip protocol "+proto)
			}
		}
	}
	if len(e.protocols) == 0 && len(ports) > 0 {
		// A rule that lists ports but no protocol means tcp and udp.
		out = append(out, "tcp dport { "+strings.Join(ports, ", ")+" }",
			"udp dport { "+strings.Join(ports, ", ")+" }")
	}
	return out
}

// normalizePorts rejects values that cannot appear in an nft port list.
func normalizePorts(ports []int) ([]int, error) {
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("peer: invalid port %d", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// normalizeProtocols only allows named IP protocols supported by nft; values
// come from admin rules and must never reach the ruleset unvalidated. The
// allowlist is shared with rule validation (policy.ValidProtocol).
func normalizeProtocols(protocols []string) ([]string, error) {
	out := make([]string, 0, len(protocols))
	for _, p := range protocols {
		p = strings.ToLower(strings.TrimSpace(p))
		if !policy.ValidProtocol(p) {
			return nil, fmt.Errorf("peer: invalid protocol %q", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// sanitizeSetName turns a client address into a valid nft identifier, e.g.
// 10.42.0.5 -> bastio_10_42_0_5 and fd00::a2a:2 -> bastio_fd00_0_0_0_0_0_a2a_2.
func sanitizeSetName(clientIP string) string {
	sanitized := nftNameReplacer.Replace(clientIP)
	var b strings.Builder
	b.WriteString("bastio_")
	for _, r := range sanitized {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '0':
			b.WriteRune(r)
		case r >= '1' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteString("_")
		}
	}
	return b.String()
}

// splitDestinations validates CIDRs (bare addresses become /32 or /128) and
// partitions them by address family. Invalid entries produce an error; the
// valid ones are still returned so dry-run previews remain useful.
func splitDestinations(destinations []string) (v4, v6 []string, err error) {
	v4 = make([]string, 0, len(destinations))
	v6 = make([]string, 0, len(destinations))
	for _, d := range destinations {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		var network *net.IPNet
		if _, n, parseErr := net.ParseCIDR(d); parseErr == nil {
			network = n
		} else if ip := net.ParseIP(d); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				network = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
			} else {
				network = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
			}
		} else {
			err = fmt.Errorf("peer: invalid destination %q", d)
			continue
		}
		if network.IP.To4() == nil {
			v6 = append(v6, network.String())
		} else {
			v4 = append(v4, network.String())
		}
	}
	return v4, v6, err
}

func setElements(destinations []string) string {
	return strings.Join(destinations, ", ")
}

func clientIPString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func clientIPv6String(ip net.IP) string {
	v6 := PeerIPv6(ip)
	if v6 == nil {
		return ""
	}
	return v6.String()
}

// runNft pipes a ruleset to `nft -f -`. No user-controlled string is passed as
// an argument and no shell is involved.
func runNft(ctx context.Context, ruleset string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return fmt.Errorf("peer: apply nft rules: %w", err)
		}
		return fmt.Errorf("peer: apply nft rules: %w: %s", err, msg)
	}
	return nil
}

// noopFirewall is a Firewall that does nothing, for tests and disabled
// enforcement.
type noopFirewall struct{}

// NewNoopFirewall returns a Firewall that accepts all operations without
// touching the system.
func NewNoopFirewall() Firewall { return noopFirewall{} }

func (noopFirewall) ApplyClient(context.Context, ClientPolicy) error { return nil }
func (noopFirewall) Sync(context.Context, []ClientPolicy) error      { return nil }
func (noopFirewall) Apply(context.Context, net.IP, []string) error   { return nil }
func (noopFirewall) ApplyPolicy(context.Context, net.IP, []string, []int, []string) error {
	return nil
}
func (noopFirewall) Remove(context.Context, net.IP) error              { return nil }
func (noopFirewall) RemoveOwned(context.Context, net.IP, string) error { return nil }
func (noopFirewall) Render(net.IP, []string) string                    { return "" }
