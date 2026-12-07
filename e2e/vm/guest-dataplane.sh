#!/bin/bash
# Guest-side data-plane test. This file is packed into the initramfs by
# dataplane-vm.sh and executed as root inside a KVM guest running the Alpine
# linux-virt kernel. It proves that *the guest kernel* (not the host) performs
# real WireGuard crypto and real nftables enforcement:
#
#   vcli --wg1===wg0--> vgw --veth--> vres
#   (10.42.0.2)          (10.42.0.1)  (10.10.0.10/10.20.0.10 resources)
#
# Everything is local to the guest: three network namespaces, one WireGuard
# tunnel and an nftables forward chain rendered in the same shape as
# internal/peer/firewall.go (rendered by the production renderer: interval set per grant, tcp/udp dport accept
# rules, then a drop for the peer). `counter` is added to the rules only so the
# test can show packets hitting each verdict; it does not change semantics.
#
# Output contract (parsed by dataplane-vm.sh): "PASS: ...", "FAIL: ..." lines,
# a final "ALL VM DATA-PLANE CHECKS PASSED" and exit code 0.
set -u
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

PASSES=0
FAILS=0
PASS() { PASSES=$((PASSES + 1)); echo "PASS: $*"; }
FAIL() { FAILS=$((FAILS + 1)); echo "FAIL: $*"; }
CHK() { local d="$1"; shift; if "$@"; then PASS "$d"; else FAIL "$d"; fi; }
have() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }
step() { echo; echo "--- $* ---"; }
summary() {
  echo
  echo "=== summary: $PASSES passed, $FAILS failed ==="
  if [ "$FAILS" -eq 0 ]; then
    echo "ALL VM DATA-PLANE CHECKS PASSED"
  fi
}
die() {
  echo "FAIL: $*"
  FAILS=$((FAILS + 1))
  trap - ERR
  summary
  exit 1
}
trap 'echo "FAIL: setup command failed: $BASH_COMMAND (line $LINENO)" >&2; FAILS=$((FAILS+1)); summary; exit 1' ERR

# ---------------------------------------------------------------------------
# 1. Kernel identity: prove this is a KVM guest kernel, not the host kernel.
# ---------------------------------------------------------------------------
step "guest kernel identity"
echo "uname: $(uname -a)"
GUEST_KERNEL=$(uname -r)
HOST_KERNEL=$(cat /etc/vm-host-kernel 2>/dev/null || echo unknown)
echo "GUEST_KERNEL=$GUEST_KERNEL"
echo "HOST_KERNEL=$HOST_KERNEL"
if [ "$GUEST_KERNEL" != "$HOST_KERNEL" ]; then
  PASS "guest runs its own kernel ($GUEST_KERNEL), not the host kernel ($HOST_KERNEL)"
else
  FAIL "guest kernel equals host kernel ($GUEST_KERNEL); VM did not isolate the kernel"
fi

DMESG=$(dmesg 2>/dev/null || true)
echo "$DMESG" | grep -iE 'Hypervisor detected|kvm-clock|Booting paravirtualized' | head -5
if have "$DMESG" "Hypervisor detected: KVM"; then
  PASS "guest dmesg reports the KVM hypervisor"
else
  FAIL "guest dmesg does not report the KVM hypervisor"
fi
if grep -qw hypervisor /proc/cpuinfo; then
  PASS "guest cpuinfo carries the hypervisor flag (virtualized CPU)"
else
  FAIL "guest cpuinfo has no hypervisor flag"
fi
HOST_CPU=$(cat /etc/vm-host-cpu 2>/dev/null || echo unknown)
GUEST_CPU=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //; s/[[:space:]]*$//')
echo "GUEST_CPU=$GUEST_CPU"
if [ -n "$GUEST_CPU" ] && [ "$GUEST_CPU" = "$HOST_CPU" ]; then
  PASS "-cpu host passthrough: guest sees the host CPU model ($GUEST_CPU)"
else
  FAIL "-cpu host passthrough mismatch: guest='$GUEST_CPU' host='$HOST_CPU'"
fi
# kvm-clock is normally selected with -cpu host; it is informational because
# some hosts legitimately prefer tsc. KVM proof is the dmesg/cpuinfo evidence.
CLOCK=$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource 2>/dev/null || echo unknown)
if have "$CLOCK" "kvm-clock"; then
  PASS "guest clocksource is kvm-clock"
else
  echo "NOTE: guest clocksource is '$CLOCK' (not kvm-clock; informational only)"
fi

# ---------------------------------------------------------------------------
# 2. Real kernel modules inside the guest.
# ---------------------------------------------------------------------------
step "kernel modules (WireGuard + nf_tables)"
modprobe wireguard || die "modprobe wireguard"
modprobe nf_tables || die "modprobe nf_tables"
if [ -d /sys/module/wireguard ] && [ "$(cat /sys/module/wireguard/initstate 2>/dev/null)" = "live" ]; then
  PASS "WireGuard module is live in the guest kernel"
else
  FAIL "WireGuard module is not loaded in the guest kernel"
fi
if lsmod 2>/dev/null | grep -q '^wireguard'; then
  PASS "lsmod shows wireguard with in-guest users"
else
  FAIL "lsmod does not show wireguard"
fi
if nft list ruleset >/dev/null 2>&1; then
  PASS "nftables (nf_tables) is usable in the guest kernel"
else
  FAIL "nftables is not usable in the guest kernel"
fi

# ---------------------------------------------------------------------------
# 3. Topology: three namespaces, veth links, dummy resources.
# ---------------------------------------------------------------------------
step "topology"
set -e
for ns in vcli vgw vres; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done

# Client <-> gateway transport link.
ip link add vcli0 type veth peer name vgw0
ip link set vcli0 netns vcli
ip link set vgw0 netns vgw
ip -n vcli addr add 10.99.0.20/24 dev vcli0
ip -n vcli link set vcli0 up
ip -n vgw addr add 10.99.0.10/24 dev vgw0
ip -n vgw link set vgw0 up

# Gateway <-> resource link (packets cross the forward hook here).
ip link add vgw1 type veth peer name vres0
ip link set vgw1 netns vgw
ip link set vres0 netns vres
ip -n vgw addr add 10.98.0.1/24 dev vgw1
ip -n vgw link set vgw1 up
ip -n vgw addr add fd00:98::1/64 dev vgw1
ip -n vres addr add 10.98.0.2/24 dev vres0
ip -n vres addr add fd00:98::2/64 dev vres0
ip -n vres link set vres0 up

# Protected resources: allowed and out-of-policy destinations.
ip -n vres link add dummy0 type dummy
ip -n vres addr add 10.10.0.10/32 dev dummy0
ip -n vres addr add 10.20.0.10/32 dev dummy0
ip -n vres addr add 2001:db8::10/128 dev dummy0
ip -n vres link set dummy0 up
ip -n vres route add default via 10.98.0.1
ip -n vres -6 route add default via fd00:98::1

ip -n vgw route add 10.10.0.0/24 via 10.98.0.2
ip -n vgw route add 10.20.0.0/24 via 10.98.0.2
ip -n vgw -6 route add 2001:db8::/64 via fd00:98::2

for ns in vgw vres; do
  ip netns exec "$ns" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  ip netns exec "$ns" sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
done
for ns in vcli vgw vres; do
  ip netns exec "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter'
  ip netns exec "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter'
done

# WireGuard keys and interfaces.
wg genkey >/tmp/gw.key
wg pubkey </tmp/gw.key >/tmp/gw.pub
wg genkey >/tmp/cli.key
wg pubkey </tmp/cli.key >/tmp/cli.pub
GW_PUB=$(cat /tmp/gw.pub)
CLI_PUB=$(cat /tmp/cli.pub)
echo "GW_PUB=$GW_PUB"
echo "CLI_PUB=$CLI_PUB"

ip -n vgw link add wg0 type wireguard
ip -n vgw addr add 10.42.0.1/24 dev wg0
ip -n vgw -6 addr add fd00:7670:6e00::1/64 dev wg0
ip netns exec vgw wg set wg0 private-key /tmp/gw.key listen-port 51820 \
  peer "$CLI_PUB" allowed-ips 10.42.0.2/32,fd00:7670:6e00::a2a:2/128
ip -n vgw link set wg0 up

ip -n vcli link add wg1 type wireguard
ip -n vcli addr add 10.42.0.2/24 dev wg1
ip -n vcli -6 addr add fd00:7670:6e00::a2a:2/64 dev wg1
ip netns exec vcli wg set wg1 private-key /tmp/cli.key \
  peer "$GW_PUB" endpoint 10.99.0.10:51820 \
  allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 5
ip -n vcli link set wg1 up

# Endpoint host route stays outside the tunnel; everything else is routed in.
ip -n vcli route add 10.99.0.10/32 dev vcli0
ip -n vcli route add 10.10.0.0/24 dev wg1
ip -n vcli route add 10.20.0.0/24 dev wg1
ip -n vcli -6 route add 2001:db8::/64 dev wg1
set +e

PASS "created three isolated netns (vcli, vgw, vres) with veth/dummy links"

# ---------------------------------------------------------------------------
# 4. Real WireGuard handshake and tunnel.
# ---------------------------------------------------------------------------
step "WireGuard handshake"
HS=0
for _ in $(seq 1 15); do
  ip netns exec vcli ping -c 2 -W 2 10.42.0.1 >/dev/null 2>&1
  HS=$(ip netns exec vgw wg show wg0 latest-handshakes | awk 'NR==1 {print $2 + 0}')
  [ "$HS" -gt 0 ] && break
  sleep 1
done
echo "latest handshake epoch: $HS"
if [ "$HS" -gt 0 ]; then
  PASS "WireGuard handshake completed inside the guest kernel"
else
  FAIL "no WireGuard handshake inside the guest kernel"
fi
if ip netns exec vgw wg show wg0 peers | grep -qF "$CLI_PUB"; then
  PASS "gateway registered the client public key as a peer"
else
  FAIL "gateway did not register the client peer"
fi
if ip netns exec vcli ping -c 2 -W 2 10.42.0.1 >/dev/null 2>&1; then
  PASS "ICMP reaches the tunnel gateway (10.42.0.1) through wg1"
else
  FAIL "ICMP through the tunnel to the gateway failed"
fi
if [ "$(ip netns exec vgw wg show wg0 transfer | awk 'NR==1 {print $2 + $3}')" -gt 0 ]; then
  PASS "WireGuard transfer counters are non-zero in the guest"
else
  FAIL "WireGuard transfer counters are zero"
fi

# ---------------------------------------------------------------------------
# 5. Resource servers (allowed and denied TCP/UDP + IPv6).
# ---------------------------------------------------------------------------
step "resource servers"
SRV_PIDS=()
for spec in 10.10.0.10:44443 10.10.0.10:48080 10.20.0.10:44443 \
  "[2001:db8::10]:44443" "[2001:db8::10]:48080"; do
  ip netns exec vres python3 /netprobe.py serve "$spec" >/dev/null 2>&1 &
  SRV_PIDS+=($!)
done
for spec in 10.10.0.10:40053 10.10.0.10:49999; do
  ip netns exec vres python3 /netprobe.py serve --udp "$spec" >/dev/null 2>&1 &
  SRV_PIDS+=($!)
done
sleep 1
PASS "started TCP/UDP/IPv6 echo servers in vres"

probe_tcp() { ip netns exec vcli python3 /netprobe.py probe --timeout 2 "$1"; }
probe_udp() { ip netns exec vcli python3 /netprobe.py probe --udp --timeout 2 "$1"; }
expect_ok() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then PASS "$d"; else FAIL "$d"; fi; }
expect_drop() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then FAIL "$d (unexpectedly succeeded)"; else PASS "$d"; fi; }

# The ruleset is rendered by the PRODUCTION renderer (internal/peer.NftablesFirewall,
# shipped in the initramfs as /usr/local/bin/fwrender) and applied to the guest
# kernel as-is. Only `counter` is added to accept/drop rules, as evidence the
# kernel really matched them. The peer's IPv6 address is the one production
# derives from its IPv4 lease (peer.PeerIPv6).
apply_ruleset() { # stdin: fwrender JSON
  fwrender | sed -e 's/ accept$/ counter accept/' -e 's/ drop$/ counter drop/' |
    ip netns exec vgw nft -f - || return 1
}
mkpolicy() { # $1 destinations (comma list), $2 ports (comma list or ""), $3 protocols (comma list or "")
  python3 - "$@" <<'PY'
import json, sys
dests, ports, protos = sys.argv[1:4]
grant = {"destinations": [d for d in dests.split(",") if d]}
if ports:
    grant["ports"] = [int(p) for p in ports.split(",")]
if protos:
    grant["protocols"] = protos.split(",")
print(json.dumps({"iface": "wg0", "clients": [
    {"ip": "10.42.0.2", "owner": "vm-client", "grants": [grant]}]}))
PY
}
apply_policy() { mkpolicy "$@" | apply_ruleset; }

# ---------------------------------------------------------------------------
# 6. Policy: allow TCP+UDP 40053,44443 to 10.10.0.0/24 only.
# ---------------------------------------------------------------------------
step "nftables policy: tcp+udp 40053,44443 -> 10.10.0.0/24"
apply_policy "10.10.0.0/24" "40053,44443" "tcp,udp" || die "applying the IPv4 ruleset"
NFT=$(ip netns exec vgw nft list ruleset)
echo "$NFT"
CHK "nft set contains the allowed destination" have "$NFT" "elements = { 10.10.0.0/24 }"
CHK "nft accepts the allowed TCP port set" have "$NFT" "tcp dport { 40053, 44443 }"
CHK "nft accepts the allowed UDP port set" have "$NFT" "udp dport { 40053, 44443 }"
CHK "nft drops everything else from the peer" have "$NFT" "ip saddr 10.42.0.2 counter"
CHK "nft default-drops the VPN interface for unknown clients" have "$NFT" 'iifname "wg0" counter'
CHK "the forward chain is policy accept (the interface drop is what protects it)" have "$NFT" "policy accept"

expect_ok "allowed TCP 44443 reaches the resource through the tunnel" probe_tcp 10.10.0.10:44443
expect_ok "allowed UDP 40053 reaches the resource through the tunnel" probe_udp 10.10.0.10:40053
expect_drop "TCP on a disallowed port (48080) is dropped" probe_tcp 10.10.0.10:48080
expect_drop "UDP on a disallowed port (49999) is dropped" probe_udp 10.10.0.10:49999
expect_drop "ICMP is dropped (protocol not allowed)" \
  ip netns exec vcli ping -c 2 -W 2 10.10.0.10
expect_drop "out-of-policy destination 10.20.0.10 is dropped" probe_tcp 10.20.0.10:44443

NFT=$(ip netns exec vgw nft list ruleset)
echo "--- nft ruleset after the probes (kernel counters) ---"
echo "$NFT"
if grep -qE 'tcp dport \{ 40053, 44443 \} counter packets [1-9]' <<<"$NFT"; then
  PASS "kernel counter shows allowed TCP packets hitting the accept rule"
else
  FAIL "no TCP packets hit the accept rule"
fi
if grep -qE 'udp dport \{ 40053, 44443 \} counter packets [1-9]' <<<"$NFT"; then
  PASS "kernel counter shows allowed UDP packets hitting the accept rule"
else
  FAIL "no UDP packets hit the accept rule"
fi
if grep -qE 'ip saddr 10\.42\.0\.2 counter packets [1-9]' <<<"$NFT"; then
  PASS "kernel counter shows denied packets hitting the drop rule"
else
  FAIL "no packets hit the drop rule"
fi

# ---------------------------------------------------------------------------
# 6b. Restart: the control plane forgot every client (its in-memory list is
#     empty) but the WireGuard peer survived in the kernel. The ruleset it
#     renders then has NO client rules; the default drop for the VPN interface
#     must keep the peer filtered until the resync arrives. (this used to be
#     `policy accept` with nothing in the chain, i.e. unfiltered forwarding.)
# ---------------------------------------------------------------------------
step "restart: empty client list still drops the VPN interface"
echo '{"iface":"wg0","clients":[]}' | apply_ruleset || die "applying the empty-client ruleset"
NFT_EMPTY=$(ip netns exec vgw nft list ruleset)
CHK "the empty ruleset still has the forward chain" have "$NFT_EMPTY" "hook forward"
CHK "the empty ruleset still drops the VPN interface" have "$NFT_EMPTY" 'iifname "wg0" counter'
expect_drop "the surviving peer is NOT forwarded while the firewall knows no clients" probe_tcp 10.10.0.10:44443
apply_policy "10.10.0.0/24" "40053,44443" "tcp,udp" || die "resync"
expect_ok "after the resync the allowed traffic flows again" probe_tcp 10.10.0.10:44443

# ---------------------------------------------------------------------------
# 7. Policy change without reconnect: only TCP 48080 stays allowed.
# ---------------------------------------------------------------------------
step "policy change applied to the live peer"
HS_BEFORE=$(ip netns exec vgw wg show wg0 latest-handshakes | awk 'NR==1 {print $2 + 0}')
apply_policy "10.10.0.0/24" "48080" "tcp" || die "applying the changed ruleset"
NFT2=$(ip netns exec vgw nft list ruleset)
CHK "nft now accepts only the new TCP port" have "$NFT2" "tcp dport 48080"
if have "$NFT2" "tcp dport { 40053, 44443 }"; then
  FAIL "old TCP port set is still present"
else
  PASS "old TCP port set was removed"
fi
if have "$NFT2" "udp dport"; then
  FAIL "old UDP rule is still present"
else
  PASS "old UDP rule was removed"
fi
expect_drop "old allowed port 44443 is now dropped" probe_tcp 10.10.0.10:44443
expect_ok "new allowed port 48080 reaches the resource" probe_tcp 10.10.0.10:48080
expect_drop "UDP 40053 is now dropped" probe_udp 10.10.0.10:40053
HS_AFTER=$(ip netns exec vgw wg show wg0 latest-handshakes | awk 'NR==1 {print $2 + 0}')
if [ "$HS_BEFORE" -gt 0 ] && [ "$HS_AFTER" -ge "$HS_BEFORE" ]; then
  PASS "peer stayed connected across the policy change (no reconnect)"
else
  FAIL "peer handshake changed unexpectedly during the policy change"
fi

# ---------------------------------------------------------------------------
# 8. Protocol enforcement: allow ICMP only.
# ---------------------------------------------------------------------------
step "protocol enforcement: ICMP-only policy"
apply_policy "10.10.0.0/24" "" "icmp" || die "applying the ICMP-only ruleset"
CHK "nft renders an ip protocol match" have "$(ip netns exec vgw nft list ruleset)" "ip protocol icmp"
expect_ok "ICMP is now allowed by the protocol rule" \
  ip netns exec vcli ping -c 2 -W 2 10.10.0.10
expect_drop "TCP is now dropped by the protocol rule" probe_tcp 10.10.0.10:48080

# ---------------------------------------------------------------------------
# 9. IPv6: real ip6 table, same port enforcement.
# ---------------------------------------------------------------------------
step "IPv6 policy in the guest kernel"
apply_policy "2001:db8::/64" "44443" "tcp" || die "applying the IPv6 ruleset"
NFT6=$(ip netns exec vgw nft list table ip6 bastio)
echo "$NFT6"
CHK "ip6 set contains the IPv6 destination" have "$NFT6" "elements = { 2001:db8::/64 }"
CHK "ip6 chain matches the peer's IPv6 source" have "$NFT6" "ip6 saddr fd00:7670:6e00::a2a:2"
expect_ok "allowed IPv6 TCP 44443 reaches the resource" probe_tcp "[2001:db8::10]:44443"
expect_drop "disallowed IPv6 TCP 48080 is dropped" probe_tcp "[2001:db8::10]:48080"
ip -n vcli -6 route get 2001:db8::10
ip -n vgw -6 route get 2001:db8::10
# Re-read after the probes so the printed counters are the evidence.
NFT6=$(ip netns exec vgw nft list table ip6 bastio)
echo "$NFT6"
if awk '/tcp dport 44443/ { for (i = 1; i < NF; i++) if ($i == "packets" && $(i + 1) + 0 > 0) hit = 1 } END { exit(hit ? 0 : 1) }' <<<"$NFT6"; then
  PASS "ip6 kernel counter shows the allowed IPv6 packet"
else
  FAIL "no IPv6 packet hit the ip6 accept rule"
fi

# ---------------------------------------------------------------------------
# 10. Peer removal stops the tunnel even with an allow-all-ports policy.
# ---------------------------------------------------------------------------
step "peer removal"
apply_policy "10.10.0.0/24" "48080" "tcp" || die "restoring the IPv4 allow policy"
expect_ok "control: 48080 works before peer removal" probe_tcp 10.10.0.10:48080
ip netns exec vgw wg set wg0 peer "$CLI_PUB" remove
if [ -z "$(ip netns exec vgw wg show wg0 peers)" ]; then
  PASS "gateway removed the peer from wg0"
else
  FAIL "gateway still lists the peer after removal"
fi
expect_drop "traffic stops after the peer is removed" probe_tcp 10.10.0.10:48080

# ---------------------------------------------------------------------------
# 11. Teardown inside the guest.
# ---------------------------------------------------------------------------
step "teardown"
kill "${SRV_PIDS[@]}" 2>/dev/null
for ns in vcli vgw vres; do ip netns del "$ns" 2>/dev/null; done
if [ -z "$(ip netns list)" ]; then
  PASS "guest namespaces removed"
else
  FAIL "guest namespaces left behind: $(ip netns list | tr '\n' ' ')"
fi

trap - ERR
summary
[ "$FAILS" -eq 0 ] || exit 1
