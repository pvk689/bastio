#!/usr/bin/env bash
# shellcheck disable=SC2034 # E2E_NAME and BASTIO_PID are read by the sourced lib.sh and its EXIT trap
# Real data-plane E2E: isolated "test VM" built from network namespaces,
# kernel WireGuard and live nftables. Unlike main.sh/gateway.sh/ha.sh this
# script does NOT use --dry-run or the fake manager/firewall: it runs the real
# bastiod with BASTIO_DEV_MODE unset, a real client tunnel and real policy drops.
set -euo pipefail
E2E_NAME=dataplane
source "$(dirname "$0")/lib.sh"
trap dp_teardown EXIT

DP_NS_GW=dp-gw
DP_NS_CLI=dp-cli
DP_BR=dp-br
DP_DUMMY=dp-res
DP_HOST_GW=dp-hgw
DP_HOST_CLI=dp-hcli
DP_GW_VETH=dp-gw-veth
DP_CLI_VETH=dp-cli-veth
DP_BR_IP=10.99.0.1
DP_GW_IP=10.99.0.10
DP_CLI_IP=10.99.0.20
DP_RES_OK=10.10.0.10
DP_RES_BAD=10.20.0.10
DP_RES_OTHER=10.30.0.10
DP_RES_OK6=2001:db8::10
DP_BR6=fd00:99::1
DP_GW6=fd00:99::10
DP_CLI6=fd00:99::20
DP_TUNNEL6=fd00:7670:6e00::/64
DP_API="http://$DP_GW_IP:18081"
DP_IDP="http://$DP_BR_IP:8089"
DP_ADMIN_JWT_SECRET="$(openssl rand -hex 32)"
DP_SRV_PIDS=()
DP_SUDO_USER=""
DP_SUDO_UID=""

dp_teardown() {
  local rc=$?
  set +e
  if [ "$rc" -ne 0 ]; then
    mkdir -p /tmp/opencode/bastio-dataplane-debug
    cp "$E2E_BIN"/*.log "$E2E_BIN"/*.json "$E2E_BIN"/*.env "$E2E_BIN"/*.txt /tmp/opencode/bastio-dataplane-debug/ 2>/dev/null || true
    printf 'DEBUG: logs preserved in /tmp/opencode/bastio-dataplane-debug\n' >&2
  fi
  kill ${DP_BASTIOD_PID:-} ${DP_IDP_PID:-} "${DP_SRV_PIDS[@]}" 2>/dev/null
  wait 2>/dev/null
  ip netns del "$DP_NS_CLI" 2>/dev/null
  ip netns del "$DP_NS_GW" 2>/dev/null
  ip link del "$DP_BR" 2>/dev/null
  ip link del "$DP_DUMMY" 2>/dev/null
  ip route del 10.42.0.0/24 2>/dev/null
  ip -6 route del "$DP_TUNNEL6" via "$DP_GW6" dev "$DP_BR" 2>/dev/null || true
  if [ -n "${DP_SUDO_USER:-}" ]; then userdel "$DP_SUDO_USER" 2>/dev/null || true; fi
  if [ -n "${DP_SUDO_UID:-}" ]; then rm -rf "/run/bastio/$DP_SUDO_UID" 2>/dev/null || true; fi
  rmdir /run/bastio 2>/dev/null || true
  [ -n "${DP_OLD_FORWARD:-}" ] && sysctl -w net.ipv4.ip_forward="$DP_OLD_FORWARD" >/dev/null 2>&1
  [ -n "${DP_OLD_RPF:-}" ] && sysctl -w net.ipv4.conf.all.rp_filter="$DP_OLD_RPF" >/dev/null 2>&1
  e2e_services_down
  rm -rf "$E2E_BIN"
}

dp_expect_fail() {
  local desc="$1"; shift
  if "$@"; then e2e_fail "$desc (unexpected success)"; else e2e_pass "$desc"; fi
}

dp_probe() { ip netns exec "$DP_NS_CLI" python3 "$E2E_ROOT/e2e/dataplane/netprobe.py" probe "$@"; }
dp_no_peer() { ! ip netns exec "$DP_NS_GW" wg show wg0 peers | grep "$DP_CLIENT_PUB" >/dev/null; }
dp_no_firewall() { ! ip netns exec "$DP_NS_GW" nft list ruleset | grep "ip saddr $DP_CLIENT_IP" >/dev/null; }

e2e_log "build + services"
pkill -f "$E2E_BIN/(bastiod|fakeidp|wgclient)" 2>/dev/null || true
e2e_build
(cd "$E2E_ROOT" && go build -o "$E2E_BIN/wgclient" ./e2e/dataplane/wgclient)
e2e_services_up
# The control plane runs inside a netns and reaches the IdP through the bridge
# address; fakeidp must publish that address as its issuer.
export BASTIO_FAKEIDP_PUBLIC_URL="$DP_IDP"
e2e_start_fakeidp "$E2E_BIN/idp.log"
DP_IDP_PID=${IDP_PID:-}

e2e_log "isolated network: bridge + two namespaces"
DP_OLD_FORWARD=$(sysctl -n net.ipv4.ip_forward)
DP_OLD_RPF=$(sysctl -n net.ipv4.conf.all.rp_filter)
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null

ip link add "$DP_BR" type bridge
ip addr add "$DP_BR_IP/24" dev "$DP_BR"
ip -6 addr add "$DP_BR6/64" dev "$DP_BR"
ip link set "$DP_BR" up

# The compose Postgres/Redis publish only on 127.0.0.1 (not reachable from a
# namespace), so forward the bridge address to them.
python3 "$E2E_ROOT/e2e/dataplane/tcpfwd.py" \
  "$DP_BR_IP:5432=127.0.0.1:5432" "$DP_BR_IP:6379=127.0.0.1:6379" \
  >>"$E2E_BIN/tcpfwd.log" 2>&1 &
DP_SRV_PIDS+=($!)

# Protected resources live on a dummy interface in the host namespace.
ip link add "$DP_DUMMY" type dummy
ip addr add "$DP_RES_OK/32" dev "$DP_DUMMY"
ip addr add "$DP_RES_BAD/32" dev "$DP_DUMMY"
ip addr add "$DP_RES_OTHER/32" dev "$DP_DUMMY"
ip -6 addr add "$DP_RES_OK6/128" dev "$DP_DUMMY"
ip link set "$DP_DUMMY" up
ip route add 10.42.0.0/24 via "$DP_GW_IP" dev "$DP_BR"
ip -6 route add "$DP_TUNNEL6" via "$DP_GW6" dev "$DP_BR"

for ns in "$DP_NS_GW" "$DP_NS_CLI"; do
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" sysctl -w net.ipv4.ip_forward=1 >/dev/null
  ip netns exec "$ns" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
  ip netns exec "$ns" sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
  ip netns exec "$ns" sysctl -w net.ipv6.conf.default.forwarding=1 >/dev/null
done

ip link add "$DP_HOST_GW" type veth peer name "$DP_GW_VETH"
ip link set "$DP_GW_VETH" netns "$DP_NS_GW"
ip link set "$DP_HOST_GW" master "$DP_BR"
ip link set "$DP_HOST_GW" up
ip netns exec "$DP_NS_GW" ip addr add "$DP_GW_IP/24" dev "$DP_GW_VETH"
ip netns exec "$DP_NS_GW" ip link set "$DP_GW_VETH" up
ip netns exec "$DP_NS_GW" ip route add default via "$DP_BR_IP" dev "$DP_GW_VETH"
ip netns exec "$DP_NS_GW" ip -6 addr add "$DP_GW6/64" dev "$DP_GW_VETH"
ip netns exec "$DP_NS_GW" ip -6 route add default via "$DP_BR6" dev "$DP_GW_VETH"

ip link add "$DP_HOST_CLI" type veth peer name "$DP_CLI_VETH"
ip link set "$DP_CLI_VETH" netns "$DP_NS_CLI"
ip link set "$DP_HOST_CLI" master "$DP_BR"
ip link set "$DP_HOST_CLI" up
ip netns exec "$DP_NS_CLI" ip addr add "$DP_CLI_IP/24" dev "$DP_CLI_VETH"
ip netns exec "$DP_NS_CLI" ip link set "$DP_CLI_VETH" up
ip netns exec "$DP_NS_CLI" ip route add default via "$DP_BR_IP" dev "$DP_CLI_VETH"
ip netns exec "$DP_NS_CLI" ip -6 addr add "$DP_CLI6/64" dev "$DP_CLI_VETH"

# Pre-create wg0 with a fixed listen port. bastiod's wgctrl manager keeps the
# port when it sets the private key, so the API endpoint below is stable.
ip netns exec "$DP_NS_GW" ip link add wg0 type wireguard
# Seed the same key the API will advertise. If the interface had no key,
# bastiod's ensureInterface would generate a different one and the client could
# never complete a handshake with the advertised public key.
DP_SERVER_KEY=$(wg genkey)
(umask 077; printf '%s\n' "$DP_SERVER_KEY" >"$E2E_BIN/wg0.key")
ip netns exec "$DP_NS_GW" "$E2E_BIN/wgclient" setkey \
  --iface wg0 --private-key "$DP_SERVER_KEY" --listen-port 51820 >/dev/null
e2e_assert "gateway WireGuard listens on the configured port" \
  test "$(ip netns exec "$DP_NS_GW" wg show wg0 listen-port)" = 51820

e2e_log "resource servers (allowed TCP/UDP, denied TCP/UDP)"
# High ports avoid Docker's host DNAT/proxy rules, which hijack 443/80/53/8080
# before traffic ever reaches the dummy resource address.
for spec in "$DP_RES_OK:44443" "$DP_RES_OK:48080" "$DP_RES_BAD:44443" \
  "$DP_RES_OTHER:44443" "$DP_RES_OTHER:48080" \
  "[$DP_RES_OK6]:44443" "[$DP_RES_OK6]:48080"; do
  python3 "$E2E_ROOT/e2e/dataplane/netprobe.py" serve "$spec" >>"$E2E_BIN/servers.log" 2>&1 &
  DP_SRV_PIDS+=($!)
done
for spec in "$DP_RES_OK:40053" "$DP_RES_OK:49999"; do
  python3 "$E2E_ROOT/e2e/dataplane/netprobe.py" serve --udp "$spec" >>"$E2E_BIN/servers.log" 2>&1 &
  DP_SRV_PIDS+=($!)
done

e2e_log "real bastiod (no dev mode) inside the gateway namespace"
dp_start_bastiod() {
  ip netns exec "$DP_NS_GW" env \
    BASTIO_SERVER_ADDR=:18081 \
    BASTIO_SERVER_PUBLIC_URL=https://bastio.test \
    BASTIO_TLS_UPSTREAM=1 \
    BASTIO_ADMIN_JWT_SECRET="$DP_ADMIN_JWT_SECRET" \
    BASTIO_ADMIN_EMAILS=alice@example.com \
    BASTIO_OIDC_ISSUER="$DP_IDP" \
    BASTIO_OIDC_CLIENT_ID=bastio \
    BASTIO_OIDC_CLIENT_SECRET=fake-client-secret \
    BASTIO_OIDC_ALLOW_INSECURE_ISSUER=1 \
    BASTIO_WG_INTERFACE=wg0 \
    BASTIO_WG_ENDPOINT="$DP_GW_IP:51820" \
    BASTIO_WG_SUBNET=10.42.0.0/24 \
    BASTIO_WG_KEY_FILE="$E2E_BIN/wg0.key" \
    BASTIO_ALLOW_WEAK_DB_PASSWORD=1 \
    BASTIO_DATABASE_URL="postgres://bastio:bastio@$DP_BR_IP:5432/$E2E_DB_NAME?sslmode=disable" \
    BASTIO_REDIS_ADDR="$DP_BR_IP:6379" \
    BASTIO_REDIS_DB="$E2E_REDIS_DB" \
    "$E2E_BIN/bastiod" >>"$E2E_BIN/bastiod.log" 2>&1 & DP_BASTIOD_PID=$!
}
dp_start_bastiod
e2e_wait_http "$DP_API/healthz"
e2e_assert "readyz (postgres + redis)" e2e_contains "$(curl -fsS "$DP_API/readyz")" '"status":"ready"'
e2e_assert "real WireGuard manager + nftables firewall selected" \
  e2e_contains "$(cat "$E2E_BIN/bastiod.log")" 'server public key'
e2e_truncate
e2e_admin_token_forget
e2e_seed_engineering

e2e_log "admin: allow TCP 44443 + UDP 40053 to 10.10.0.0/24"
cat >"$E2E_BIN/rule.json" <<'JSON'
{"name":"dp-allow","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/24"],"ports":[44443,40053],"protocols":["tcp","udp"],"dns":"10.42.0.1","full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule.json" "$DP_API/admin/rules" >/dev/null
e2e_assert "rule created" e2e_contains \
  "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" "$DP_API/admin/rules")" dp-allow
# A second rule with its own destination AND port. Merging the two rules into
# flat sets (the old behaviour) would open 10.10.0.0/24:48080 and
# 10.30.0.0/24:44443, which neither rule grants.
cat >"$E2E_BIN/rule-web.json" <<'JSON'
{"name":"dp-web","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.30.0.0/24"],"ports":[48080],"protocols":["tcp"],"full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-web.json" "$DP_API/admin/rules" >/dev/null

# dp_login <config-dir> <log>: run the real CLI in the client namespace. The
# browser half runs on the host (where curl lives); the CLI only redeems the
# one-time code, exactly like a headless user pasting it.
dp_login() {
  local cfg="$1" log="$2" code
  code=$(e2e_login_code "$DP_API" alice cli)
  [ -n "$code" ] || e2e_fail "no login code from the callback"
  ip netns exec "$DP_NS_CLI" env \
    XDG_CONFIG_HOME="$cfg" BASTIO_ALLOW_INSECURE_HTTP=1 BASTIO_API_URL="$DP_API" \
    "$E2E_BIN/bastio" login --code "$code" >"$log" 2>&1 \
    || e2e_fail "bastio login failed: $(cat "$log")"
  e2e_assert "Google login from the client namespace" e2e_contains "$(cat "$log")" 'Logged in'
}

e2e_log "Google login from the client namespace"
mkdir -p "$E2E_BIN/config-cli"
dp_login "$E2E_BIN/config-cli" "$E2E_BIN/login.log"
DP_TOKEN=$(XDG_CONFIG_HOME="$E2E_BIN/config-cli" e2e_access_token)

e2e_log "real session + real WireGuard peer"
DP_CLIENT_KEY=$(wg genkey)
DP_CLIENT_PUB=$(wg pubkey <<<"$DP_CLIENT_KEY")
DP_SESSION_CODE=$(curl -sS -o "$E2E_BIN/session.json" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $DP_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$DP_CLIENT_PUB\"}" "$DP_API/sessions")
[ "$DP_SESSION_CODE" = 200 ] || e2e_fail "session create returned $DP_SESSION_CODE: $(cat "$E2E_BIN/session.json")"
python3 -c '
import json, shlex
d = json.load(open("'"$E2E_BIN"'/session.json"))
for k, v in [
    ("DP_ASSIGNED", d["assigned_ip"]),
    ("DP_SERVERKEY", d["server_public_key"]),
    ("DP_ENDPOINT", d["endpoint"]),
    ("DP_ALLOWED", ",".join(d["allowed_ips"])),
    ("DP_IFACE", d["interface"]),
    ("DP_MTU", d["mtu"]),
]:
    print(f"{k}={shlex.quote(str(v))}")
' >"$E2E_BIN/session.env"
source "$E2E_BIN/session.env"
DP_CLIENT_IP=${DP_ASSIGNED%/*}
ip netns exec "$DP_NS_CLI" "$E2E_BIN/wgclient" up \
  --iface "$DP_IFACE" --address "$DP_ASSIGNED" --private-key "$DP_CLIENT_KEY" \
  --server-key "$DP_SERVERKEY" --endpoint "$DP_ENDPOINT" \
  --allowed "$DP_ALLOWED" --mtu "$DP_MTU"
# Split tunnel normally sends out-of-policy traffic outside the VPN. Route the
# denied destination into the tunnel anyway to prove the gateway enforces the
# policy server-side, not just by withholding a route from the client.
ip netns exec "$DP_NS_CLI" ip route add "$DP_RES_BAD/32" dev "$DP_IFACE"
if ! ip netns exec "$DP_NS_CLI" "$E2E_BIN/wgclient" status --iface "$DP_IFACE" --wait 15 \
    >"$E2E_BIN/status.json" 2>&1; then
  {
    echo "--- client status ---"; cat "$E2E_BIN/status.json"
    echo "--- gateway wg ---"; ip netns exec "$DP_NS_GW" wg show wg0
    echo "--- gateway addr/route ---"; ip netns exec "$DP_NS_GW" ip addr; ip netns exec "$DP_NS_GW" ip route
    echo "--- gateway udp sockets ---"; ip netns exec "$DP_NS_GW" ss -lnup 2>&1 || true
    echo "--- client route ---"; ip netns exec "$DP_NS_CLI" ip route
    echo "--- nft ---"; ip netns exec "$DP_NS_GW" nft list ruleset
  } >"$E2E_BIN/net-debug.txt" 2>&1
  e2e_fail "WireGuard handshake completed (see net-debug.txt)"
fi
e2e_pass "WireGuard handshake completed"
e2e_assert "gateway registered the client peer" \
  e2e_contains "$(ip netns exec "$DP_NS_GW" wg show wg0 peers)" "$DP_CLIENT_PUB"

e2e_log "live nftables policy for the leased address"
NFT=$(ip netns exec "$DP_NS_GW" nft list ruleset)
e2e_assert "nft allows only the policy ports/protocols" \
  e2e_contains "$NFT" 'tcp dport { 40053, 44443 }'
e2e_assert "nft allows UDP on the policy ports" \
  e2e_contains "$NFT" 'udp dport { 40053, 44443 }'
e2e_assert "nft drops any other traffic from the client" \
  e2e_contains "$NFT" "ip saddr $DP_CLIENT_IP drop"

e2e_log "data-plane enforcement"
e2e_assert "allowed TCP reaches the resource" dp_probe "$DP_RES_OK:44443"
e2e_assert "allowed UDP reaches the resource" dp_probe --udp "$DP_RES_OK:40053"
dp_expect_fail "TCP on a disallowed port is dropped" dp_probe "$DP_RES_OK:48080"
dp_expect_fail "UDP on a disallowed port is dropped" dp_probe --udp "$DP_RES_OK:49999"
dp_expect_fail "ICMP is dropped (protocol not allowed)" \
  ip netns exec "$DP_NS_CLI" ping -c 2 -W 2 "$DP_RES_OK"
dp_expect_fail "out-of-policy destination is dropped" dp_probe "$DP_RES_BAD:44443"
e2e_assert "second rule's own destination+port is allowed" dp_probe "$DP_RES_OTHER:48080"
dp_expect_fail "rule A's port is not opened on rule B's destination (no cross-product)" \
  dp_probe "$DP_RES_OTHER:44443"
dp_expect_fail "rule B's port is not opened on rule A's destination (no cross-product)" \
  dp_probe "$DP_RES_OK:48080"
e2e_assert "firewall default-drops the VPN interface" \
  e2e_contains "$(ip netns exec "$DP_NS_GW" nft list ruleset)" 'iifname "wg0" drop'

e2e_log "admin rule change re-applies the firewall for the active session"
# The client is NOT reconnected here. Without reconciling the server-side
# firewall on rule changes, the gateway keeps enforcing the old port set until
# the next connect even though /policy/stream would push new routes.
DP_RULE_ID=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" "$DP_API/admin/rules" |
  python3 -c 'import json,sys; print(next(r["id"] for r in json.load(sys.stdin) if r.get("name")=="dp-allow"))')
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" \
  "$DP_API/admin/rules/$DP_RULE_ID" >/dev/null
cat >"$E2E_BIN/rule2.json" <<'JSON'
{"name":"dp-allow-changed","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/24"],"ports":[48080],"protocols":["tcp"],"dns":"10.42.0.1","full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule2.json" "$DP_API/admin/rules" >/dev/null
NFT2=$(ip netns exec "$DP_NS_GW" nft list ruleset)
# nft prints a single-element set without braces ("tcp dport 48080 accept").
e2e_assert "nft re-applied the new port set for the live peer (rule A + rule B)" \
  test "$(grep -c 'tcp dport 48080 accept' <<<"$NFT2")" = 2
e2e_assert "nft removed the old TCP port set" \
  e2e_not_contains "$NFT2" 'tcp dport { 40053, 44443 }'
e2e_assert "nft removed the old UDP rule" \
  e2e_not_contains "$NFT2" 'udp dport { 40053, 44443 }'
dp_expect_fail "old allowed port is now dropped without reconnect" dp_probe "$DP_RES_OK:44443"
e2e_assert "new allowed port reaches the resource without reconnect" dp_probe "$DP_RES_OK:48080"
dp_expect_fail "UDP is now dropped without reconnect" dp_probe --udp "$DP_RES_OK:40053"

e2e_log "restart resync: bastiod restarts, the live client must stay filtered"
# WireGuard peers survive a bastiod restart in the kernel, the firewall's
# in-memory client list does not. Without a resync on start the first apply
# after the restart rebuilds the ruleset from scratch and every earlier client
# is unfiltered (policy accept). Also plant a WireGuard peer that has no
# database row: the resync must remove it.
kill "$DP_BASTIOD_PID" 2>/dev/null; wait "$DP_BASTIOD_PID" 2>/dev/null || true
DP_GHOST_PUB=$(wg genkey | wg pubkey)
ip netns exec "$DP_NS_GW" wg set wg0 peer "$DP_GHOST_PUB" allowed-ips 10.42.0.99/32
ip netns exec "$DP_NS_GW" nft flush ruleset
e2e_assert "firewall state is gone while bastiod is down" dp_no_firewall
dp_start_bastiod
e2e_wait_http "$DP_API/healthz"
e2e_assert "resync restored the live client's rules" \
  e2e_contains "$(ip netns exec "$DP_NS_GW" nft list ruleset)" "ip saddr $DP_CLIENT_IP drop"
e2e_assert "resync restored the default drop for the VPN interface" \
  e2e_contains "$(ip netns exec "$DP_NS_GW" nft list ruleset)" 'iifname "wg0" drop'
e2e_assert "resync removed the WireGuard peer that has no database row" \
  e2e_not_contains "$(ip netns exec "$DP_NS_GW" wg show wg0 peers)" "$DP_GHOST_PUB"
e2e_assert "resync kept the live client's peer" \
  e2e_contains "$(ip netns exec "$DP_NS_GW" wg show wg0 peers)" "$DP_CLIENT_PUB"
dp_expect_fail "out-of-policy destination still dropped after the restart" dp_probe "$DP_RES_BAD:44443"
e2e_assert "allowed destination still reachable after the restart" dp_probe "$DP_RES_OK:48080"
# A second client connecting after the restart must not wipe the first one.
mkdir -p "$E2E_BIN/config-cli2"
dp_login "$E2E_BIN/config-cli2" "$E2E_BIN/login2.log"
DP_TOKEN2=$(XDG_CONFIG_HOME="$E2E_BIN/config-cli2" e2e_access_token)
DP_CLIENT2_PUB=$(wg genkey | wg pubkey)
CODE=$(curl -sS -o "$E2E_BIN/session2.json" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $DP_TOKEN2" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$DP_CLIENT2_PUB\"}" "$DP_API/sessions")
e2e_assert "second client connects after the restart" test "$CODE" = 200
DP_CLIENT2_IP=$(python3 -c 'import json; print(json.load(open("'"$E2E_BIN"'/session2.json"))["assigned_ip"].split("/")[0])')
NFT_R=$(ip netns exec "$DP_NS_GW" nft list ruleset)
e2e_assert "first client still has its rules after the second connect" \
  e2e_contains "$NFT_R" "ip saddr $DP_CLIENT_IP drop"
e2e_assert "second client has its rules too" e2e_contains "$NFT_R" "ip saddr $DP_CLIENT2_IP drop"
dp_expect_fail "first client still cannot reach the denied destination" dp_probe "$DP_RES_BAD:44443"
curl -fsS -X DELETE -H "Authorization: Bearer $DP_TOKEN2" "$DP_API/sessions/current" >/dev/null

e2e_log "disconnect removes peer + firewall + lease"
# The CLI sends the leased key/IP it owns; the server verifies them against
# the caller's session before tearing anything down.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE \
  -H "Authorization: Bearer $DP_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$DP_CLIENT_PUB\",\"assigned_ip\":\"$DP_CLIENT_IP\"}" \
  "$DP_API/sessions/current")
e2e_assert "disconnect accepted" test "$CODE" = 200
e2e_assert "gateway peer removed" dp_no_peer
e2e_assert "client firewall rules removed" dp_no_firewall
e2e_assert "no peer or lease left in the store" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0
ip netns exec "$DP_NS_CLI" "$E2E_BIN/wgclient" down --iface "$DP_IFACE"
e2e_assert "client interface removed" \
  test -z "$(ip netns exec "$DP_NS_CLI" ip link show "$DP_IFACE" 2>/dev/null)"

e2e_log "full tunnel: default route + preserved endpoint on a live client"
# Replace the split-tunnel rule with a full-tunnel one. The client must route
# 0.0.0.0/0 through wg0 while keeping the WG endpoint reachable outside it, and
# the gateway must allow destinations that are not named in the rule.
DP_RULE_ID=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" "$DP_API/admin/rules" |
  python3 -c 'import json,sys; print(next(r["id"] for r in json.load(sys.stdin) if r.get("name")=="dp-allow-changed"))')
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" \
  "$DP_API/admin/rules/$DP_RULE_ID" >/dev/null
DP_WEB_ID=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" "$DP_API/admin/rules" |
  python3 -c 'import json,sys; print(next(r["id"] for r in json.load(sys.stdin) if r.get("name")=="dp-web"))')
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" \
  "$DP_API/admin/rules/$DP_WEB_ID" >/dev/null
cat >"$E2E_BIN/rule-full.json" <<'JSON'
{"name":"dp-full","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/24"],"ports":[44443],"protocols":["tcp"],"dns":"10.42.0.1","full_tunnel":true}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-full.json" "$DP_API/admin/rules" >/dev/null
# a higher-priority deny must still bite under full tunnel (the flat
# destination set is 0.0.0.0/0 and cannot shrink).
cat >"$E2E_BIN/rule-deny.json" <<'JSON'
{"name":"dp-deny-bad","priority":100,"effect":"deny","subjects":{"groups":["engineering"]},"destinations":["10.20.0.0/16"],"full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-deny.json" "$DP_API/admin/rules" >/dev/null

# Disconnect revoked the previous session, so sign in again.
dp_login "$E2E_BIN/config-cli" "$E2E_BIN/login-full.log"
DP_TOKEN=$(XDG_CONFIG_HOME="$E2E_BIN/config-cli" e2e_access_token)

DP_CLIENT_KEY=$(wg genkey)
DP_CLIENT_PUB=$(wg pubkey <<<"$DP_CLIENT_KEY")
DP_SESSION_CODE=$(curl -sS -o "$E2E_BIN/session-full.json" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $DP_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$DP_CLIENT_PUB\"}" "$DP_API/sessions")
[ "$DP_SESSION_CODE" = 200 ] || e2e_fail "full-tunnel session create returned $DP_SESSION_CODE: $(cat "$E2E_BIN/session-full.json")"
e2e_assert "full tunnel advertises both default routes" python3 -c \
  'import json,sys; d=json.load(open(sys.argv[1])); assert "0.0.0.0/0" in d["allowed_ips"] and "::/0" in d["allowed_ips"]' \
  "$E2E_BIN/session-full.json"
python3 -c '
import json, shlex
d = json.load(open("'"$E2E_BIN"'/session-full.json"))
for k, v in [
    ("DP_ASSIGNED", d["assigned_ip"]),
    ("DP_ASSIGNED_IPV6", d["assigned_ipv6"]),
    ("DP_SERVERKEY", d["server_public_key"]),
    ("DP_ENDPOINT", d["endpoint"]),
    ("DP_ALLOWED", ",".join(d["allowed_ips"])),
    ("DP_IFACE", d["interface"]),
    ("DP_MTU", d["mtu"]),
]:
    print(f"{k}={shlex.quote(str(v))}")
' >"$E2E_BIN/session-full.env"
source "$E2E_BIN/session-full.env"
DP_CLIENT_IP=${DP_ASSIGNED%/*}
DP_CLIENT_IP6=${DP_ASSIGNED_IPV6%/*}
e2e_assert "server assigns a derived peer IPv6 address" \
  test -n "$DP_CLIENT_IP6"

# Pin the endpoint outside the tunnel before installing the default route.
ip netns exec "$DP_NS_CLI" ip route replace "$DP_GW_IP/32" dev "$DP_CLI_VETH"
ip netns exec "$DP_NS_CLI" "$E2E_BIN/wgclient" up \
  --iface "$DP_IFACE" --address "$DP_ASSIGNED" --address6 "$DP_ASSIGNED_IPV6" \
  --private-key "$DP_CLIENT_KEY" --server-key "$DP_SERVERKEY" --endpoint "$DP_ENDPOINT" \
  --allowed "$DP_ALLOWED" --mtu "$DP_MTU"
ip netns exec "$DP_NS_CLI" ip -6 route replace default dev "$DP_IFACE"
# Install the default route explicitly via the WG interface (the helper's
# netlink route for 0.0.0.0/0 is not visible in this namespace), then remove
# the veth default. The endpoint host route above keeps encrypted packets
# reaching the gateway outside the tunnel.
ip netns exec "$DP_NS_CLI" ip route replace default dev "$DP_IFACE" scope link
# The kernel may already have dropped the old default when the new one was
# installed; tolerate ESRCH here and assert the effective route below instead.
ip netns exec "$DP_NS_CLI" ip route del default via "$DP_BR_IP" dev "$DP_CLI_VETH" 2>/dev/null || true
if ! ip netns exec "$DP_NS_CLI" "$E2E_BIN/wgclient" status --iface "$DP_IFACE" --wait 15 \
    >"$E2E_BIN/status-full.json" 2>&1; then
  e2e_fail "full-tunnel WireGuard handshake (see status-full.json)"
fi
e2e_pass "full-tunnel WireGuard handshake"
EP_ROUTE=$(ip netns exec "$DP_NS_CLI" ip route get "$DP_GW_IP")
e2e_assert "endpoint host route preserved under full tunnel" \
  e2e_contains "$EP_ROUTE" "dev $DP_CLI_VETH"
DEFAULT_ROUTE=$(ip netns exec "$DP_NS_CLI" ip route get "$DP_RES_BAD")
e2e_assert "default route goes through the tunnel" e2e_contains "$DEFAULT_ROUTE" "dev $DP_IFACE"
DEFAULT_ROUTE6=$(ip netns exec "$DP_NS_CLI" ip -6 route get "$DP_RES_OK6")
e2e_assert "IPv6 default route goes through the tunnel" \
  e2e_contains "$DEFAULT_ROUTE6" "dev $DP_IFACE"

NFT_FULL=$(ip netns exec "$DP_NS_GW" nft list ruleset)
e2e_assert "full-tunnel nft set covers every IPv4 destination" \
  e2e_contains "$NFT_FULL" 'elements = { 0.0.0.0/0 }'
e2e_assert "full tunnel still enforces the rule's ports" \
  e2e_contains "$NFT_FULL" 'tcp dport 44443 accept'
e2e_assert "ip6 table enforces the peer's IPv6 source" \
  e2e_contains "$NFT_FULL" "ip6 saddr $DP_CLIENT_IP6 ip6 daddr"
e2e_assert "ip6 set covers every IPv6 destination" \
  e2e_contains "$NFT_FULL" 'elements = { ::/0 }'
DP_SET6="bastio_$(printf '%s' "$DP_CLIENT_IP6" | tr '.:/' '___')_0"
e2e_assert "ip6 table enforces the rule's ports" \
  e2e_contains "$NFT_FULL" "ip6 daddr @$DP_SET6 tcp dport 44443 accept"
e2e_assert "destination not named in the rule reaches the resource through the tunnel" \
  dp_probe "$DP_RES_OTHER:44443"
dp_expect_fail "full tunnel + deny: the denied CIDR is dropped" dp_probe "$DP_RES_BAD:44443"
e2e_assert "nft renders the deny as a drop before the full-tunnel accept" \
  e2e_contains "$NFT_FULL" 'elements = { 10.20.0.0/16 }'
dp_expect_fail "disallowed port is still dropped under full tunnel" dp_probe "$DP_RES_OK:48080"
e2e_assert "allowed IPv6 destination reaches the resource through the tunnel" \
  dp_probe "[$DP_RES_OK6]:44443"
dp_expect_fail "disallowed IPv6 port is dropped by the ip6 table" \
  dp_probe "[$DP_RES_OK6]:48080"

e2e_log "full-tunnel disconnect removes peer + firewall + lease"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE \
  -H "Authorization: Bearer $DP_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$DP_CLIENT_PUB\",\"assigned_ip\":\"$DP_CLIENT_IP\"}" \
  "$DP_API/sessions/current")
e2e_assert "full-tunnel disconnect accepted" test "$CODE" = 200
e2e_assert "full-tunnel peer removed" dp_no_peer
e2e_assert "full-tunnel firewall rules removed" dp_no_firewall
e2e_assert "no peer or lease left after full tunnel" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0
ip netns exec "$DP_NS_CLI" "$E2E_BIN/wgclient" down --iface "$DP_IFACE"

e2e_log "sudo semantics: a root connect uses the invoking user's files"
# Back to split tunnel so the CLI connect below does not rewrite routes in the
# client namespace.
for rule in dp-full dp-deny-bad; do
  RULE_ID=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" "$DP_API/admin/rules" |
    python3 -c 'import json,sys; name=sys.argv[1]; print(next((r["id"] for r in json.load(sys.stdin) if r.get("name")==name), ""))' "$rule")
  [ -z "$RULE_ID" ] || curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" \
    "$DP_API/admin/rules/$RULE_ID" >/dev/null
done
cat >"$E2E_BIN/rule-sudo.json" <<'JSON'
{"name":"dp-sudo-allow","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/24"],"ports":[44443],"protocols":["tcp"],"full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token "$DP_API")" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-sudo.json" "$DP_API/admin/rules" >/dev/null

# A throwaway local account (removed below and in dp_teardown) stands in for
# the desktop user who runs `sudo bastio connect`.
DP_SUDO_USER="bastio-dp-$$"
DP_SUDO_HOME="$E2E_BIN/sudo-home"
chmod 0755 "$E2E_BIN"
mkdir -p "$DP_SUDO_HOME" "$E2E_BIN/root-home"
useradd -M -d "$DP_SUDO_HOME" -s /bin/sh "$DP_SUDO_USER" \
  || e2e_fail "cannot create the throwaway test user"
DP_SUDO_UID=$(id -u "$DP_SUDO_USER")
DP_SUDO_GID=$(id -g "$DP_SUDO_USER")
chown "$DP_SUDO_UID:$DP_SUDO_GID" "$DP_SUDO_HOME"
DP_CFG="$DP_SUDO_HOME/.config/bastio"

dp_as_user() {
  local home="$1"; shift
  ip netns exec "$DP_NS_CLI" setpriv --reuid="$DP_SUDO_UID" --regid="$DP_SUDO_GID" --clear-groups \
    env HOME="$home" XDG_CONFIG_HOME= BASTIO_ALLOW_INSECURE_HTTP=1 BASTIO_API_URL="$DP_API" "$@"
}

# Sign in as the user, with the file fallback so the root connect below can
# read the token (root cannot open the user's desktop keyring).
DP_CODE=$(e2e_login_code "$DP_API" alice cli)
dp_as_user "$DP_SUDO_HOME" env BASTIO_KEYCHAIN=file "$E2E_BIN/bastio" login --code "$DP_CODE" \
  >"$E2E_BIN/sudo-login.log" 2>&1 \
  || e2e_fail "user login failed: $(cat "$E2E_BIN/sudo-login.log")"
e2e_assert "the test user signs in without sudo" e2e_contains "$(cat "$E2E_BIN/sudo-login.log")" 'Logged in'

# The persistent file backend is what makes `sudo connect` read the same
# token the user's login wrote, instead of a separate keyring copy (C3).
DP_MARKER="$DP_CFG/keychain-backend"
e2e_assert "the file keychain backend is persisted" test -f "$DP_MARKER"
e2e_assert "the backend marker says file" test "$(cat "$DP_MARKER")" = file
e2e_assert "the backend marker is owned by the user"   test "$(stat -c '%u:%g' "$DP_MARKER")" = "$DP_SUDO_UID:$DP_SUDO_GID"

# Root connect with SUDO_USER/SUDO_UID/SUDO_GID, root's own HOME and an
# XDG_CONFIG_HOME pointing outside the user's home. Root must ignore XDG and
# use the invoking user's config (C1); an evil XDG must stay untouched.
EVIL_XDG="$E2E_BIN/evil-xdg"
mkdir -p "$EVIL_XDG"
chmod 0700 "$EVIL_XDG"
ip netns exec "$DP_NS_CLI" env \
  SUDO_USER="$DP_SUDO_USER" SUDO_UID="$DP_SUDO_UID" SUDO_GID="$DP_SUDO_GID" \
  HOME="$E2E_BIN/root-home" XDG_CONFIG_HOME="$EVIL_XDG" \
  BASTIO_ALLOW_INSECURE_HTTP=1 BASTIO_API_URL="$DP_API" \
  "$E2E_BIN/bastio" connect >"$E2E_BIN/sudo-connect.log" 2>&1 \
  || e2e_fail "sudo connect failed: $(cat "$E2E_BIN/sudo-connect.log")"
e2e_assert "sudo connect establishes the tunnel" e2e_contains "$(cat "$E2E_BIN/sudo-connect.log")" 'Connected'
e2e_assert "sudo connect never writes root's config directory" \
  test ! -e "$E2E_BIN/root-home/.config/bastio"
e2e_assert "sudo connect ignores an XDG_CONFIG_HOME outside the user's home" \
  test ! -e "$EVIL_XDG/bastio"

# The root-only teardown record must exist, be 0600 root:root, and never be in
# the user's writable config directory.
DP_PRIV="/run/bastio/$DP_SUDO_UID/session.json"
e2e_assert "root connect writes the privileged teardown record" test -f "$DP_PRIV"
e2e_assert "the privileged record is owned by root" \
  test "$(stat -c '%u:%g' "$DP_PRIV")" = 0:0
e2e_assert "the privileged record is 0600" test "$(stat -c '%a' "$DP_PRIV")" = 600

for f in state.json wg.key wg.conf refresh-token; do
  e2e_assert "$f exists in the invoking user's config" test -f "$DP_CFG/$f"
  e2e_assert "$f is owned by the invoking user" \
    test "$(stat -c '%u:%g' "$DP_CFG/$f")" = "$DP_SUDO_UID:$DP_SUDO_GID"
  e2e_assert "$f is 0600" test "$(stat -c '%a' "$DP_CFG/$f")" = 600
done
e2e_assert "the config directory is owned by the invoking user" \
  test "$(stat -c '%u:%g' "$DP_CFG")" = "$DP_SUDO_UID:$DP_SUDO_GID"
DP_SUDO_PUB=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["public_key"])' "$DP_CFG/state.json")
e2e_assert "no root-owned file was left behind" \
  test -z "$(find "$DP_CFG" -user 0 -print -quit)"

# `sudo bastio login` must refuse (it would write root-owned tokens).
SUDO_LOGIN=$(ip netns exec "$DP_NS_CLI" env \
  SUDO_USER="$DP_SUDO_USER" SUDO_UID="$DP_SUDO_UID" SUDO_GID="$DP_SUDO_GID" \
  HOME="$E2E_BIN/root-home" BASTIO_ALLOW_INSECURE_HTTP=1 BASTIO_API_URL="$DP_API" \
  "$E2E_BIN/bastio" login --no-browser --code irrelevant 2>&1 || true)
printf '%s\n' "$SUDO_LOGIN"
e2e_assert "sudo login is refused" e2e_contains "$SUDO_LOGIN" 'must run as'
e2e_assert "the refusal keeps the user's token owner" \
  test "$(stat -c '%u:%g' "$DP_CFG/refresh-token")" = "$DP_SUDO_UID:$DP_SUDO_GID"

# Force an expired access token as the user: the following status must rotate
# the refresh token through the user's own 0600 files, not fail on permissions.
dp_as_user "$DP_SUDO_HOME" python3 - "$DP_CFG/state.json" <<'PY'
import json, sys
path = sys.argv[1]
state = json.load(open(path))
state["expires_at"] = "2000-01-01T00:00:00Z"
json.dump(state, open(path, "w"))
PY
DP_STATUS_JSON=$(dp_as_user "$DP_SUDO_HOME" "$E2E_BIN/bastio" status --json 2>"$E2E_BIN/sudo-status.err") \
  || e2e_fail "non-root status failed: $(cat "$E2E_BIN/sudo-status.err")"
e2e_assert "non-root status reads and refreshes the user's state" \
  python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["connected"] is True' <<<"$DP_STATUS_JSON"
e2e_assert "the rotated refresh token is still owned by the user" \
  test "$(stat -c '%u:%g' "$DP_CFG/refresh-token")" = "$DP_SUDO_UID:$DP_SUDO_GID"
e2e_assert "the rotated state is still owned by the user" \
  test "$(stat -c '%u:%g' "$DP_CFG/state.json")" = "$DP_SUDO_UID:$DP_SUDO_GID"

# A non-root disconnect must fail before revoking or clearing anything while
# the device is up (M4); root owns the teardown.
if DP_DISC=$(dp_as_user "$DP_SUDO_HOME" "$E2E_BIN/bastio" disconnect 2>&1); then
  e2e_fail "non-root disconnect succeeded while the tunnel was up"
fi
printf '%s\n' "$DP_DISC"
e2e_assert "non-root disconnect requires sudo" e2e_contains "$DP_DISC" 'sudo bastio disconnect'
e2e_assert "non-root disconnect keeps the connection record" python3 -c \
  'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("connected") is True and d.get("public_key")' \
  "$DP_CFG/state.json"
e2e_assert "non-root disconnect leaves the device for root" \
  bash -c "ip netns exec \"$DP_NS_CLI\" ip link show wg0 >/dev/null"

# Tampered user state (eth0 + fake original gateway) without the root-owned
# record must be refused: root deletes no link and rewrites no default route.
cp -p "$DP_PRIV" "$E2E_BIN/priv.backup"
cp -p "$DP_CFG/state.json" "$E2E_BIN/state.backup"
rm -f "$DP_PRIV"
python3 - "$DP_CFG/state.json" <<'PY'
import json, sys
path = sys.argv[1]
state = json.load(open(path))
state["interface"] = "eth0"
state["profiles"] = [{
    "index": 0, "interface": "eth0", "public_key": state.get("public_key", ""),
    "assigned_ip": state.get("assigned_ip", ""), "orig_gateway4": "10.99.0.1",
    "orig_dev4": "dp-cli-veth",
}]
json.dump(state, open(path, "w"))
PY
ip netns exec "$DP_NS_CLI" ip link add eth0 type dummy
ip netns exec "$DP_NS_CLI" ip link set eth0 up
ip netns exec "$DP_NS_CLI" ip route replace default dev eth0
ROUTE_BEFORE=$(ip netns exec "$DP_NS_CLI" ip route show default)
if TAMPER=$(ip netns exec "$DP_NS_CLI" env \
    SUDO_USER="$DP_SUDO_USER" SUDO_UID="$DP_SUDO_UID" SUDO_GID="$DP_SUDO_GID" \
    HOME="$E2E_BIN/root-home" BASTIO_ALLOW_INSECURE_HTTP=1 BASTIO_API_URL="$DP_API" \
    "$E2E_BIN/bastio" disconnect 2>&1); then
  e2e_fail "root disconnect acted on tampered state"
fi
printf '%s\n' "$TAMPER"
e2e_assert "root disconnect refuses tampered state without the privileged record" \
  e2e_contains "$TAMPER" 'root-owned session record'
e2e_assert "the refusal names the sudo cleanup" e2e_contains "$TAMPER" 'sudo ip link del eth0'
e2e_assert "root did not delete the tampered interface" \
  bash -c "ip netns exec \"$DP_NS_CLI\" ip link show eth0 >/dev/null"
e2e_assert "root did not rewrite the default route" \
  test "$(ip netns exec "$DP_NS_CLI" ip route show default)" = "$ROUTE_BEFORE"
ip netns exec "$DP_NS_CLI" ip route del default dev eth0 2>/dev/null || true
ip netns exec "$DP_NS_CLI" ip link del eth0 2>/dev/null || true

# Restore the real records; the verified root teardown uses only the root-owned
# record, never the user state, and finishes the job.
cp -p "$E2E_BIN/state.backup" "$DP_CFG/state.json"
mkdir -p "$(dirname "$DP_PRIV")"
cp -p "$E2E_BIN/priv.backup" "$DP_PRIV"
ROOT_DISC=$(ip netns exec "$DP_NS_CLI" env \
  SUDO_USER="$DP_SUDO_USER" SUDO_UID="$DP_SUDO_UID" SUDO_GID="$DP_SUDO_GID" \
  HOME="$E2E_BIN/root-home" BASTIO_ALLOW_INSECURE_HTTP=1 BASTIO_API_URL="$DP_API" \
  "$E2E_BIN/bastio" disconnect 2>&1) \
  || e2e_fail "root disconnect failed: $ROOT_DISC"
printf '%s\n' "$ROOT_DISC"
e2e_assert "root disconnect revokes the session" e2e_contains "$ROOT_DISC" 'Disconnected'
e2e_assert "root disconnect removes the device" \
  test -z "$(ip netns exec "$DP_NS_CLI" ip link show wg0 2>/dev/null)"
e2e_assert "root disconnect clears the connection record" python3 -c \
  'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("public_key","")=="" and d.get("connected") is False' \
  "$DP_CFG/state.json"
e2e_assert "root disconnect removes the privileged record" test ! -e "$DP_PRIV"
e2e_assert "root disconnect removed the peer" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE public_key='$DP_SUDO_PUB';")" = 0
e2e_assert "root disconnect released the lease" \
  test -z "$(e2e_redis --scan --pattern 'iplease:*')"

userdel "$DP_SUDO_USER" || e2e_fail "cannot remove the throwaway test user"
DP_SUDO_USER=""

printf '\n=== ALL DATA-PLANE E2E CHECKS PASSED ===\n'
