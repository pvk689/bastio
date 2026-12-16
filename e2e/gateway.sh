#!/usr/bin/env bash
# shellcheck disable=SC2034 # E2E_NAME and BASTIO_PID are read by the sourced lib.sh and its EXIT trap
# Multi-gateway path: registration, region preference, round-robin,
# destination-aware session profiles, command delivery + ack, and fallback
# to the embedded gateway.
set -euo pipefail
E2E_NAME=gateway
source "$(dirname "$0")/lib.sh"
trap e2e_teardown EXIT

# All state below is on the E2E DB/Redis index/ports from lib.sh. Never use the
# dev database or flush the shared Redis instance.
e2e_redis() {
  if [ "${BASTIO_E2E_EXTERNAL:-0}" = "1" ] && command -v redis-cli >/dev/null 2>&1; then
    local addr="${BASTIO_REDIS_ADDR:-localhost:6379}" host port
    host="${addr%:*}"; port="${addr##*:}"
    redis-cli -h "$host" -p "$port" -n "${BASTIO_REDIS_DB:-2}" "$@"
  else
    docker compose -f "$COMPOSE" exec -T redis redis-cli -n "${BASTIO_REDIS_DB:-2}" "$@"
  fi
}

# Registration validation is a client error; accept the two common codes.
e2e_bad_request() { [ "$1" = 400 ] || [ "$1" = 422 ]; }

e2e_assert_full_tunnel_profile() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); ps=d["profiles"]; assert len(ps)==1; assert "0.0.0.0/0" in ps[0]["allowed_ips"]' "$1"
}

# e2e_assert_selected_profiles <sessions.json> <name=cidr|cidr,...>
# Exact profile set and exact AllowedIPs per gateway; used by the selection
# tests so a dropped destination cannot silently reappear somewhere else.
e2e_assert_selected_profiles() {
  python3 - "$1" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
expected = {}
for item in sys.argv[2].split(","):
    name, cidrs = item.split("=", 1)
    expected[name] = [c for c in cidrs.split("|") if c]
ps = d.get("profiles")
assert isinstance(ps, list), ps
assert len(ps) == len(expected), "expected %d profiles, got %r" % (len(expected), ps)
by_name = {p["gateway_name"]: p for p in ps}
assert set(by_name) == set(expected), "gateways = %r" % sorted(by_name)
assert d.get("selection") is True, "selection capability marker missing"
for name, cidrs in expected.items():
    p = by_name[name]
    assert sorted(p["allowed_ips"]) == sorted(cidrs), (name, p["allowed_ips"], cidrs)
    assert p["assigned_ip"].endswith("/32"), p["assigned_ip"]
    assert p["assigned_ipv6"].endswith("/128"), p["assigned_ipv6"]
    if name == "embedded":
        assert p["gateway_id"] == "", p["gateway_id"]
    else:
        assert p["gateway_id"], p["gateway_id"]
PY
}

# e2e_set_auto <gateway-name> <true|false> — admin API toggle.
e2e_set_auto() {
  local id
  id=$(e2e_sql "SELECT id::text FROM gateways WHERE name='$1';")
  [ -n "$id" ] || e2e_fail "no gateway $1"
  curl -fsS -X PUT -H "Authorization: Bearer $(e2e_admin_token)" \
    -H 'Content-Type: application/json' -d "{\"auto_connect\":$2}" \
    "$BASTIO_API_URL/admin/gateways/$id" >/dev/null
}

e2e_log "build + services"
pkill -f "$E2E_BIN/(bastiod|fakeidp|bastiogw)" 2>/dev/null || true
e2e_build
# Keep identity token files on purpose: after the DB truncate they are stale,
# so registration exercises the bootstrap fallback/recovery path.
e2e_services_up

e2e_start_fakeidp

export BASTIO_OIDC_ISSUER=http://localhost:8089
export BASTIO_OIDC_CLIENT_ID=bastio
export BASTIO_OIDC_CLIENT_SECRET=fake-client-secret
export BASTIO_ADMIN_EMAILS=alice@example.com
export BASTIO_DEV_MODE=1
export BASTIO_GATEWAY_BOOTSTRAP_TOKEN=gw-bootstrap
export BASTIO_GATEWAY_REGION=ap
export BASTIO_DATABASE_URL="${BASTIO_DATABASE_URL:-postgres://bastio:bastio@localhost:5432/$E2E_DB_NAME?sslmode=disable}"
export BASTIO_REDIS_ADDR="${BASTIO_REDIS_ADDR:-localhost:6379}"
export BASTIO_REDIS_DB="${BASTIO_REDIS_DB:-$E2E_REDIS_DB}"
export BASTIO_SERVER_ADDR="${BASTIO_SERVER_ADDR:-:18081}"
export XDG_CONFIG_HOME="$E2E_BIN/config"
export BASTIO_API_URL="http://localhost:${BASTIO_SERVER_ADDR##*:}"
export BASTIO_SERVER_PUBLIC_URL="$BASTIO_API_URL"

"$E2E_BIN/bastiod" >"$E2E_BIN/bastiod.log" 2>&1 & BASTIO_PID=$!
e2e_wait_http "$BASTIO_API_URL/healthz"
e2e_truncate
e2e_admin_token_forget
# Rules below use the local engineering group; alice gets no groups from Google.
e2e_seed_engineering

e2e_log "register three gateway agents (two in region ap, one in us)"
# All three are healthy here; the full-tunnel rule below uses Select so region
# preference and round-robin stay observable before the destination phase.
for spec in \
  "sg-1|ap|sg1.example.com:51820|10.43.0.0/24|10.10.0.0/16" \
  "sg-2|ap|sg2.example.com:51820|10.44.0.0/24|10.10.0.0/16" \
  "us-1|us|us1.example.com:51820|10.45.0.0/24|10.10.0.0/16"; do
  IFS='|' read -r name region endpoint subnet destinations <<<"$spec"
  BASTIO_GW_CONTROL_URL="$BASTIO_API_URL" \
  BASTIO_GW_TOKEN=gw-bootstrap \
  BASTIO_GW_NAME="$name" BASTIO_GW_REGION="$region" \
  BASTIO_GW_ENDPOINT="$endpoint" BASTIO_GW_SUBNET="$subnet" \
  BASTIO_GW_DESTINATIONS="$destinations" \
  BASTIO_GW_DRY_RUN=1 BASTIO_GW_KEY_FILE="$E2E_BIN/$name.key" \
  BASTIO_GW_TOKEN_FILE="$E2E_BIN/$name.token" \
    "$E2E_BIN/bastiogw" >"$E2E_BIN/$name.log" 2>&1 &
  case "$name" in
    sg-1) GW1_PID=$! ;;
    sg-2) GW2_PID=$! ;;
    us-1) GW3_PID=$! ;;
  esac
done
sleep 3

GWS=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways")
GWCOUNT=$(e2e_sql "SELECT count(*) FROM gateways;")
printf 'gateway count: [%s]\n' "$GWCOUNT"
e2e_assert "three gateways registered" test "$GWCOUNT" = 3
e2e_assert "region ap listed" e2e_contains "$GWS" '"Region":"ap"'
e2e_assert "region us listed" e2e_contains "$GWS" '"Region":"us"'
e2e_assert "agents online" e2e_contains "$GWS" '"Status":"online"'
e2e_assert "destination CIDRs stored in DB" e2e_contains \
  "$(e2e_sql "SELECT destinations::text FROM gateways WHERE name='sg-1';")" '10.10.0.0/16'
e2e_assert "destination CIDRs exposed by admin API" e2e_contains "$GWS" '10.10.0.0/16'

e2e_log "auto_connect is a sticky admin decision; agent re-registration keeps it"
e2e_set_auto sg-1 true
e2e_set_auto sg-2 true
e2e_set_auto us-1 false
e2e_assert "sg-1 auto connect stored" test "$(e2e_sql "SELECT auto_connect FROM gateways WHERE name='sg-1';")" = t
e2e_assert "us-1 auto connect stays off" test "$(e2e_sql "SELECT auto_connect FROM gateways WHERE name='us-1';")" = f
e2e_assert "admin API returns auto_connect" e2e_contains \
  "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways")" '"AutoConnect":true'
e2e_assert "auto_connect toggle is audited" \
  test "$(e2e_sql "SELECT count(*) FROM audit_events WHERE action='gateway.auto_connect';")" = 3
# An identity-token re-registration must not clear or set the flag.
GW1_TOKEN=$(tr -d '\n' <"$E2E_BIN/sg-1.token")
GW1_KEY=$(e2e_sql "SELECT public_key FROM gateways WHERE name='sg-1';")
RE_REG_CODE=$(curl -s -o "$E2E_BIN/rereg.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $GW1_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"sg-1\",\"region\":\"ap\",\"endpoint\":\"sg1.example.com:51820\",\"public_key\":\"$GW1_KEY\",\"subnet\":\"10.43.0.0/24\",\"interface\":\"wg0\",\"destinations\":[\"10.10.0.0/16\"]}" \
  "$BASTIO_API_URL/gateway/register")
e2e_assert "identity re-registration accepted" test "$RE_REG_CODE" = 200
e2e_assert "re-registration did not overwrite auto_connect" \
  test "$(e2e_sql "SELECT auto_connect FROM gateways WHERE name='sg-1';")" = t
e2e_assert "re-registration did not enable it on us-1" \
  test "$(e2e_sql "SELECT auto_connect FROM gateways WHERE name='us-1';")" = f

e2e_log "invalid destination CIDR is rejected at registration"
BAD_KEY=$(openssl rand 32 | base64 -w0)
BAD_CODE=$(curl -s -o "$E2E_BIN/badgw.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer gw-bootstrap" -H 'Content-Type: application/json' \
  -d "{\"name\":\"bad-gw\",\"region\":\"ap\",\"endpoint\":\"bad.example.com:51820\",\"subnet\":\"10.99.0.0/24\",\"interface\":\"wg0\",\"public_key\":\"$BAD_KEY\",\"destinations\":[\"not-a-cidr\"]}" \
  "$BASTIO_API_URL/gateway/register")
printf 'invalid CIDR registration HTTP status: [%s]\n' "$BAD_CODE"
e2e_assert "invalid destination CIDR rejected" e2e_bad_request "$BAD_CODE"
e2e_assert "no gateway row created for invalid CIDR" \
  test "$(e2e_sql "SELECT count(*) FROM gateways WHERE name='bad-gw';")" = 0

e2e_log "malformed and overlapping gateway subnets are rejected"
for spec in 'not-a-cidr|bad-subnet-gw|invalid_request' \
            '10.42.0.0/24|server-subnet-gw|subnet_overlap' \
            '10.43.0.0/25|overlap-gw|subnet_overlap'; do
  IFS='|' read -r subnet gwname want <<<"$spec"
  CODE=$(curl -s -o "$E2E_BIN/subnetgw.out" -w '%{http_code}' -X POST \
    -H "Authorization: Bearer gw-bootstrap" -H 'Content-Type: application/json' \
    -d "{\"name\":\"$gwname\",\"endpoint\":\"bad.example.com:51820\",\"subnet\":\"$subnet\",\"interface\":\"wg0\",\"public_key\":\"$BAD_KEY\"}" \
    "$BASTIO_API_URL/gateway/register")
  printf '%s registration HTTP status: [%s]\n' "$gwname" "$CODE"
  e2e_assert "$gwname rejected with $want" e2e_contains "$(cat "$E2E_BIN/subnetgw.out")" "$want"
  e2e_assert "no gateway row created for $gwname" \
    test "$(e2e_sql "SELECT count(*) FROM gateways WHERE name='$gwname';")" = 0
done

e2e_log "admin offline is not overwritten by heartbeat"
e2e_sql "UPDATE gateways SET status='offline' WHERE name='sg-1';" >/dev/null
sleep 3
OFFLINE_STATUS=$(e2e_sql "SELECT status FROM gateways WHERE name='sg-1';")
e2e_assert "offline status survives heartbeat" test "$OFFLINE_STATUS" = offline
e2e_sql "UPDATE gateways SET status='online' WHERE name='sg-1';" >/dev/null

e2e_log "policy + SSO"
# Full tunnel keeps the legacy one-gateway-per-session path (Selector.Select),
# so region preference + round-robin stay observable. Split tunnel instead
# gives one profile per healthy gateway (see the destination phase below).
cat >"$E2E_BIN/rule.json" <<'JSON'
{"name":"e2e-gw","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/16"],"ports":[443],"protocols":["tcp"],"dns":"10.43.0.1","full_tunnel":true}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule.json" "$BASTIO_API_URL/admin/rules" >/dev/null
e2e_login

e2e_log "region preference + round-robin"
C1="$("$E2E_BIN/bastio" connect --dry-run)"
printf '%s\n' "$C1"
e2e_assert "first connect uses sg-1 (preferred region)" e2e_contains "$C1" 'sg1.example.com:51820'
e2e_assert "subnet comes from sg-1" e2e_contains "$C1" '10.43.0.'
# A fresh login + disconnect is required between sessions: the client now
# refuses to open a second session while it still has a peer recorded.
"$E2E_BIN/bastio" disconnect >/dev/null
e2e_login
C2="$("$E2E_BIN/bastio" connect --dry-run)"
printf '%s\n' "$C2"
e2e_assert "second connect uses sg-2 (round-robin)" e2e_contains "$C2" 'sg2.example.com:51820'
e2e_assert "subnet comes from sg-2" e2e_contains "$C2" '10.44.0.'

e2e_log "control-plane commands delivered and acked"
sleep 3
e2e_assert "peer_add enqueued" test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='peer_add';")" -ge 2
e2e_assert "firewall_apply enqueued" test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='firewall_apply';")" -ge 2
FW_PAYLOAD=$(e2e_sql "SELECT payload::text FROM gateway_commands WHERE kind='firewall_apply' LIMIT 1;")
e2e_assert "port/protocol restrictions reach the gateway" python3 -c \
  'import json,sys; p=json.loads(sys.stdin.read()); g=p["grants"]; assert p["v"]==2 and p["public_key"] and len(g)==1 and g[0]["ports"]==[443] and g[0]["protocols"]==["tcp"] and "destinations" not in p' \
  <<<"$FW_PAYLOAD"
GW_PEER_PAYLOAD=$(e2e_sql "SELECT payload::text FROM gateway_commands WHERE kind='peer_add' ORDER BY id DESC LIMIT 1;")
e2e_assert "peer_add also allows the derived IPv6 address" python3 -c \
  'import json,sys; p=json.loads(sys.stdin.read()); assert any(x.startswith("fd00:") and x.endswith("/128") for x in p.get("allowed_ips", []))' \
  <<<"$GW_PEER_PAYLOAD"
e2e_assert "peer_add carries the DB peer row ID" python3 -c \
  'import json,sys; p=json.loads(sys.stdin.read()); assert len(p.get("peer_id", "")) == 36' <<<"$GW_PEER_PAYLOAD"
e2e_assert "commands acked" test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE delivered_at IS NOT NULL;")" -ge 4
e2e_assert "peer bound to a remote gateway" test "$(e2e_sql "SELECT count(*) FROM peers WHERE gateway_id IS NOT NULL;")" -ge 1

e2e_log "rule change re-applies the firewall for an active remote peer"
# The sg-2 session is still connected. Replacing its rule must enqueue a
# fresh firewall_apply for that gateway, not wait for the client to reconnect.
FW_BEFORE=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='firewall_apply';")
GW_RULE_ID=$(e2e_sql "SELECT id::text FROM rules WHERE name='e2e-gw';")
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" \
  "$BASTIO_API_URL/admin/rules/$GW_RULE_ID" >/dev/null
cat >"$E2E_BIN/rule2.json" <<'JSON'
{"name":"e2e-gw-changed","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/16"],"ports":[44443],"protocols":["tcp"],"dns":"10.43.0.1","full_tunnel":true}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule2.json" "$BASTIO_API_URL/admin/rules" >/dev/null
FW_AFTER=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='firewall_apply';")
e2e_assert "rule change enqueues firewall_apply for the live peer" test "$FW_AFTER" -gt "$FW_BEFORE"
NEW_FW_PAYLOAD=$(e2e_sql "SELECT payload::text FROM gateway_commands WHERE kind='firewall_apply' ORDER BY id DESC LIMIT 1;")
e2e_assert "re-applied payload carries the new ports" python3 -c \
  'import json,sys; p=json.loads(sys.stdin.read()); g=p["grants"]; assert len(g)==1 and g[0]["ports"]==[44443] and g[0]["protocols"]==["tcp"]' \
  <<<"$NEW_FW_PAYLOAD"

e2e_log "GET /gateway/state: desired peers + per-rule firewall for a resync"
GW2_TOKEN=$(tr -d '\n' <"$E2E_BIN/sg-2.token")
GW1_TOKEN=$(tr -d '\n' <"$E2E_BIN/sg-1.token")
STATE2=$(curl -fsS -H "Authorization: Bearer $GW2_TOKEN" "$BASTIO_API_URL/gateway/state")
e2e_assert "state lists the live peer with its derived IPv6 AllowedIP" python3 -c \
  'import json,sys; d=json.loads(sys.stdin.read()); p=d["peers"]; assert len(p)==1 and len(p[0].get("peer_id", ""))==36 and p[0]["public_key"] and p[0]["assigned_ip"].startswith("10.44.") and any(x.startswith("fd00:") for x in p[0]["allowed_ips"])' \
  <<<"$STATE2"
STATE2_PEER_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["peers"][0]["peer_id"])' <<<"$STATE2")
e2e_assert "telemetry accepts the matching active gateway row" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $GW2_TOKEN" -H 'Content-Type: application/json' -d "{\"v\":1,\"peers\":[{\"peer_id\":\"$STATE2_PEER_ID\",\"rx_bytes\":123,\"tx_bytes\":456}]}" "$BASTIO_API_URL/gateway/telemetry")" = 200
e2e_assert "telemetry snapshot has 90 second TTL" test "$(e2e_redis TTL "bastio:telemetry:$(e2e_sql "SELECT gateway_id::text FROM peers WHERE id='$STATE2_PEER_ID';"):$STATE2_PEER_ID")" -le 90
e2e_assert "state carries the CURRENT per-rule firewall (new ports, owner key)" python3 -c \
  'import json,sys; d=json.loads(sys.stdin.read()); f=d["firewall"]; assert len(f)==1 and f[0]["v"]==2 and f[0]["ip"]==d["peers"][0]["assigned_ip"] and f[0]["public_key"]==d["peers"][0]["public_key"] and f[0]["grants"][0]["ports"]==[44443]' \
  <<<"$STATE2"
STATE1=$(curl -fsS -H "Authorization: Bearer $GW1_TOKEN" "$BASTIO_API_URL/gateway/state")
e2e_assert "a gateway never sees another gateway's peers" python3 -c \
  'import json,sys; d=json.loads(sys.stdin.read()); assert d["peers"]==[] and d["firewall"]==[]' <<<"$STATE1"
e2e_assert "state with a bad token is 401" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer nope' "$BASTIO_API_URL/gateway/state")" = 401
e2e_assert "state without a token is 401" \
  test "$(curl -s -o /dev/null -w '%{http_code}' "$BASTIO_API_URL/gateway/state")" = 401

e2e_log "gateway deletion is refused while peers are bound"
GW2_ID=$(e2e_sql "SELECT id::text FROM gateways WHERE name='sg-2';")
DEL_CODE=$(curl -s -o "$E2E_BIN/delgw.out" -w '%{http_code}' -X DELETE \
  -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways/$GW2_ID")
e2e_assert "gateway with peers cannot be deleted" test "$DEL_CODE" = 409

e2e_log "a gateway cannot ack another gateway's commands"
CMD_ID=$(e2e_sql "WITH ins AS (INSERT INTO gateway_commands (gateway_id, kind, payload) VALUES ('$GW2_ID'::uuid, 'peer_unmute', '{}'::jsonb) RETURNING id) SELECT id FROM ins;")
GW1_TOKEN=$(tr -d '\n' <"$E2E_BIN/sg-1.token")
curl -fsS -X POST -H "Authorization: Bearer $GW1_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"ids\":[$CMD_ID]}" "$BASTIO_API_URL/gateway/commands/ack" >/dev/null
sleep 3
e2e_assert "failed/cross-gateway command was not acked" \
  test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE id=$CMD_ID AND delivered_at IS NULL;")" = 1

e2e_log "disconnect enqueues peer_remove"
"$E2E_BIN/bastio" disconnect >/dev/null
sleep 1
e2e_assert "peer_remove enqueued" test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='peer_remove';")" -ge 1

e2e_log "poison commands are dead-lettered and never wedge the queue"
# Three commands the agent can never apply, then one valid command behind them.
# The agent gives up after five attempts, nacks them (failed_at), and keeps
# delivering later commands.
POISON_IDS=""
for n in 1 2 3; do
  POISON_IDS="$POISON_IDS $(e2e_sql "WITH ins AS (INSERT INTO gateway_commands (gateway_id, kind, payload) VALUES ('$GW2_ID'::uuid, 'bogus_kind_$n', '{}'::jsonb) RETURNING id) SELECT id FROM ins;")"
done
VALID_ID=$(e2e_sql "WITH ins AS (INSERT INTO gateway_commands (gateway_id, kind, payload) VALUES ('$GW2_ID'::uuid, 'firewall_remove', '{\"ip\":\"10.44.0.250\"}'::jsonb) RETURNING id) SELECT id FROM ins;")
for _ in $(seq 1 40); do
  DEAD=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE gateway_id='$GW2_ID' AND failed_at IS NOT NULL AND kind LIKE 'bogus_kind_%';")
  [ "$DEAD" = 3 ] && break
  sleep 1
done
e2e_assert "all three poison commands were dead-lettered" test "$DEAD" = 3
e2e_assert "dead letters record the real attempt count (5), not 1" \
  test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE gateway_id='$GW2_ID' AND kind LIKE 'bogus_kind_%' AND attempts=5;")" = 3
e2e_assert "the valid command behind them was delivered" \
  test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE id=$VALID_ID AND delivered_at IS NOT NULL;")" = 1
GW2_TOKEN=$(tr -d '\n' <"$E2E_BIN/sg-2.token")
POLL=$(curl -fsS -H "Authorization: Bearer $GW2_TOKEN" "$BASTIO_API_URL/gateway/commands?since=0")
e2e_assert "dead letters are no longer offered to the agent" bash -c \
  "! printf '%s' '$POLL' | grep -q bogus_kind"
e2e_assert "the admin API reports the dead-letter count" e2e_contains \
  "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways")" '"FailedCommands":'

FC_URL="$BASTIO_API_URL/admin/gateways/$GW2_ID/failed-commands"
FC_JSON=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$FC_URL?limit=2")
e2e_assert "failed-commands lists dead letters (page of 2, has_more)" bash -c \
  "printf '%s' '$FC_JSON' | python3 -c 'import json,sys; d=json.load(sys.stdin); c=d[\"commands\"]; assert len(c)==2 and d[\"has_more\"] and d[\"next_before\"]==c[-1][\"id\"]; assert all(x[\"kind\"].startswith(\"bogus_kind_\") and x[\"failed_at\"] and x[\"created_at\"] and x[\"last_error\"] and \"payload\" not in x for x in c)'"
FC_NEXT=$(printf '%s' "$FC_JSON" | e2e_json_field next_before)
FC_PAGE2=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$FC_URL?limit=2&before=$FC_NEXT")
e2e_assert "failed-commands keyset page 2 returns the remaining dead letter" bash -c \
  "printf '%s' '$FC_PAGE2' | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d[\"commands\"])>=1 and all(x[\"id\"]<$FC_NEXT for x in d[\"commands\"])'"
e2e_assert "failed-commands API reports attempts=5 (the UI Tries column)" bash -c \
  "printf '%s' '$FC_JSON' | python3 -c 'import json,sys; c=json.load(sys.stdin)[\"commands\"]; assert c and all(x[\"attempts\"]==5 for x in c)'"
# nack validates the attempt count and stays bound to the authenticated gateway.
NACK_URL="$BASTIO_API_URL/gateway/commands/nack"
e2e_assert "nack rejects an out-of-range attempts value (400)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $GW2_TOKEN" -H 'Content-Type: application/json' -d '{"ids":[1],"attempts":1001}' "$NACK_URL")" = 400
e2e_assert "nack rejects a negative attempts value (400)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $GW2_TOKEN" -H 'Content-Type: application/json' -d '{"ids":[1],"attempts":-1}' "$NACK_URL")" = 400
e2e_assert "failed-commands needs an admin JWT (401 without)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' "$FC_URL")" = 401
e2e_assert "failed-commands rejects a malformed gateway id (400)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways/nope/failed-commands")" = 400
e2e_assert "failed-commands is read-only (POST not accepted)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $(e2e_admin_token)" "$FC_URL")" != 200

e2e_log "bootstrap token cannot take over a live gateway; an admin can arm a rebind"
RB_KEY=$(openssl rand 32 | base64 -w0)
RB_OTHER_KEY=$(openssl rand 32 | base64 -w0)
rb_register() {
  curl -s -o "$E2E_BIN/rb.out" -w '%{http_code}' -X POST -H "Authorization: Bearer gw-bootstrap" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"rb-gw\",\"endpoint\":\"rb.example.com:51820\",\"public_key\":\"$1\",\"subnet\":\"10.49.0.0/24\",\"interface\":\"wg0\"}" \
    "$BASTIO_API_URL/gateway/register"
}
e2e_assert "first registration of rb-gw succeeds" test "$(rb_register "$RB_KEY")" = 200
RB_TOKEN1=$(e2e_json_field token <"$E2E_BIN/rb.out")
RB_ID=$(e2e_sql "SELECT id::text FROM gateways WHERE name='rb-gw';")
e2e_assert "bootstrap re-register of an ONLINE gateway is refused (409)" test "$(rb_register "$RB_KEY")" = 409
e2e_assert "the stored identity token still works" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $RB_TOKEN1" "$BASTIO_API_URL/gateway/heartbeat")" = 200
e2e_assert "arming a rebind needs an admin (401 without a JWT)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASTIO_API_URL/admin/gateways/$RB_ID/rebind")" = 401
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways/$RB_ID/rebind" >/dev/null
e2e_assert "an armed rebind still refuses a different public key (409)" test "$(rb_register "$RB_OTHER_KEY")" = 409
e2e_assert "an armed rebind with the same public key succeeds" test "$(rb_register "$RB_KEY")" = 200
RB_TOKEN2=$(e2e_json_field token <"$E2E_BIN/rb.out")
e2e_assert "the rebind minted a new identity token" test "$RB_TOKEN1" != "$RB_TOKEN2"
e2e_assert "the old identity token is dead" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $RB_TOKEN1" "$BASTIO_API_URL/gateway/heartbeat")" = 401
e2e_assert "the permission was single use (409 again)" test "$(rb_register "$RB_KEY")" = 409
e2e_sql "UPDATE gateways SET last_seen = now() - interval '1 hour' WHERE name='rb-gw';" >/dev/null
e2e_assert "a gateway that went silent may be rebound without an admin" test "$(rb_register "$RB_KEY")" = 200
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways/$RB_ID" >/dev/null

e2e_log "no auto gateway: full tunnel uses the embedded gateway (one profile)"
kill "$GW1_PID" "$GW2_PID" "$GW3_PID" 2>/dev/null || true
e2e_sql "UPDATE gateways SET status = 'offline';" >/dev/null
e2e_login
EMBED_OUT=$("$E2E_BIN/bastio" connect --dry-run)
printf '%s\n' "$EMBED_OUT"
e2e_assert "full tunnel without an auto gateway uses embedded" \
  e2e_contains "$EMBED_OUT" 'bastio.example.com:51820'
e2e_assert "embedded full tunnel came from the embedded subnet" \
  e2e_contains "$EMBED_OUT" '10.42.0.'
"$E2E_BIN/bastio" disconnect >/dev/null

e2e_log "destination-aware profiles: mixed auto_connect selection"
# Re-register from scratch: destinations are immutable for an existing gateway,
# and the admin API refuses to delete a gateway that still has peers.
for sid in $(e2e_session_ids "$BASTIO_API_URL"); do
  curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
    -d "{\"session_id\":\"$sid\"}" "$BASTIO_API_URL/admin/sessions/revoke" >/dev/null
done
for id in $(e2e_sql "SELECT id::text FROM gateways;"); do
  curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/gateways/$id" >/dev/null
done
for id in $(e2e_sql "SELECT id::text FROM rules;"); do
  curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules/$id" >/dev/null
done
e2e_assert "no peers left before re-registration" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0
e2e_assert "old gateways removed" test "$(e2e_sql 'SELECT count(*) FROM gateways;')" = 0

for spec in \
  "dev-gw|ap|dev.example.com:51820|10.46.0.0/24|10.29.0.0/16" \
  "prod-gw-1|ap|prod1.example.com:51820|10.47.0.0/24|10.57.0.0/16" \
  "prod-gw-2|us|prod2.example.com:51820|10.48.0.0/24|10.67.0.0/16"; do
  IFS='|' read -r name region endpoint subnet destinations <<<"$spec"
  BASTIO_GW_CONTROL_URL="$BASTIO_API_URL" \
  BASTIO_GW_TOKEN=gw-bootstrap \
  BASTIO_GW_NAME="$name" BASTIO_GW_REGION="$region" \
  BASTIO_GW_ENDPOINT="$endpoint" BASTIO_GW_SUBNET="$subnet" \
  BASTIO_GW_DESTINATIONS="$destinations" \
  BASTIO_GW_DRY_RUN=1 BASTIO_GW_KEY_FILE="$E2E_BIN/$name.key" \
  BASTIO_GW_TOKEN_FILE="$E2E_BIN/$name.token" \
    "$E2E_BIN/bastiogw" >"$E2E_BIN/$name.log" 2>&1 &
  case "$name" in
    dev-gw) GW1_PID=$! ;;
    prod-gw-1) GW2_PID=$! ;;
    prod-gw-2) GW3_PID=$! ;;
  esac
done
sleep 3
e2e_assert "three disjoint gateways registered" test "$(e2e_sql 'SELECT count(*) FROM gateways;')" = 3
for spec in "dev-gw|10.29.0.0/16" "prod-gw-1|10.57.0.0/16" "prod-gw-2|10.67.0.0/16"; do
  IFS='|' read -r name dest <<<"$spec"
  e2e_assert "$name declares $dest" e2e_contains \
    "$(e2e_sql "SELECT destinations::text FROM gateways WHERE name='$name';")" "$dest"
done

e2e_log "mixed auto_connect: dev-gw and prod-gw-2 on, prod-gw-1 off"
e2e_set_auto dev-gw true
e2e_set_auto prod-gw-1 false
e2e_set_auto prod-gw-2 true
e2e_assert "mixed auto flags stored" \
  test "$(e2e_sql "SELECT string_agg(name || ':' || auto_connect::text, ',' ORDER BY name) FROM gateways;")" = "dev-gw:true,prod-gw-1:false,prod-gw-2:true"

e2e_log "an out-of-policy gateway is never listed and cannot be selected"
BASTIO_GW_CONTROL_URL="$BASTIO_API_URL" \
BASTIO_GW_TOKEN=gw-bootstrap \
BASTIO_GW_NAME=outside-gw BASTIO_GW_REGION=eu \
BASTIO_GW_ENDPOINT=outside.example.com:51820 BASTIO_GW_SUBNET=10.49.0.0/24 \
BASTIO_GW_DESTINATIONS=10.99.0.0/16 \
BASTIO_GW_DRY_RUN=1 BASTIO_GW_KEY_FILE="$E2E_BIN/outside-gw.key" \
BASTIO_GW_TOKEN_FILE="$E2E_BIN/outside-gw.token" \
  "$E2E_BIN/bastiogw" >"$E2E_BIN/outside-gw.log" 2>&1 &
OUTSIDE_PID=$!
GW_PID=$OUTSIDE_PID
sleep 2
e2e_assert "outside gateway registered" test "$(e2e_sql "SELECT count(*) FROM gateways WHERE name='outside-gw';")" = 1

cat >"$E2E_BIN/rule-destinations.json" <<'JSON'
{"name":"e2e-destinations","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.29.0.0/16","10.57.0.0/16","10.67.0.0/16","10.77.0.0/16"],"ports":[443],"protocols":["tcp"],"dns":"10.42.0.1","full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-destinations.json" "$BASTIO_API_URL/admin/rules" >/dev/null

e2e_log "GET /sessions/gateways lists only policy-reachable gateways + embedded"
TOK_LIST=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
curl -fsS -H "Authorization: Bearer $TOK_LIST" \
  "$BASTIO_API_URL/sessions/gateways" >"$E2E_BIN/gateways.json"
e2e_assert "gateway list is filtered and carries covered CIDRs" python3 - "$E2E_BIN/gateways.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["selection"] is True, d
by = {g["name"]: g for g in d["gateways"]}
assert set(by) == {"dev-gw", "prod-gw-1", "prod-gw-2", "embedded"}, sorted(by)
assert "outside-gw" not in by, "gateway outside the policy leaked"
want = {
    "dev-gw": ("10.29.0.0/16", True, "online"),
    "prod-gw-1": ("10.57.0.0/16", False, "online"),
    "prod-gw-2": ("10.67.0.0/16", True, "online"),
    "embedded": ("10.77.0.0/16", False, "online"),
}
for name, (cidr, auto, status) in want.items():
    g = by[name]
    assert g["covered"] == [cidr], (name, g["covered"])
    assert g["auto_connect"] is auto, (name, g["auto_connect"])
    assert g["status"] == status, (name, g["status"])
    if name == "embedded":
        assert g["destinations"] == [], g
        assert g["id"] == "", g
    else:
        assert g["id"], g
PY
e2e_assert "GET /sessions/gateways needs the Bastio token" \
  test "$(curl -s -o /dev/null -w '%{http_code}' "$BASTIO_API_URL/sessions/gateways")" = 401

e2e_log "CLI bastio gateways prints NAME REGION STATUS AUTO COVERS"
e2e_login
GW_CLI=$("$E2E_BIN/bastio" gateways)
printf '%s\n' "$GW_CLI"
e2e_assert "gateways table header" e2e_contains "$GW_CLI" 'NAME'
e2e_assert "gateways table header has AUTO" e2e_contains "$GW_CLI" 'AUTO'
e2e_assert "gateways table header has COVERS" e2e_contains "$GW_CLI" 'COVERS'
e2e_assert "gateways lists dev-gw with its covered CIDR" bash -c \
  "printf '%s' '$GW_CLI' | grep -Eq '^dev-gw +ap +online +yes +10\.29\.0\.0/16'"
e2e_assert "gateways marks prod-gw-1 auto=no" bash -c \
  "printf '%s' '$GW_CLI' | grep -Eq '^prod-gw-1 +ap +online +no +10\.57\.0\.0/16'"
e2e_assert "gateways lists the embedded remainder" bash -c \
  "printf '%s' '$GW_CLI' | grep -Eq '^embedded +- +online +no +10\.77\.0\.0/16'"
e2e_assert "gateways never lists an out-of-policy gateway" \
  e2e_not_contains "$GW_CLI" outside-gw
GW_CLI_JSON=$("$E2E_BIN/bastio" gateways --json)
e2e_assert "gateways --json is valid and marked selectable" python3 -c \
  'import json,sys; d=json.loads(sys.argv[1]); assert d["selection"] is True and len(d["gateways"])==4' \
  "$GW_CLI_JSON"

e2e_log "automatic selection uses only auto_connect gateways and the embedded remainder"
TOK_AUTO=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_AUTO=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_AUTO" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_AUTO\"}" "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-auto.json"
e2e_assert "automatic profile set drops the unselected gateway" e2e_assert_selected_profiles \
  "$E2E_BIN/profiles-auto.json" "dev-gw=10.29.0.0/16,prod-gw-2=10.67.0.0/16,embedded=10.77.0.0/16"
AUTO_IPS=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(p["assigned_ip"].split("/")[0] for p in d["profiles"]))' "$E2E_BIN/profiles-auto.json")
e2e_assert "automatic selection created one peer per selected gateway" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE session_id IS NOT NULL;")" = 3
e2e_assert "automatic selection has two remote peers" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE gateway_id IS NOT NULL;")" = 2
e2e_assert "automatic selection has one embedded peer" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE gateway_id IS NULL;")" = 1
for ip in $AUTO_IPS; do
  e2e_assert "lease $ip held for the automatic session" test "$(e2e_redis EXISTS "iplease:$ip")" = 1
done
curl -fsS -X DELETE -H "Authorization: Bearer $TOK_AUTO" "$BASTIO_API_URL/sessions/current" >/dev/null
sleep 1
e2e_assert "automatic selection cleanup removed all peers" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0
for ip in $AUTO_IPS; do
  e2e_assert "lease $ip released after automatic selection" test "$(e2e_redis EXISTS "iplease:$ip")" = 0
done
for name in dev-gw prod-gw-2; do
  gid=$(e2e_sql "SELECT id::text FROM gateways WHERE name='$name';")
  e2e_assert "peer_remove enqueued for auto gateway $name" \
    test "$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE gateway_id='$gid' AND kind='peer_remove';")" -ge 1
done

e2e_log "explicit selection: exactly one gateway, no embedded fallback"
TOK_ONE=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_ONE=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_ONE" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_ONE\",\"gateways\":[\"dev-gw\"]}" \
  "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-one.json"
e2e_assert "explicit one-gateway profile set" e2e_assert_selected_profiles \
  "$E2E_BIN/profiles-one.json" "dev-gw=10.29.0.0/16"
ONE_IP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["profiles"][0]["assigned_ip"].split("/")[0])' "$E2E_BIN/profiles-one.json")
e2e_assert "explicit selection created exactly one peer" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 1
e2e_assert "explicit selection lease is held" test "$(e2e_redis EXISTS "iplease:$ONE_IP")" = 1
curl -fsS -X DELETE -H "Authorization: Bearer $TOK_ONE" "$BASTIO_API_URL/sessions/current" >/dev/null
sleep 1
e2e_assert "explicit selection cleanup released its lease" test "$(e2e_redis EXISTS "iplease:$ONE_IP")" = 0

e2e_log "explicit selection of two gateways drops every other destination"
TOK_TWO=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_TWO=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_TWO" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_TWO\",\"gateways\":[\"dev-gw\",\"prod-gw-2\"]}" \
  "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-two.json"
e2e_assert "explicit two-gateway profile set" e2e_assert_selected_profiles \
  "$E2E_BIN/profiles-two.json" "dev-gw=10.29.0.0/16,prod-gw-2=10.67.0.0/16"
TWO_IPS=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(p["assigned_ip"].split("/")[0] for p in d["profiles"]))' "$E2E_BIN/profiles-two.json")
e2e_assert "explicit two-gateway selection created two peers" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 2
for ip in $TWO_IPS; do
  e2e_assert "lease $ip held for the explicit session" test "$(e2e_redis EXISTS "iplease:$ip")" = 1
done
curl -fsS -X DELETE -H "Authorization: Bearer $TOK_TWO" "$BASTIO_API_URL/sessions/current" >/dev/null
sleep 1
for ip in $TWO_IPS; do
  e2e_assert "lease $ip released after explicit selection" test "$(e2e_redis EXISTS "iplease:$ip")" = 0
done

e2e_log "selection errors: unknown gateway (400) and outside policy (403)"
TOK_ERR=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_ERR=$(openssl rand 32 | base64 -w0)
UNKNOWN_CODE=$(curl -s -o "$E2E_BIN/unknown.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $TOK_ERR" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_ERR\",\"gateways\":[\"no-such-gw\"]}" "$BASTIO_API_URL/sessions")
e2e_assert "unknown gateway is 400 unknown_gateway" test "$UNKNOWN_CODE" = 400
e2e_assert "unknown gateway error code" e2e_contains "$(cat "$E2E_BIN/unknown.out")" unknown_gateway
OUTSIDE_CODE=$(curl -s -o "$E2E_BIN/outside-select.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $TOK_ERR" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_ERR\",\"gateways\":[\"outside-gw\"]}" "$BASTIO_API_URL/sessions")
e2e_assert "gateway outside policy is 403 gateway_not_allowed" test "$OUTSIDE_CODE" = 403
e2e_assert "outside-policy error code" e2e_contains "$(cat "$E2E_BIN/outside-select.out")" gateway_not_allowed
e2e_assert "selection errors created no peer" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0

e2e_log "no auto gateway for every destination -> 409 no_auto_gateway"
DEST_RULE_ID=$(e2e_sql "SELECT id::text FROM rules WHERE name='e2e-destinations';")
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" \
  "$BASTIO_API_URL/admin/rules/$DEST_RULE_ID" >/dev/null
cat >"$E2E_BIN/rule-no-auto.json" <<'JSON'
{"name":"e2e-no-auto","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.29.0.0/16","10.57.0.0/16","10.67.0.0/16"],"ports":[443],"protocols":["tcp"],"full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-no-auto.json" "$BASTIO_API_URL/admin/rules" >/dev/null
e2e_set_auto dev-gw false
e2e_set_auto prod-gw-2 false
TOK_NOAUTO=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_NOAUTO=$(openssl rand 32 | base64 -w0)
NOAUTO_CODE=$(curl -s -o "$E2E_BIN/noauto.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $TOK_NOAUTO" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_NOAUTO\"}" "$BASTIO_API_URL/sessions")
e2e_assert "automatic selection without any auto gateway is 409" test "$NOAUTO_CODE" = 409
e2e_assert "no-auto error code" e2e_contains "$(cat "$E2E_BIN/noauto.out")" no_auto_gateway
e2e_assert "no-auto error hints at bastio gateways" e2e_contains "$(cat "$E2E_BIN/noauto.out")" 'bastio gateways'
e2e_assert "no-auto error hints at --gateway" e2e_contains "$(cat "$E2E_BIN/noauto.out")" --gateway
e2e_assert "no-auto error created no peer" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0
NOAUTO_RULE_ID=$(e2e_sql "SELECT id::text FROM rules WHERE name='e2e-no-auto';")
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" \
  "$BASTIO_API_URL/admin/rules/$NOAUTO_RULE_ID" >/dev/null
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-destinations.json" "$BASTIO_API_URL/admin/rules" >/dev/null
e2e_set_auto dev-gw true
e2e_set_auto prod-gw-2 true

e2e_log "CLI connect --gateway auto-replaces the previous tunnel"
e2e_login
"$E2E_BIN/bastio" connect --dry-run --gateway dev-gw >"$E2E_BIN/replace-a.out" 2>"$E2E_BIN/replace-a.err"
e2e_assert "first selected gateway connected" e2e_contains "$(cat "$E2E_BIN/replace-a.out")" 'dev.example.com:51820'
OLD_IP=$(python3 -c 'import json,os; print(json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json"))["profiles"][0]["assigned_ip"].split("/")[0])')
e2e_assert "first selection has one peer on dev-gw" python3 -c \
  'import json,os; d=json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json")); assert len(d["profiles"])==1 and d["profiles"][0]["gateway_name"]=="dev-gw"'
"$E2E_BIN/bastio" connect --dry-run --gateway prod-gw-2 >"$E2E_BIN/replace-b.out" 2>"$E2E_BIN/replace-b.err"
e2e_assert "second selection is connected" e2e_contains "$(cat "$E2E_BIN/replace-b.out")" 'prod2.example.com:51820'
e2e_assert "connect reports the replaced tunnel" e2e_contains "$(cat "$E2E_BIN/replace-b.err")" 'Previous tunnel replaced.'
NEW_IP=$(python3 -c 'import json,os; print(json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json"))["profiles"][0]["assigned_ip"].split("/")[0])')
e2e_assert "the new state names prod-gw-2" python3 -c \
  'import json,os; d=json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json")); assert len(d["profiles"])==1 and d["profiles"][0]["gateway_name"]=="prod-gw-2"'
e2e_assert "only B's peer remains" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 1
e2e_assert "only B's gateway has a peer" \
  test "$(e2e_sql "SELECT count(*) FROM peers p JOIN gateways g ON g.id=p.gateway_id WHERE g.name='prod-gw-2';")" = 1
e2e_assert "the old lease is released" test "$(e2e_redis EXISTS "iplease:$OLD_IP")" = 0
e2e_assert "the new lease is held" test "$(e2e_redis EXISTS "iplease:$NEW_IP")" = 1
"$E2E_BIN/bastio" disconnect >/dev/null

e2e_log "admin revoke releases all leases and cleanup commands across selected gateways"
TOK_REVOKE=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_REVOKE=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_REVOKE" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_REVOKE\"}" "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-revoke.json"
e2e_assert_selected_profiles "$E2E_BIN/profiles-revoke.json" \
  "dev-gw=10.29.0.0/16,prod-gw-2=10.67.0.0/16,embedded=10.77.0.0/16"
REVOKE_IPS=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(p["assigned_ip"].split("/")[0] for p in d["profiles"]))' "$E2E_BIN/profiles-revoke.json")
SID_REVOKE=$(e2e_sql "SELECT session_id::text FROM peers LIMIT 1;")
REMOVE_BEFORE=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='peer_remove';")
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d "{\"session_id\":\"$SID_REVOKE\"}" "$BASTIO_API_URL/admin/sessions/revoke" >/dev/null
sleep 1
e2e_assert "admin revoke removed all peers" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 0
REMOVE_AFTER=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='peer_remove';")
e2e_assert "admin revoke enqueues cleanup on both selected gateways" \
  test "$REMOVE_AFTER" -ge $((REMOVE_BEFORE + 2))
for ip in $REVOKE_IPS; do
  e2e_assert "lease $ip released on admin revoke" test "$(e2e_redis EXISTS "iplease:$ip")" = 0
done

e2e_log "full tunnel stays one profile: auto choice or exactly one selected"
DEST_RULE_ID=$(e2e_sql "SELECT id::text FROM rules WHERE name='e2e-destinations';")
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" \
  "$BASTIO_API_URL/admin/rules/$DEST_RULE_ID" >/dev/null
cat >"$E2E_BIN/rule-full.json" <<'JSON'
{"name":"e2e-dest-full","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.29.0.0/16","10.57.0.0/16"],"full_tunnel":true}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-full.json" "$BASTIO_API_URL/admin/rules" >/dev/null
TOK_FULL=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_FULL=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_FULL" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_FULL\"}" "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-full.json"
e2e_assert "auto full tunnel returns one profile with default route" \
  e2e_assert_full_tunnel_profile "$E2E_BIN/profiles-full.json"
e2e_assert "auto full tunnel uses an auto_connect gateway" python3 - "$E2E_BIN/profiles-full.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))["profiles"][0]
assert p["gateway_name"] in ("dev-gw", "prod-gw-2"), p
PY
curl -fsS -X DELETE -H "Authorization: Bearer $TOK_FULL" "$BASTIO_API_URL/sessions/current" >/dev/null
TOK_FULL2=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_FULL2=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_FULL2" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_FULL2\",\"gateways\":[\"prod-gw-2\"]}" \
  "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-full2.json"
e2e_assert "explicit full tunnel returns one profile" e2e_assert_full_tunnel_profile "$E2E_BIN/profiles-full2.json"
e2e_assert "explicit full tunnel uses exactly prod-gw-2" python3 -c \
  'import json,sys; p=json.load(open(sys.argv[1]))["profiles"][0]; assert p["gateway_name"]=="prod-gw-2", p' \
  "$E2E_BIN/profiles-full2.json"
curl -fsS -X DELETE -H "Authorization: Bearer $TOK_FULL2" "$BASTIO_API_URL/sessions/current" >/dev/null

e2e_log "remove the out-of-policy gateway"
kill "$OUTSIDE_PID" 2>/dev/null || true
sleep 1
OUTSIDE_ID=$(e2e_sql "SELECT id::text FROM gateways WHERE name='outside-gw';")
curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" \
  "$BASTIO_API_URL/admin/gateways/$OUTSIDE_ID" >/dev/null
e2e_assert "out-of-policy gateway removed" \
  test "$(e2e_sql "SELECT count(*) FROM gateways WHERE name='outside-gw';")" = 0

e2e_log "group changes re-apply the gateway firewall; a referenced group is protected"
for id in $(e2e_sql "SELECT id::text FROM rules;"); do
  curl -fsS -X DELETE -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules/$id" >/dev/null
done
ALICE_UID=$(e2e_sql "SELECT id::text FROM users WHERE external_subject='user-1';")
GRP_ID=$(curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"e2e-ops","source":"local"}' "$BASTIO_API_URL/admin/groups" | e2e_json_field id)
curl -fsS -X PUT -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d "{\"user_ids\":[\"$ALICE_UID\"]}" "$BASTIO_API_URL/admin/groups/$GRP_ID/members" >/dev/null
cat >"$E2E_BIN/rule-ops.json" <<'JSON'
{"name":"e2e-ops-access","priority":10,"effect":"allow","subjects":{"groups":["e2e-ops"]},"destinations":["10.29.0.0/16"],"ports":[443],"protocols":["tcp"],"full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule-ops.json" "$BASTIO_API_URL/admin/rules" >/dev/null
TOK_OPS=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
KEY_OPS=$(openssl rand 32 | base64 -w0)
curl -fsS -X POST -H "Authorization: Bearer $TOK_OPS" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$KEY_OPS\"}" "$BASTIO_API_URL/sessions" >"$E2E_BIN/profiles-ops.json"
OPS_IP=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["profiles"][0]["assigned_ip"].split("/")[0])' "$E2E_BIN/profiles-ops.json")
GRP_FW_BEFORE=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='firewall_apply';")
curl -fsS -X PUT -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"user_ids":[]}' "$BASTIO_API_URL/admin/groups/$GRP_ID/members" >/dev/null
GRP_FW_AFTER=$(e2e_sql "SELECT count(*) FROM gateway_commands WHERE kind='firewall_apply';")
e2e_assert "removing the user from the group enqueues a new firewall_apply" \
  test "$GRP_FW_AFTER" -gt "$GRP_FW_BEFORE"
GRP_PAYLOAD=$(e2e_sql "SELECT payload::text FROM gateway_commands WHERE kind='firewall_apply' ORDER BY id DESC LIMIT 1;")
e2e_assert "the new policy for the live peer has no grants (access revoked without reconnect)" python3 -c \
  'import json,sys; p=json.loads(sys.stdin.read()); assert p["ip"]==sys.argv[1] and p["grants"]==[] and p["denies"]==[]' "$OPS_IP" <<<"$GRP_PAYLOAD"
for method in PUT DELETE; do
  GRP_CODE=$(curl -s -o "$E2E_BIN/grp-conflict.out" -w '%{http_code}' -X "$method" \
    -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
    -d '{"name":"e2e-renamed","source":"local"}' "$BASTIO_API_URL/admin/groups/$GRP_ID")
  e2e_assert "$method of a group referenced by a rule is refused with 409" test "$GRP_CODE" = 409
  e2e_assert "$method conflict is group_in_use" e2e_contains "$(cat "$E2E_BIN/grp-conflict.out")" group_in_use
done
curl -fsS -X DELETE -H "Authorization: Bearer $TOK_OPS" "$BASTIO_API_URL/sessions/current" >/dev/null

e2e_log "bad gateway registration fields are rejected"
for body in \
  '{"name":"bad-if","endpoint":"bad.example.com:51820","public_key":"'"$(openssl rand 32 | base64 -w0)"'","interface":"eth0;x"}' \
  '{"name":"bad-ep","endpoint":"no-port","public_key":"'"$(openssl rand 32 | base64 -w0)"'"}' \
  '{"name":"bad-key","endpoint":"bad.example.com:51820","public_key":"not-a-key"}'; do
  REG_CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer gw-bootstrap' \
    -H 'Content-Type: application/json' -d "$body" "$BASTIO_API_URL/gateway/register")
  e2e_assert "register rejects $(printf '%s' "$body" | cut -c1-40)... with 400" test "$REG_CODE" = 400
done
e2e_assert "no gateway row created by rejected registrations" \
  test "$(e2e_sql "SELECT count(*) FROM gateways WHERE name LIKE 'bad-%';")" = 0

e2e_log "ALL GATEWAY E2E CHECKS PASSED"
