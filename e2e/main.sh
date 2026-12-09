#!/usr/bin/env bash
# shellcheck disable=SC2034 # E2E_NAME and BASTIO_PID are read by the sourced lib.sh and its EXIT trap
# Full control-plane happy path: SSO -> policy -> connect -> push -> revoke.
set -euo pipefail
E2E_NAME=main
source "$(dirname "$0")/lib.sh"
trap e2e_teardown EXIT

e2e_log "admin UI source contracts"
e2e_assert "rules use group names as policy subjects" \
  grep -q 'id: g.name, label: g.name' "$E2E_ROOT/web/admin/src/pages/Rules.jsx"
e2e_assert "policy test sends group names" \
  grep -q 'form.groups.includes(g.name)' "$E2E_ROOT/web/admin/src/pages/Rules.jsx"
e2e_assert "creating a group refreshes the list" \
  grep -q 'await load()' "$E2E_ROOT/web/admin/src/pages/Groups.jsx"
e2e_assert "IdP groups are read-only in the UI" \
  grep -q "disabled={g.source === 'idp'}" "$E2E_ROOT/web/admin/src/pages/Groups.jsx"
e2e_assert "gateways UI toggles auto_connect through the admin API" \
  grep -q 'auto_connect: next' "$E2E_ROOT/web/admin/src/pages/Gateways.jsx"
e2e_assert "no Vietnamese display text remains in source" \
  e2e_no_vietnamese "$E2E_ROOT/cmd" "$E2E_ROOT/web/admin/src" "$E2E_ROOT/e2e"

e2e_log "build + services"
pkill -f "$E2E_BIN/(bastiod|fakeidp|bastiogw)" 2>/dev/null || true
e2e_build
e2e_services_up

e2e_start_fakeidp

export BASTIO_OIDC_ISSUER=http://localhost:8089
export BASTIO_OIDC_CLIENT_ID=bastio
export BASTIO_OIDC_CLIENT_SECRET=fake-client-secret
export BASTIO_ADMIN_EMAILS=alice@example.com
export BASTIO_DEV_MODE=1
export BASTIO_DATABASE_URL="${BASTIO_DATABASE_URL:-postgres://bastio:bastio@localhost:5432/$E2E_DB_NAME?sslmode=disable}"
export BASTIO_REDIS_ADDR="${BASTIO_REDIS_ADDR:-localhost:6379}"
export BASTIO_REDIS_DB="${BASTIO_REDIS_DB:-$E2E_REDIS_DB}"
export BASTIO_SERVER_ADDR="${BASTIO_SERVER_ADDR:-:18083}"
export XDG_CONFIG_HOME="$E2E_BIN/config"
export BASTIO_API_URL="http://localhost:${BASTIO_SERVER_ADDR##*:}"
# The OAuth redirect URI is {public_url}/auth/google/callback; dev mode allows
# the plain http URL of the local control plane.
export BASTIO_SERVER_PUBLIC_URL="$BASTIO_API_URL"

"$E2E_BIN/bastiod" >"$E2E_BIN/bastiod.log" 2>&1 & BASTIO_PID=$!
e2e_wait_http "$BASTIO_API_URL/healthz"
e2e_truncate
e2e_admin_token_forget
# Google users start with no groups (default deny); every rule below uses the
# local "engineering" group, so assign alice to it. The assignment must survive
# logins (there is no IdP group synchronization any more).
e2e_seed_engineering

e2e_log "health + readiness"
e2e_assert "healthz" e2e_contains "$(curl -fsS "$BASTIO_API_URL/healthz")" '"status":"ok"'
e2e_assert "readyz (postgres + redis)" e2e_contains "$(curl -fsS "$BASTIO_API_URL/readyz")" '"status":"ready"'

e2e_log "admin UI + admin JWT gate"
e2e_assert "admin UI is served at /ui/" e2e_is_html "$(curl -fsS "$BASTIO_API_URL/ui/")"
UI_HEADERS=$(curl -fsSI "$BASTIO_API_URL/ui/")
e2e_assert "admin UI sends a CSP with frame-ancestors none" e2e_contains "$UI_HEADERS" "frame-ancestors 'none'"
e2e_assert "admin UI sends X-Content-Type-Options nosniff" e2e_contains "$UI_HEADERS" 'nosniff'
UI_MISSING=$(curl -s -o /dev/null -w '%{http_code}' "$BASTIO_API_URL/ui/assets/missing-e2e.js")
e2e_assert "missing UI asset returns 404, not index.html" test "$UI_MISSING" = 404
e2e_assert "admin UI starts the Google authorization-code flow" \
  grep -q '/auth/google/start?context=ui' "$E2E_ROOT/web/admin/src/pages/Login.jsx"
e2e_assert "admin UI redeems the one-time login_code" \
  grep -q 'api.login(loginCode)' "$E2E_ROOT/web/admin/src/pages/Login.jsx"
e2e_assert "admin UI strips login_code from the address bar" \
  grep -q 'history.replaceState' "$E2E_ROOT/web/admin/src/api.js"
e2e_assert "admin UI has no device flow left" \
  test -z "$(grep -rl 'device/code' "$E2E_ROOT/web/admin/src" || true)"
UNAUTH_CODE=$(curl -s -o "$E2E_BIN/admin-unauth.out" -w '%{http_code}' "$BASTIO_API_URL/admin/users")
e2e_assert "admin API without Bearer returns 401" test "$UNAUTH_CODE" = 401
BOB_CODE=$(e2e_login_code "$BASTIO_API_URL" bob ui)
BOB_ADMIN_CODE=$(curl -s -o "$E2E_BIN/bob-admin.out" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' -d "{\"login_code\":\"$BOB_CODE\"}" \
  "$BASTIO_API_URL/admin/login")
e2e_assert "user outside BASTIO_ADMIN_EMAILS cannot get an admin JWT" test "$BOB_ADMIN_CODE" = 403

e2e_log "admin: create rule"
cat >"$E2E_BIN/rule.json" <<'JSON'
{"name":"e2e-engineering","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/16"],"ports":[443],"protocols":["tcp"],"dns":"10.42.0.1","full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule.json" "$BASTIO_API_URL/admin/rules" >/dev/null
e2e_assert "rule created" e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules")" e2e-engineering

e2e_log "admin validation + staged rule"
BAD_CODE=$(curl -s -o "$E2E_BIN/bad-rule.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"e2e-bad","effect":"allow","subjects":{"users":["*"]},"destinations":["NOT-A-CIDR"]}' \
  "$BASTIO_API_URL/admin/rules")
e2e_assert "malformed rule rejected" test "$BAD_CODE" = 400
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"e2e-staged","effect":"allow","subjects":{"users":["*"]},"destinations":["10.99.0.0/16"],"enabled":false}' \
  "$BASTIO_API_URL/admin/rules" >/dev/null
e2e_assert "enabled:false is stored as submitted" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules")" '"enabled":false'

e2e_log "admin: groups, membership and rule update"
GID=$(curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"e2e-local","source":"local"}' "$BASTIO_API_URL/admin/groups" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
# Seed the IdP subject up front: login must not wipe locally assigned groups.
# Admin SSO login may have created alice already; seeding must be idempotent.
ADMIN_UID=$(e2e_sql "WITH ins AS (INSERT INTO users (external_subject,email,display_name) VALUES ('user-1','alice@example.com','Alice') ON CONFLICT (external_subject) DO UPDATE SET email=EXCLUDED.email RETURNING id) SELECT id FROM ins;")
curl -fsS -X PUT -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d "{\"user_ids\":[\"$ADMIN_UID\"]}" "$BASTIO_API_URL/admin/groups/$GID/members" >/dev/null
e2e_assert "group members are listed" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/groups/$GID/members")" alice@example.com
curl -fsS -X PUT -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"e2e-local-renamed","source":"local"}' "$BASTIO_API_URL/admin/groups/$GID" >/dev/null
e2e_assert "group rename is persisted" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/groups/$GID")" e2e-local-renamed
STAGED_ID=$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules" |
  python3 -c 'import json,sys; print(next(r["id"] for r in json.load(sys.stdin) if r["name"]=="e2e-staged"))')
python3 - "$E2E_BIN/rule.json" "$E2E_BIN/staged-update.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
r["name"] = "e2e-staged-updated"
r["destinations"] = ["10.99.0.0/16"]
json.dump(r, open(sys.argv[2], "w"))
PY
curl -fsS -X PUT -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/staged-update.json" "$BASTIO_API_URL/admin/rules/$STAGED_ID" >/dev/null
e2e_assert "rule update is persisted" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules/$STAGED_ID")" e2e-staged-updated
e2e_assert "rule update keeps enabled when omitted" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules/$STAGED_ID")" '"enabled":false'
e2e_assert "admin mutations are audited" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/audit?action=rule.update")" rule.update

e2e_log "Google OIDC login"
e2e_login
e2e_assert "local group membership survives the Google login" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/groups/$GID/members")" alice@example.com

e2e_log "identity + status"
e2e_assert "whoami groups" e2e_contains "$("$E2E_BIN/bastio" whoami)" engineering
STATUS_OUT="$("$E2E_BIN/bastio" status)"
e2e_assert "status shows policy version" e2e_contains "$STATUS_OUT" 'policy version'
VERSION=$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^policy version *: //p')
STATUS_JSON="$("$E2E_BIN/bastio" status --json)"
e2e_assert "status --json is machine readable" python3 -c \
  'import json,sys; d=json.load(sys.stdin); assert {"user","policy_version","expires_at","connected"} <= set(d)' \
  <<<"$STATUS_JSON"
e2e_assert "admin API lists the created rule" \
  e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/rules")" e2e-engineering

e2e_log "device posture rules are rejected (Google issues no posture claims)"
cat >"$E2E_BIN/posture-rule.json" <<'JSON'
{"name":"e2e-managed","priority":30,"effect":"allow","subjects":{"users":["*"]},"destinations":["10.30.0.0/16"],"device_posture":{"managed":"true","min_client_version":"0.2.0"}}
JSON
POSTURE_CODE=$(curl -s -o "$E2E_BIN/posture-rule.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/posture-rule.json" "$BASTIO_API_URL/admin/rules")
e2e_assert "a posture rule is rejected with 400" test "$POSTURE_CODE" = 400
e2e_assert "the refusal is invalid_rule" e2e_contains "$(cat "$E2E_BIN/posture-rule.out")" invalid_rule
e2e_assert "the refusal names the missing IdP capability" \
  e2e_contains "$(cat "$E2E_BIN/posture-rule.out")" 'device posture is not supported'
# Client headers never granted posture and still do not: an ordinary rule is
# evaluated the same with or without them.
ACCESS=$(e2e_access_token)
SPOOFED_POLICY=$(curl -fsS -H "Authorization: Bearer $ACCESS" \
  -H 'X-Bastio-Managed: true' -H 'X-Bastio-Client-Version: 99.0.0' \
  "$BASTIO_API_URL/policy?dest=10.10.1.1&port=443&proto=tcp")
e2e_assert "client posture headers change nothing" e2e_contains "$SPOOFED_POLICY" '"allowed":true'

e2e_log "connect (dry-run: real control plane, no kernel changes)"
CONNECT_OUT="$("$E2E_BIN/bastio" connect --dry-run)"
printf '%s\n' "$CONNECT_OUT"
e2e_assert "assigned IP from embedded subnet" e2e_contains "$CONNECT_OUT" '10.42.0.'
e2e_assert "embedded endpoint" e2e_contains "$CONNECT_OUT" 'bastio.example.com:51820'

e2e_log "connect replaces an existing (dry-run) session instead of refusing"
OLD_KEY=$(python3 -c 'import json,os; print(json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json"))["public_key"])')
SECOND_CONNECT=$("$E2E_BIN/bastio" connect --dry-run 2>&1)
printf '%s\n' "$SECOND_CONNECT"
e2e_assert "second connect succeeded and replaced the tunnel" e2e_contains "$SECOND_CONNECT" 'Previous tunnel replaced.'
e2e_assert "replacement is connected" e2e_contains "$SECOND_CONNECT" 'Connected'
e2e_assert "no duplicate peer created" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 1
e2e_assert "only one lease is held after replacement" \
  test "$(e2e_redis --scan --pattern 'iplease:*' | wc -l)" = 1
e2e_assert "the old key's peer was torn down" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE public_key='$OLD_KEY';")" = 0

e2e_log "server rejects a direct second /sessions call for the same session"
ACCESS=$(e2e_access_token)
K1=$(openssl rand 32 | base64 -w0)
K2=$(openssl rand 32 | base64 -w0)
for KEY in "$K1" "$K2"; do
  CODE=$(curl -s -o "$E2E_BIN/dup.out" -w '%{http_code}' -X POST \
    -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
    -d "{\"public_key\":\"$KEY\"}" "$BASTIO_API_URL/sessions")
  e2e_assert "direct second session rejected ($CODE)" test "$CODE" = 409
done
e2e_assert "no orphan peer after direct second session" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = 1
e2e_assert "peer is linked to its session" test "$(e2e_sql 'SELECT count(*) FROM peers WHERE session_id IS NOT NULL;')" = 1

e2e_log "policy decision"
ALLOWED="$("$E2E_BIN/bastio" policy --dest 10.10.1.5 --port 443 --proto tcp)"
e2e_assert "allow allowed destination" e2e_contains "$ALLOWED" '"allowed": true'
DENIED="$("$E2E_BIN/bastio" policy --dest 192.168.1.5 --port 443 --proto tcp || true)"
e2e_assert "deny out-of-policy destination" e2e_contains "$DENIED" '"allowed": false'
PTEST=$(curl -s -X POST -H "Authorization: Bearer $(e2e_admin_token)" \
  -H 'Content-Type: application/json' \
  -d '{"groups":["engineering"],"dest":"10.10.1.5","port":443,"protocol":"tcp"}' \
  "$BASTIO_API_URL/admin/policy/test")
printf 'policy/test: %s\n' "$PTEST"
e2e_assert "admin policy/test agrees" e2e_contains "$PTEST" '"allowed":true'

e2e_log "policy version push (/policy/stream)"
ACCESS=$(e2e_access_token)
curl -fsS --max-time 12 -H "Authorization: Bearer $ACCESS" \
  "$BASTIO_API_URL/policy/stream?version=$VERSION" >"$E2E_BIN/stream.out" 2>&1 & STREAM_PID=$!
sleep 1
cat >"$E2E_BIN/rule2.json" <<'JSON'
{"name":"e2e-extra","priority":20,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.20.0.0/16"],"full_tunnel":true}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule2.json" "$BASTIO_API_URL/admin/rules" >/dev/null
wait "$STREAM_PID" || true
e2e_assert "stream reports changed policy" e2e_contains "$(cat "$E2E_BIN/stream.out")" '"changed":true'

e2e_log "full-tunnel rule installs a default route"
"$E2E_BIN/bastio" disconnect >/dev/null
e2e_login
FULL_OUT="$("$E2E_BIN/bastio" connect --dry-run)"
e2e_assert "full-tunnel default route" e2e_contains "$FULL_OUT" 'replace default dev wg0'
e2e_assert "endpoint host route preserved" e2e_contains "$FULL_OUT" 'route add'
"$E2E_BIN/bastio" disconnect >/dev/null
e2e_login

e2e_log "sessions + audit"
e2e_assert "session listed" e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/sessions")" '"ID"'
e2e_assert "audit has session.create" e2e_contains "$(curl -fsS -H "Authorization: Bearer $(e2e_admin_token)" "$BASTIO_API_URL/admin/audit")" session.create

e2e_log "admin revocation invalidates the access token"
e2e_login
"$E2E_BIN/bastio" connect --dry-run >/dev/null
# Resolve from the peer (admin SSO login creates an extra token-only session).
SID=$(e2e_sql 'SELECT p.session_id::text FROM peers p ORDER BY p.id DESC LIMIT 1;')
[ -n "$SID" ] || e2e_fail "no session id to revoke"
printf 'revoke session id: %s\n' "$SID"
REVOKE_OUT=$(curl -s -w ' HTTP:%{http_code}' -X POST -H "Authorization: Bearer $(e2e_admin_token)" \
  -H 'Content-Type: application/json' -d "{\"session_id\":\"$SID\"}" \
  "$BASTIO_API_URL/admin/sessions/revoke")
printf 'revoke response: %s\n' "$REVOKE_OUT"
if e2e_contains "$REVOKE_OUT" 'HTTP:200'; then
  e2e_pass "revoke endpoint"
else
  e2e_fail "revoke endpoint"
fi
REVOKE_AGAIN=$(curl -s -w ' HTTP:%{http_code}' -X POST -H "Authorization: Bearer $(e2e_admin_token)" \
  -H 'Content-Type: application/json' -d "{\"session_id\":\"$SID\"}" \
  "$BASTIO_API_URL/admin/sessions/revoke")
e2e_assert "revoke is idempotent" e2e_contains "$REVOKE_AGAIN" 'HTTP:200'
if "$E2E_BIN/bastio" status >"$E2E_BIN/revoked.log" 2>&1; then
  e2e_fail "status still succeeded after admin revoke"
else
  e2e_pass "revoked session rejected by status"
fi
# with the session revoked the token refresh fails, yet logout (and
# disconnect) must still run the local teardown (dry-run connect leaves
# state.json + wg.conf behind, so the plan to remove wg0 is printed).
e2e_assert "login refused while a peer is recorded" bash -c \
  "! \"$E2E_BIN/bastio\" login >/dev/null 2>\"$E2E_BIN/login-refused.log\"; grep -q 'bastio disconnect' \"$E2E_BIN/login-refused.log\""
REVOKED_LOGOUT_ERR=$("$E2E_BIN/bastio" logout 2>&1 >/dev/null)
printf 'logout after revoke (stderr): %s\n' "$REVOKED_LOGOUT_ERR"
e2e_assert "logout still tears down locally after revoke" e2e_contains "$REVOKED_LOGOUT_ERR" 'ip link del wg0'
e2e_assert "logout cleared state.json" test ! -e "$XDG_CONFIG_HOME/bastio/state.json"

e2e_log "refresh rotation + reuse detection"
e2e_login
OLD_REFRESH=$(cat "$XDG_CONFIG_HOME/bastio/refresh-token")
if "$E2E_BIN/bastio" renew >"$E2E_BIN/renew.log" 2>&1; then
  e2e_pass "bastio renew rotates token"
else
  e2e_fail "bastio renew rotates token"
fi
HTTP=$(curl -s -o "$E2E_BIN/reuse.out" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -d "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"$OLD_REFRESH\"}" \
  "$BASTIO_API_URL/token")
e2e_assert "old refresh token rejected (401)" test "$HTTP" = 401
e2e_assert "reuse_detected error code" e2e_contains "$(cat "$E2E_BIN/reuse.out")" reuse_detected
"$E2E_BIN/bastio" logout

e2e_log "logout revokes the server-side token"
e2e_login
LOGOUT_TOKEN=$(e2e_access_token)
"$E2E_BIN/bastio" logout >/dev/null
LOGOUT_HTTP=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $LOGOUT_TOKEN" \
  "$BASTIO_API_URL/sessions/current")
e2e_assert "logout invalidates access token" test "$LOGOUT_HTTP" = 401

e2e_log "failed connect rolls back the server-side peer"
e2e_login
PEERS_BEFORE=$(e2e_sql 'SELECT count(*) FROM peers;')
if PATH=/nonexistent "$E2E_BIN/bastio" connect >"$E2E_BIN/failed-connect.log" 2>&1; then
  e2e_fail "connect unexpectedly succeeded without wg tooling"
fi
e2e_assert "connect failure reported" e2e_contains "$(cat "$E2E_BIN/failed-connect.log")" 'bring up tunnel'
e2e_assert "no orphan peer after failed connect" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = "$PEERS_BEFORE"

e2e_log "logout while connected tears down the peer"
e2e_login
"$E2E_BIN/bastio" connect --dry-run >/dev/null
PUBLIC_KEY=$(python3 -c 'import json,os; print(json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json"))["public_key"])')
"$E2E_BIN/bastio" logout >/dev/null
e2e_assert "logout removed the peer" test "$(e2e_sql "SELECT count(*) FROM peers WHERE public_key='$PUBLIC_KEY';")" = 0

e2e_log "peer lifecycle: one key per session, no cross-session damage, lease repair"
# two parallel connects with the same token + key -> exactly one wins.
e2e_login
PL_TOKEN=$(e2e_access_token)
PL_KEY=$(openssl rand 32 | base64 -w0)
PL_PEERS_BEFORE=$(e2e_sql 'SELECT count(*) FROM peers;')
PL_LEASES_BEFORE=$(e2e_redis --scan --pattern 'iplease:*' | wc -l)
PL_JOBS=()
for n in 1 2; do
  curl -s -o "$E2E_BIN/pl-par-$n.out" -w '%{http_code}\n' -X POST \
    -H "Authorization: Bearer $PL_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"public_key\":\"$PL_KEY\"}" "$BASTIO_API_URL/sessions" >"$E2E_BIN/pl-par-$n.code" &
  PL_JOBS+=($!)
done
# Wait for the two curls only: a bare `wait` would also wait for bastiod.
wait "${PL_JOBS[@]}"
PL_CODES=$(cat "$E2E_BIN"/pl-par-1.code "$E2E_BIN"/pl-par-2.code | sort | tr '\n' ' ')
e2e_assert "parallel connects: exactly one 200 and one 409 ($PL_CODES)" test "$PL_CODES" = "200 409 "
e2e_assert "parallel connects leave exactly one peer row" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE public_key='$PL_KEY';")" = 1
e2e_assert "parallel connects hold exactly one lease" \
  test "$(e2e_redis --scan --pattern 'iplease:*' | wc -l)" = $((PL_LEASES_BEFORE + 1))
PL_OK=""
for n in 1 2; do
  [ "$(tr -d '\n' <"$E2E_BIN/pl-par-$n.code")" = 200 ] && PL_OK="$E2E_BIN/pl-par-$n.out"
done
PL_IP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["assigned_ip"].split("/")[0])' "$PL_OK")
PL_SESSION=$(e2e_sql "SELECT session_id::text FROM peers WHERE public_key='$PL_KEY';")
e2e_assert "the lease is owned by the session" test "$(e2e_redis GET "iplease:$PL_IP")" = "$PL_SESSION"
# another session reusing the key is refused WITHOUT damaging the first peer.
PL_TOKEN2=$(e2e_bastio_access_token "$BASTIO_API_URL" alice)
PL_CODE=$(curl -s -o "$E2E_BIN/pl-dup.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $PL_TOKEN2" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$PL_KEY\"}" "$BASTIO_API_URL/sessions")
e2e_assert "a second session using the same key gets 409" test "$PL_CODE" = 409
e2e_assert "409 names public_key_in_use" e2e_contains "$(cat "$E2E_BIN/pl-dup.out")" public_key_in_use
e2e_assert "the first session's peer row is untouched" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE public_key='$PL_KEY';")" = 1
e2e_assert "the first session's lease is untouched" test "$(e2e_redis GET "iplease:$PL_IP")" = "$PL_SESSION"
# Redis loses the lease while the peer row survives. The next connect must
# neither fail (500) nor tear the existing peer down; it gets another address
# and the lost lease is repaired for its real owner.
e2e_redis DEL "iplease:$PL_IP" >/dev/null
PL_KEY2=$(openssl rand 32 | base64 -w0)
PL_CODE=$(curl -s -o "$E2E_BIN/pl-repair.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $PL_TOKEN2" -H 'Content-Type: application/json' \
  -d "{\"public_key\":\"$PL_KEY2\"}" "$BASTIO_API_URL/sessions")
e2e_assert "connect after a lost lease succeeds" test "$PL_CODE" = 200
PL_IP2=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["assigned_ip"].split("/")[0])' "$E2E_BIN/pl-repair.out")
e2e_assert "it gets a different address than the stale row" test "$PL_IP2" != "$PL_IP"
e2e_assert "the stale peer row survived" \
  test "$(e2e_sql "SELECT count(*) FROM peers WHERE public_key='$PL_KEY';")" = 1
printf 'lease %s = [%s], owner session = [%s]; repair response: %s\n' "$PL_IP" \
  "$(e2e_redis GET "iplease:$PL_IP")" "$PL_SESSION" "$(cat "$E2E_BIN/pl-repair.out")"
e2e_assert "the lost lease was repaired for its real owner" \
  test "$(e2e_redis GET "iplease:$PL_IP")" = "$PL_SESSION"
# Cleanup: disconnect both sessions; every lease is released exactly once.
curl -fsS -X DELETE -H "Authorization: Bearer $PL_TOKEN2" "$BASTIO_API_URL/sessions/current" >/dev/null
"$E2E_BIN/bastio" logout >/dev/null 2>&1 || curl -fsS -X DELETE -H "Authorization: Bearer $PL_TOKEN" "$BASTIO_API_URL/sessions/current" >/dev/null
if [ "$(e2e_sql 'SELECT count(*) FROM peers;')" != "$PL_PEERS_BEFORE" ]; then
  e2e_sql "SELECT host(assigned_ip), session_id, public_key FROM peers;" >&2
  tail -20 "$E2E_BIN/bastiod.log" >&2
fi
e2e_assert "peer rows are gone after cleanup" test "$(e2e_sql 'SELECT count(*) FROM peers;')" = "$PL_PEERS_BEFORE"
e2e_assert "no lease leaked after cleanup" \
  test "$(e2e_redis --scan --pattern 'iplease:*' | wc -l)" = "$PL_LEASES_BEFORE"

e2e_log "admin API rejects rules the firewall cannot enforce"
PL_RULE_CODE=$(curl -s -o "$E2E_BIN/pl-rule1.out" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"bad-proto","effect":"allow","subjects":{"users":["*"]},"protocols":["any"]}' "$BASTIO_API_URL/admin/rules")
e2e_assert "protocols:[any] is rejected with 400" test "$PL_RULE_CODE" = 400
e2e_assert "400 is invalid_rule" e2e_contains "$(cat "$E2E_BIN/pl-rule1.out")" invalid_rule
PL_RULE_CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"bad-dns","effect":"allow","subjects":{"users":["*"]},"dns":"10.0.0.53\nPostUp = id"}' "$BASTIO_API_URL/admin/rules")
e2e_assert "dns with a newline is rejected with 400" test "$PL_RULE_CODE" = 400
PL_RID=$(e2e_sql "SELECT id::text FROM rules LIMIT 1;")
PL_RULE_CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT \
  -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"name":"bad-put","effect":"allow","subjects":{"users":["*"]},"protocols":["any"]}' "$BASTIO_API_URL/admin/rules/$PL_RID")
e2e_assert "PUT with protocols:[any] is rejected with 400" test "$PL_RULE_CODE" = 400
e2e_assert "no bad rule was stored" test "$(e2e_sql "SELECT count(*) FROM rules WHERE name LIKE 'bad-%';")" = 0

e2e_log "admin: disabling a user revokes sessions and blocks new tunnels"
e2e_login
"$E2E_BIN/bastio" connect --dry-run >/dev/null
DISABLE_CODE=$(curl -s -o "$E2E_BIN/disable.out" -w '%{http_code}' -X PUT \
  -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d '{"status":"disabled"}' "$BASTIO_API_URL/admin/users/$ADMIN_UID")
e2e_assert "user disabled" test "$DISABLE_CODE" = 200
e2e_assert "all sessions of disabled user are revoked" \
  test "$(e2e_sql "SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.external_subject='user-1' AND s.revoked_at IS NULL;")" = 0
e2e_assert "disabled user has no peer left" \
  test "$(e2e_sql "SELECT count(*) FROM peers p JOIN users u ON u.id=(SELECT user_id FROM sessions WHERE id=p.session_id) WHERE u.external_subject='user-1';")" = 0
# The session is dead server-side: disconnect must still clean up locally
# (login is refused while a peer is recorded).
e2e_assert "disconnect cleans up a dead session locally" "$E2E_BIN/bastio" disconnect
# a disabled account no longer gets a session at all (it can complete the
# Google flow, but redeeming the code is refused). The connect-time check stays
# as defence in depth for a token issued just before the disable (unit test
# hardening_test.go).
DIS_CODE=$(e2e_login_code "$BASTIO_API_URL" alice cli)
DIS_HTTP=$(curl -s -o "$E2E_BIN/disabled-login.out" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' -d "{\"code\":\"$DIS_CODE\"}" "$BASTIO_API_URL/auth/login")
e2e_assert "a disabled user cannot redeem a login code (403)" test "$DIS_HTTP" = 403
e2e_assert "the refusal is user_disabled" e2e_contains "$(cat "$E2E_BIN/disabled-login.out")" user_disabled
e2e_assert "no session was created for the disabled user" \
  test "$(e2e_sql "SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.external_subject='user-1' AND s.revoked_at IS NULL;")" = 0
"$E2E_BIN/bastio" logout >/dev/null 2>&1 || true

e2e_log "unauthenticated endpoints are rate limited"
LAST_CODE=200
for _ in $(seq 1 31); do
  LAST_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASTIO_API_URL/auth/google/start?context=cli")
done
e2e_assert "login start flood returns 429" test "$LAST_CODE" = 429

# The disable assertions above leave the shared test user disabled. Restore it
# so the same database can be handed back for manual/dev testing.
e2e_sql "UPDATE users SET status='active' WHERE external_subject='user-1';" >/dev/null

e2e_log "ALL MAIN E2E CHECKS PASSED"
