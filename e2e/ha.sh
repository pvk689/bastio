#!/usr/bin/env bash
# shellcheck disable=SC2034 # E2E_NAME and BASTIO_PID are read by the sourced lib.sh and its EXIT trap
# HA path: readiness dependencies and the background session reaper.
set -euo pipefail
E2E_NAME=ha
source "$(dirname "$0")/lib.sh"
trap 'kill ${VPN2_PID:-} 2>/dev/null; e2e_teardown' EXIT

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
export BASTIO_SERVER_ADDR="${BASTIO_SERVER_ADDR:-:18082}"
export BASTIO_REAPER_INTERVAL=1s
# Behave like replicas behind a proxy on this host: believe X-Forwarded-For
# from loopback only (rate limiting by real client address; `localhost` may
# resolve to ::1).
export BASTIO_TRUSTED_PROXIES=127.0.0.0/8,::1/128
export XDG_CONFIG_HOME="$E2E_BIN/config"
export BASTIO_API_URL="http://localhost:${BASTIO_SERVER_ADDR##*:}"
export BASTIO_SERVER_PUBLIC_URL="$BASTIO_API_URL"

"$E2E_BIN/bastiod" >"$E2E_BIN/bastiod.log" 2>&1 & BASTIO_PID=$!
e2e_wait_http "$BASTIO_API_URL/healthz"
# A second replica on the same database/Redis: both run the reaper and the
# maintenance loop, and must not double-handle anything.
BASTIO_SERVER_ADDR=:18092 "$E2E_BIN/bastiod" >"$E2E_BIN/bastiod2.log" 2>&1 & VPN2_PID=$!
e2e_wait_http "http://localhost:18092/healthz"
e2e_truncate
e2e_admin_token_forget
e2e_seed_engineering
# The previous script may have used a 1-minute maintenance interval; its
# lock has a 48s TTL, while this script runs maintenance every second. All
# previous control planes were stopped above, so clear the stale lock.
e2e_redis DEL bastio:maintenance:lock >/dev/null 2>&1 || true

e2e_assert "readyz with postgres + redis" e2e_contains "$(curl -fsS "$BASTIO_API_URL/readyz")" '"status":"ready"'

e2e_log "policy + login"
cat >"$E2E_BIN/rule.json" <<'JSON'
{"name":"e2e-ha","priority":10,"effect":"allow","subjects":{"groups":["engineering"]},"destinations":["10.10.0.0/16"],"full_tunnel":false}
JSON
curl -fsS -X POST -H "Authorization: Bearer $(e2e_admin_token)" -H 'Content-Type: application/json' \
  -d @"$E2E_BIN/rule.json" "$BASTIO_API_URL/admin/rules" >/dev/null

e2e_log "rate limits count real clients behind a trusted proxy"
for _ in $(seq 1 30); do
  curl -s -o /dev/null -H 'X-Forwarded-For: 203.0.113.7' "$BASTIO_API_URL/auth/google/start?context=cli"
done
FLOOD=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 203.0.113.7' "$BASTIO_API_URL/auth/google/start?context=cli")
e2e_assert "the abusive client behind the proxy gets 429" test "$FLOOD" = 429
OTHER=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 198.51.100.9' "$BASTIO_API_URL/auth/google/start?context=cli")
e2e_assert "another client behind the same proxy is NOT limited" test "$OTHER" != 429
e2e_assert "the second replica shares the Redis counter (same client is limited there too)" \
  test "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 203.0.113.7' http://localhost:18092/auth/google/start?context=cli)" = 429
# Clear the buckets this section filled so the rest of the script (and the
# next one) starts clean.
for k in $(e2e_redis --scan --pattern 'bastio:ratelimit:*'); do e2e_redis DEL "$k" >/dev/null; done

e2e_log "create a real session and peer, then expire it"
e2e_login
"$E2E_BIN/bastio" connect --dry-run >/dev/null
e2e_assert "peer exists before expiry" test "$(e2e_sql "SELECT count(*) FROM peers;")" -ge 1
# Admin SSO login also creates a token session (without a peer), and
# /admin/sessions lists newest first. Resolve the session by its peer instead
# of picking an arbitrary row from the list.
SID=$(e2e_sql 'SELECT p.session_id::text FROM peers p LIMIT 1;')
[ -n "$SID" ] || e2e_fail "no session id for the active peer"
PEER_IP=$(e2e_sql "SELECT host(assigned_ip) FROM peers WHERE session_id='$SID'::uuid LIMIT 1;")
e2e_assert "the live peer holds a lease" test "$(e2e_redis EXISTS "iplease:$PEER_IP")" = 1

e2e_log "maintenance restores a lease Redis lost while the peer is alive"
e2e_redis DEL "iplease:$PEER_IP" >/dev/null
for _ in $(seq 1 10); do
  [ "$(e2e_redis EXISTS "iplease:$PEER_IP")" = 1 ] && break
  sleep 1
done
e2e_assert "the lease of the live peer was re-created for its session" \
  test "$(e2e_redis GET "iplease:$PEER_IP")" = "$SID"

e2e_sql "UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE id = '$SID'::uuid;" >/dev/null

e2e_log "wait for the reaper loop"
for _ in $(seq 1 20); do
  REVOKED=$(e2e_sql "SELECT count(*) FROM sessions WHERE id = '$SID'::uuid AND revoked_at IS NOT NULL;")
  [ "$REVOKED" = 1 ] && break
  sleep 1
done
e2e_assert "expired session revoked by reaper" test "$REVOKED" = 1
e2e_assert "peer of expired session removed" test "$(e2e_sql "SELECT count(*) FROM peers;")" = 0
e2e_assert "its lease was released (by exactly one of the two reapers)" \
  test "$(e2e_redis EXISTS "iplease:$PEER_IP")" = 0

e2e_log "ALL HA E2E CHECKS PASSED"
