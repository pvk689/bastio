#!/usr/bin/env bash
# Shared setup and assertion helpers for the E2E scripts.
# Source this file after setting E2E_NAME (main | gateway | ha).
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E_BIN="${BASTIO_E2E_BIN:-/tmp/opencode/bastio-e2e-${E2E_NAME:-main}}"
COMPOSE="$E2E_ROOT/deploy/docker-compose.yml"
# E2E owns a separate database and Redis DB index so TRUNCATE/token cleanup
# never touches a control plane someone is running for manual testing.
E2E_DB_NAME="${BASTIO_E2E_DB_NAME:-bastio_e2e}"
E2E_REDIS_DB="${BASTIO_REDIS_DB:-2}"

e2e_log()  { printf '\n=== %s ===\n' "$*"; }
e2e_pass() { printf 'PASS: %s\n' "$*"; }
e2e_fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# e2e_assert <description> <command> [args...]
e2e_assert() {
  local desc="$1"; shift
  if "$@"; then e2e_pass "$desc"; else e2e_fail "$desc"; fi
}

e2e_contains()     { [[ "$1" == *"$2"* ]]; }
e2e_not_contains() { [[ "$1" != *"$2"* ]]; }
# Display text in source must be English.
e2e_no_vietnamese() {
  ! grep -rqP '[\x{00C0}-\x{01EF}\x{1E00}-\x{1EFF}]' \
    --include='*.go' --include='*.js' --include='*.jsx' --include='*.sh' "$@"
}
e2e_is_html()      { printf '%s' "$1" | grep -Ei '<!doctype[[:space:]]+html|<html' >/dev/null; }

# e2e_json_field <key> — read a scalar field from JSON on stdin.
e2e_json_field() {
  python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

e2e_wait_http() {
  local url="$1" i=0
  until curl -fsS "$url" >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -ge 120 ] && e2e_fail "timeout waiting for $url"
    sleep 0.5
  done
}

e2e_build() {
  # A previous (possibly aborted) run leaves state.json with a recorded peer;
  # `bastio login` refuses to run while one exists, so start from a clean config.
  rm -rf "$E2E_BIN/config"
  mkdir -p "$E2E_BIN/config"
  cd "$E2E_ROOT"
  local c
  for c in bastiod bastio fakeidp bastiogw; do
    go build -o "$E2E_BIN/$c" "./cmd/$c"
  done
}

e2e_services_up() {
  if [ "${BASTIO_E2E_EXTERNAL:-0}" = "1" ]; then return 0; fi
  docker compose -f "$COMPOSE" up -d postgres redis >/dev/null
  local i=0
  until docker compose -f "$COMPOSE" exec -T postgres pg_isready -U bastio -d postgres >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -ge 120 ] && e2e_fail "postgres did not become ready"; sleep 0.5
  done
  # Create the dedicated DB once; bastiod applies migrations to it on startup.
  if ! docker compose -f "$COMPOSE" exec -T postgres psql -U bastio -d postgres -tAc \
      "SELECT 1 FROM pg_database WHERE datname='$E2E_DB_NAME'" | grep 1 >/dev/null; then
    docker compose -f "$COMPOSE" exec -T postgres psql -U bastio -d postgres -c \
      "CREATE DATABASE $E2E_DB_NAME" >/dev/null
  fi
  i=0
  until docker compose -f "$COMPOSE" exec -T postgres pg_isready -U bastio -d "$E2E_DB_NAME" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -ge 120 ] && e2e_fail "$E2E_DB_NAME did not become ready"; sleep 0.5
  done
  i=0
  until docker compose -f "$COMPOSE" exec -T redis redis-cli ping >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -ge 120 ] && e2e_fail "redis did not become ready"; sleep 0.5
  done
  # main.sh deliberately floods /device/code to test rate limiting; clear the
  # E2E-only rate-limit keys so the next script does not start with a full
  # bucket. Never touch the dev Redis DB (index 0).
  docker compose -f "$COMPOSE" exec -T redis sh -c \
    "redis-cli -n $E2E_REDIS_DB --scan --pattern 'bastio:ratelimit:*' | xargs -r redis-cli -n $E2E_REDIS_DB del" \
    >/dev/null 2>&1 || true
}

# The compose services are shared with a dev control plane; leave them up.
e2e_services_down() { :; }

# Reuse a fakeidp already listening on :8089 (e.g. an external CI service);
# never start a second one on the same port. IDP_PID stays empty when reused
# so teardown does not kill somebody else's process.
e2e_start_fakeidp() {
  local log="${1:-$E2E_BIN/idp.log}"
  if (echo >/dev/tcp/127.0.0.1/8089) >/dev/null 2>&1; then
    e2e_log "reusing fakeidp already listening on :8089"
    IDP_PID=""
    return 0
  fi
  "$E2E_BIN/fakeidp" >"$log" 2>&1 & IDP_PID=$!
}

e2e_psql() { docker compose -f "$COMPOSE" exec -T postgres psql -U bastio -d "$E2E_DB_NAME" -c "$1"; }

# Tuples-only query, works with both local compose and CI service containers.
e2e_sql() {
  if [ "${BASTIO_E2E_EXTERNAL:-0}" = "1" ] && command -v psql >/dev/null 2>&1; then
    psql "$BASTIO_DATABASE_URL" -tAc "$1"
  else
    docker compose -f "$COMPOSE" exec -T postgres psql -U bastio -d "$E2E_DB_NAME" -tAc "$1"
  fi
}

# Redis command against the E2E Redis DB index (never the dev index 0).
e2e_redis() {
  if [ "${BASTIO_E2E_EXTERNAL:-0}" = "1" ] && command -v redis-cli >/dev/null 2>&1; then
    local addr="${BASTIO_REDIS_ADDR:-localhost:6379}"
    redis-cli -h "${addr%:*}" -p "${addr##*:}" -n "${BASTIO_REDIS_DB:-$E2E_REDIS_DB}" "$@"
  else
    docker compose -f "$COMPOSE" exec -T redis redis-cli -n "${BASTIO_REDIS_DB:-$E2E_REDIS_DB}" "$@"
  fi
}

e2e_truncate() {
  if [ "${BASTIO_E2E_EXTERNAL:-0}" = "1" ] && command -v psql >/dev/null 2>&1; then
    psql "$BASTIO_DATABASE_URL" -c "TRUNCATE gateway_commands, gateways, rules, sessions, peers, audit_events, user_groups, \"groups\", users RESTART IDENTITY CASCADE;" >/dev/null
  else
    e2e_psql 'TRUNCATE gateway_commands, gateways, rules, sessions, peers, audit_events, user_groups, "groups", users RESTART IDENTITY CASCADE;' >/dev/null
  fi
  # The leases belong to the rows just deleted. Without this a previous run's
  # leases (TTL = session TTL) make the pool look partly used and shift every
  # address the next run expects.
  local k
  for k in $(e2e_redis --scan --pattern 'iplease:*' 2>/dev/null); do
    e2e_redis DEL "$k" >/dev/null 2>&1 || true
  done
}

e2e_teardown() {
  local pids="${BASTIO_PID:-} ${IDP_PID:-} ${GW1_PID:-} ${GW2_PID:-} ${GW3_PID:-} ${GW_PID:-} ${VPN2_PID:-}"
  # shellcheck disable=SC2086 # deliberate word splitting of the PID list
  kill $pids 2>/dev/null || true
  # Wait for them to exit: the next script starts its own control plane on the
  # same DB/Redis, and a lingering one can still hold the maintenance/lease
  # locks (a 1-minute interval replica sets a 48s lock).
  # shellcheck disable=SC2086
  wait $pids 2>/dev/null || true
  e2e_services_down
}

# Approve a device code at fakeidp. When BASTIO_FAKEIDP_APPROVE_SECRET is set (a
# gated or public fakeidp) it is sent as the basic-auth password.
e2e_approve() {
  if [ -n "${BASTIO_FAKEIDP_APPROVE_SECRET:-}" ]; then
    curl -fsS -u "e2e:$BASTIO_FAKEIDP_APPROVE_SECRET" "$1"
  else
    curl -fsS "$1"
  fi
}

# Automated OIDC device flow against fakeidp on :8089. Redirected streams
# already make login non-interactive, but BASTIO_NO_BROWSER=1 states it.
e2e_login() {
  BASTIO_NO_BROWSER=1 "$E2E_BIN/bastio" login >"$E2E_BIN/login.log" 2>&1 &
  local pid=$!
  sleep 2
  local code
  code=$(grep -o 'code=[^ ]*' "$E2E_BIN/login.log" | head -1 | cut -d= -f2 || true)
  [ -n "$code" ] || e2e_fail "no device code in login.log"
  e2e_approve "http://localhost:8089/approve?code=$code" >/dev/null
  wait "$pid"
  e2e_assert "device-flow login" e2e_contains "$(cat "$E2E_BIN/login.log")" 'Logged in'
}

# state.json holds the internal access token; the refresh token is in the
# file-backed keychain under the same config dir on Linux dev machines.
e2e_access_token() {
  python3 -c 'import json,os;print(json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json"))["access_token"])'
}

# Admin API auth: device flow against fakeidp -> internal access token ->
# POST /admin/login -> short-lived admin JWT. The JWT is cached per API URL so
# each script logs in once, even though helpers are called in subshells.
# Call e2e_admin_token_forget after e2e_truncate (users just got wiped).
e2e_admin_token_forget() {
  rm -f "$E2E_BIN/admin.jwt" "$E2E_BIN/admin.jwt.api"
}

# e2e_bastio_access_token <api_url> [fakeidp_user]
# Drives the device flow directly (no CLI state). "alice" has bastio-admins;
# "bob" is an ordinary user, used to assert the admin gate returns 403.
e2e_bastio_access_token() {
  local api="$1" user="${2:-alice}"
  local out="$E2E_BIN/device-code-$user.json" poll="$E2E_BIN/token-poll-$user.json"
  local body device_code uri interval approve status i
  body=$(curl -fsS -X POST -H 'Content-Type: application/json' -d '{}' "$api/device/code") \
    || e2e_fail "POST /device/code failed for $user"
  printf '%s\n' "$body" >"$out"
  device_code=$(printf '%s\n' "$body" | e2e_json_field device_code)
  uri=$(printf '%s\n' "$body" | e2e_json_field verification_uri)
  # /device/code emits time.Duration in nanoseconds; normalise to seconds.
  interval=$(printf '%s\n' "$body" | python3 -c 'import json,sys; v=json.load(sys.stdin).get("interval",1); print(v/1e9 if v>1e6 else v)')
  [ -n "$device_code" ] && [ -n "$uri" ] || e2e_fail "device/code response missing code or uri"
  # fakeidp's verification_uri is /approve?code=...; ?user= selects the identity.
  approve="$uri"
  if [ "$user" != "alice" ]; then
    case "$approve" in *\?*) approve="$approve&user=$user" ;; *) approve="$approve?user=$user" ;; esac
  fi
  e2e_approve "$approve" >/dev/null || e2e_fail "could not approve device code for $user"
  status=000
  for i in $(seq 1 60); do
    status=$(curl -s -o "$poll" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
      -d "{\"grant_type\":\"device_code\",\"device_code\":\"$device_code\"}" "$api/token")
    [ "$status" = 200 ] && break
    sleep "$interval"
  done
  [ "$status" = 200 ] || e2e_fail "token poll for $user did not succeed (last HTTP $status)"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["access_token"])' "$poll"
}

e2e_admin_token() {
  local api="${1:-${BASTIO_API_URL:-}}"
  [ -n "$api" ] || e2e_fail "e2e_admin_token: no API URL given and BASTIO_API_URL is unset"
  local cache="$E2E_BIN/admin.jwt" meta="$E2E_BIN/admin.jwt.api" response="$E2E_BIN/admin-login.json"
  if [ -s "$cache" ] && [ "$(cat "$meta" 2>/dev/null || true)" = "$api" ]; then
    cat "$cache"
    return
  fi
  local access jwt
  access=$(e2e_bastio_access_token "$api" alice)
  curl -fsS -X POST -H 'Content-Type: application/json' \
    -d "{\"token\":\"$access\"}" "$api/admin/login" >"$response" \
    || e2e_fail "POST /admin/login failed"
  jwt=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["access_token"])' "$response")
  [ -n "$jwt" ] || e2e_fail "admin/login response has no access_token"
  (umask 077; printf '%s' "$jwt" >"$cache")
  printf '%s' "$api" >"$meta"
  cat "$cache"
}

e2e_session_ids() {
  curl -fsS -H "Authorization: Bearer $(e2e_admin_token "$1")" "$1/admin/sessions" |
    python3 -c 'import json,sys; print(" ".join(s["ID"] for s in json.load(sys.stdin)))'
}
