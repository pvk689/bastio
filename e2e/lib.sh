#!/usr/bin/env bash
# Shared setup and assertion helpers for the E2E scripts.
# Source this file after setting E2E_NAME (main | gateway | ha).
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E_BIN="${BASTIO_E2E_BIN:-/tmp/opencode/bastio-e2e-${E2E_NAME:-main}}"
# The suite runs the client as root (CI starts it with sudo). That is a normal
# root process, not "sudo for another user": unset the sudo identity so the CLI
# does not try to use the invoking runner user's home. dataplane.sh sets
# SUDO_USER/SUDO_UID/SUDO_GID explicitly for the sudo-semantics case.
unset SUDO_USER SUDO_UID SUDO_GID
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
  # main.sh deliberately floods /auth/google/start to test rate limiting; clear the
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

# e2e_location reads the Location header from curl -D output on stdin.
e2e_location() {
  awk 'BEGIN{IGNORECASE=1} /^location:/{sub(/^[^:]*:[[:space:]]*/,""); sub(/\r$/,""); print; exit}'
}

# e2e_login_code <api> [user] [context]
#
# Drives the browser half of the Google OIDC flow against fakeidp and prints the
# one-time login code. context=cli returns the code shown on the paste-back page,
# context=ui returns the login_code the callback redirects to /ui/ with.
# The callback URL is rewritten onto $api so the flow also works when the
# public URL (https://bastio.test) is not routable, as in the dataplane netns.
e2e_login_code() {
  local api="$1" user="${2:-alice}" ctx="${3:-cli}"
  local start loc callback path status
  local auth_args=(--max-time 15)
  start=$(curl -sS --max-time 15 -o /dev/null -D - "$api/auth/google/start?context=$ctx") \
    || e2e_fail "GET /auth/google/start failed"
  loc=$(printf '%s\n' "$start" | e2e_location)
  [ -n "$loc" ] || e2e_fail "login start did not redirect to the issuer"
  # fakeidp picks the identity with ?user=; it is harmless on a real IdP.
  case "$loc" in *\?*) loc="$loc&user=$user" ;; *) loc="$loc?user=$user" ;; esac
  if [ -n "${BASTIO_FAKEIDP_APPROVE_SECRET:-}" ]; then
    auth_args+=(-H "X-Approve-Secret: $BASTIO_FAKEIDP_APPROVE_SECRET")
  fi
  callback=$(curl -sS -o /dev/null -D - "${auth_args[@]}" "$loc" | e2e_location)
  [ -n "$callback" ] || e2e_fail "fakeidp did not redirect back with a code"
  path=$(python3 -c 'import sys,urllib.parse as u; p=u.urlparse(sys.argv[1]); print(p.path + (("?" + p.query) if p.query else ""))' "$callback")
  status=$(curl -sS --max-time 15 -D "$E2E_BIN/callback.hdr" -o "$E2E_BIN/callback.out" \
    -w '%{http_code}' "$api$path")
  if [ "$status" != 200 ] && [ "$status" != 302 ]; then
    e2e_fail "GET /auth/google/callback returned $status: $(cat "$E2E_BIN/callback.out")"
  fi
  if [ "$ctx" = "ui" ]; then
    python3 - "$E2E_BIN/callback.hdr" <<'PY'
import sys, urllib.parse
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    if line.lower().startswith("location:"):
        q = urllib.parse.urlparse(line.split(":", 1)[1].strip()).query
        print(urllib.parse.parse_qs(q).get("login_code", [""])[0])
        break
PY
  else
    grep -o 'login-code">[^<]*' "$E2E_BIN/callback.out" | head -1 | cut -d'>' -f2
  fi
}

# e2e_login [user]: paste the browser code into a real `bastio login`.
e2e_login() {
  local user="${1:-alice}" code
  code=$(e2e_login_code "${BASTIO_API_URL:-}" "$user" cli)
  [ -n "$code" ] || e2e_fail "no login code in the callback page"
  "$E2E_BIN/bastio" login --code "$code" >"$E2E_BIN/login.log" 2>&1 \
    || e2e_fail "bastio login failed: $(cat "$E2E_BIN/login.log")"
  e2e_assert "Google login" e2e_contains "$(cat "$E2E_BIN/login.log")" 'Logged in'
}

# e2e_seed_engineering gives alice membership of the local "engineering" group,
# which every scenario's rules use. Google logins create users without groups
# (default deny), so the membership must be assigned explicitly.
e2e_seed_engineering() {
  local group="${1:-engineering}" gid uid
  e2e_sql "WITH ins AS (
      INSERT INTO \"groups\" (name, source) VALUES ('$group', 'local')
      ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id
    ) SELECT id FROM ins;" >/dev/null
  gid=$(e2e_sql "SELECT id::text FROM \"groups\" WHERE name='$group';")
  uid=$(e2e_sql "WITH ins AS (
      INSERT INTO users (external_subject, email, display_name)
      VALUES ('user-1', 'alice@example.com', 'Alice')
      ON CONFLICT (external_subject) DO UPDATE SET email = EXCLUDED.email RETURNING id
    ) SELECT id FROM ins;")
  e2e_sql "INSERT INTO user_groups (user_id, group_id) VALUES ('$uid'::uuid, '$gid'::uuid)
           ON CONFLICT DO NOTHING;" >/dev/null
}

# state.json holds the internal access token; the refresh token is in the
# file-backed keychain under the same config dir on Linux dev machines.
e2e_access_token() {
  python3 -c 'import json,os;print(json.load(open(os.environ["XDG_CONFIG_HOME"]+"/bastio/state.json"))["access_token"])'
}

# Admin API auth: UI login code -> POST /admin/login -> short-lived admin JWT.
# The JWT is cached per API URL so each script logs in once, even though helpers
# are called in subshells.
# Call e2e_admin_token_forget after e2e_truncate (users just got wiped).
e2e_admin_token_forget() {
  rm -f "$E2E_BIN/admin.jwt" "$E2E_BIN/admin.jwt.api"
}

# e2e_bastio_access_token <api_url> [fakeidp_user]
# Redeems a CLI login code directly (no CLI state). "alice" is allowlisted as an
# admin; "bob" is an ordinary user, used to assert the admin gate returns 403.
e2e_bastio_access_token() {
  local api="$1" user="${2:-alice}"
  local code response="$E2E_BIN/access-token-$user.json"
  code=$(e2e_login_code "$api" "$user" cli)
  curl -fsS -X POST -H 'Content-Type: application/json' \
    -d "{\"code\":\"$code\"}" "$api/auth/login" >"$response" \
    || e2e_fail "POST /auth/login failed for $user"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["access_token"])' "$response"
}

e2e_admin_token() {
  local api="${1:-${BASTIO_API_URL:-}}"
  [ -n "$api" ] || e2e_fail "e2e_admin_token: no API URL given and BASTIO_API_URL is unset"
  local cache="$E2E_BIN/admin.jwt" meta="$E2E_BIN/admin.jwt.api" response="$E2E_BIN/admin-login.json"
  if [ -s "$cache" ] && [ "$(cat "$meta" 2>/dev/null || true)" = "$api" ]; then
    cat "$cache"
    return
  fi
  local code jwt
  code=$(e2e_login_code "$api" alice ui)
  curl -fsS -X POST -H 'Content-Type: application/json' \
    -d "{\"login_code\":\"$code\"}" "$api/admin/login" >"$response" \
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
