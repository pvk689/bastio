#!/bin/sh
# Interactive, pipe-to-shell installer for the Bastio stack.
#
#   curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh
#
# Defaults to a full Docker deployment (postgres + redis + bastiod replicas + nginx).
# --mode=gateway installs only the gateway agent into an existing cluster.
# --mode=client installs the CLI binary (no Docker, no root).
# --layout=binary keeps the previous systemd/bastiod installation.
# --trial (Docker server only) runs the mock IdP for a PoC without Google.
#
# stdin is consumed by curl, so prompts are read from /dev/tty. For unattended
# installs set the BASTIO_* variables (or BASTIO_INSTALL_NO_TTY=1 to fail rather than
# wait for a prompt).
set -eu
umask 077

log()  { printf '[bastio-install] %s\n' "$*" >&2; }
die()  { printf '[bastio-install] ERROR: %s\n' "$*" >&2; exit 1; }

MODE="${BASTIO_INSTALL_MODE:-server}"
LAYOUT="${BASTIO_INSTALL_LAYOUT:-docker}"
VERSION="${BASTIO_INSTALL_VERSION:-${BASTIO_VERSION:-latest}}"
# Default source of artifacts: the GitHub Releases of this project. A custom
# BASTIO_INSTALL_BASE_URL (mirror or test) keeps the <base>/<version>/<file> layout.
RELEASES_URL="https://github.com/pvk689/bastio/releases"
IMAGE_PREFIX="${BASTIO_INSTALL_IMAGE_PREFIX:-ghcr.io/pvk689}"
BASE_URL="${BASTIO_INSTALL_BASE_URL:-}"
BIN_DIR="${BASTIO_INSTALL_BIN_DIR:-}"
ROOT="${BASTIO_INSTALL_ROOT:-}"                 # sandbox prefix, tests only
ALLOW_INSECURE="${BASTIO_INSTALL_ALLOW_INSECURE:-0}"
SKIP_HEALTH="${BASTIO_INSTALL_SKIP_HEALTH:-0}"
HTTPS_PORT="${BASTIO_INSTALL_HTTPS_PORT:-443}"
NO_TTY="${BASTIO_INSTALL_NO_TTY:-0}"
HEALTH_URL="${BASTIO_INSTALL_HEALTH_URL:-}"
# Dev mode (fake data plane, every production check skipped) is opt-in only:
# --dev or BASTIO_INSTALL_DEV_MODE=1, then a TTY confirmation (or
# BASTIO_INSTALL_ALLOW_DEV=1 without a TTY). A BASTIO_DEV_MODE inherited through
# `sudo -E` is deliberately ignored: it must never silently reach the .env.
DEV_MODE=0
[ "${BASTIO_INSTALL_DEV_MODE:-0}" != 1 ] || DEV_MODE=1
INHERITED_DEV="${BASTIO_DEV_MODE:-0}"
ALLOW_DEV="${BASTIO_INSTALL_ALLOW_DEV:-0}"
BIND_ADDR="${BASTIO_INSTALL_BIND:-}"
# PoC/trial mode: run the mock OIDC provider shipped in the control-plane image
# instead of Google. Docker server layout only, never for real data.
TRIAL="${BASTIO_INSTALL_TRIAL:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --mode=*)      MODE="${1#--mode=}" ;;
    --layout=*)    LAYOUT="${1#--layout=}" ;;
    --version=*)   VERSION="${1#--version=}" ;;
    --base-url=*)  BASE_URL="${1#--base-url=}" ;;
    --bin-dir=*)   BIN_DIR="${1#--bin-dir=}" ;;
    --root=*)      ROOT="${1#--root=}" ;;
    --dev)         DEV_MODE=1 ;;
    --trial)       TRIAL=1 ;;
    --help|-h)
      cat <<'EOF'
Bastio pipe-to-shell installer (Docker by default)

Modes (BASTIO_INSTALL_MODE or --mode=...):
  server    full stack: postgres + redis + bastiod replicas + nginx + admin UI
  gateway   bastiogw agent joining an existing cluster (host network, NET_ADMIN)
  client    bastio CLI into $HOME/.local/bin (no Docker, no root)

Layout (BASTIO_INSTALL_LAYOUT): docker (default) | binary (systemd, previous behaviour)
The Docker layout runs bastiod as a control plane only (BASTIO_EMBEDDED_DATAPLANE=0);
WireGuard terminates on bastiogw gateways (--mode=gateway). The binary layout
keeps the embedded data plane and needs external PostgreSQL/Redis.

Identity is Google: the installer asks for an OAuth "Web application" client id
and secret plus the admin email allowlist. Register
{public URL}/auth/google/callback as the authorized redirect URI.

--trial (or BASTIO_INSTALL_TRIAL=1, Docker server only) runs the mock IdP
(cmd/fakeidp) from the control-plane image instead of Google. It is a PoC tool:
never use it for real data. A public trial requires the generated approve secret.

--dev (or BASTIO_INSTALL_DEV_MODE=1) enables bastiod dev mode: fake data plane and
no production checks. It asks for confirmation; unattended runs also need
BASTIO_INSTALL_ALLOW_DEV=1. BASTIO_DEV_MODE from the environment is ignored.

Release: BASTIO_VERSION or --version=<tag> pins a release (default: latest).
Docker mode pulls ghcr.io/pvk689/bastiod and bastiogw at that tag instead of
building from source. Binary and client modes download
bastio-<os>-<arch>.tar.gz (plus its .sha256) from the GitHub Release; set
BASTIO_INSTALL_BASE_URL to use a mirror laid out as <base>/<version>/<file>.
Local override: BASTIO_INSTALL_BIN_DIR. Image registry prefix:
BASTIO_INSTALL_IMAGE_PREFIX.

Prompts are read from /dev/tty because stdin is used by curl. Set BASTIO_* vars
(or BASTIO_INSTALL_NO_TTY=1) for unattended installs.
EOF
      exit 0
      ;;
    *) die "unknown argument '$1' (try --help)" ;;
  esac
  shift
done

# Validate only after every flag has been parsed, so --mode=/--layout= are
# checked too (they used to bypass validation).
case "$MODE" in
  server|client|gateway) ;;
  *) die "invalid mode '$MODE' (server, gateway or client)" ;;
esac
case "$LAYOUT" in
  docker|binary) ;;
  *) die "invalid layout '$LAYOUT' (docker or binary)" ;;
esac
case "$TRIAL" in
  0|1) ;;
  *) die "BASTIO_INSTALL_TRIAL must be 0 or 1" ;;
esac
if [ "$TRIAL" = 1 ]; then
  [ "$MODE" = server ] || die "--trial only applies to --mode=server"
  [ "$LAYOUT" = docker ] || die "--trial needs the Docker layout (the mock IdP ships in the control-plane image)"
fi
if [ "$MODE" = client ]; then LAYOUT=binary; fi

syspath() {
  case "$ROOT" in
    ""|"/") printf '%s' "$1" ;;
    /*)     printf '%s%s' "$ROOT" "$1" ;;
    *)      die "BASTIO_INSTALL_ROOT must be an absolute path" ;;
  esac
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

random_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

# systemd EnvironmentFile / docker env_file values must be simple one-line
# KEY=value pairs. Refuse values that could break parsing or be re-expanded.
check_value() {
  key=$1; val=$2
  case "$val" in
    *[\ \'\"\$\`\;\\[\]]*|*'
'*) die "$key contains whitespace or a shell metacharacter; use a simple value" ;;
  esac
}

# Mirrors config.strongAdminJWTSecret: reject short and well-known HS256 keys
# (including the fixed dev secret, which anyone can read in the source).
check_admin_secret() {
  [ "${#1}" -ge 16 ] || die "admin JWT secret must be at least 16 characters"
  lower=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
  case "$lower" in
    dev-admin|dev-admin-jwt-secret|dev-admin-jwt-secret-shared-across-dev-replicas|admin|change-me|secret)
      die "admin JWT secret is a well-known value; use a random one (openssl rand -hex 32)" ;;
  esac
}

# Read KEY from an env file (first match), empty when absent.
env_get() { sed -n "s/^$2=//p" "$1" | head -n 1; }

TTY_FD=0
if [ "$NO_TTY" != 1 ] && exec 3<>/dev/tty 2>/dev/null; then TTY_FD=3; fi

ANSWER=""
prompt_for() {
  label=$1; current=$2; default=$3
  if [ -n "$current" ]; then ANSWER=$current; return; fi
  if [ "$TTY_FD" -eq 0 ]; then
    # Unattended installs accept a safe default, but never invent a required
    # value (public URL, IdP issuer, gateway name, ...).
    [ -n "$default" ] || die "$label is required (no TTY: set the matching BASTIO_* variable)"
    ANSWER=$default
    return
  fi
  if [ -n "$default" ]; then printf '%s [%s]: ' "$label" "$default" >&3; else printf '%s: ' "$label" >&3; fi
  IFS= read -r ANSWER <&3 || ANSWER=""
  [ -n "$ANSWER" ] || ANSWER=$default
  [ -n "$ANSWER" ] || die "$label is required"
}

prompt_secret() {
  label=$1; current=$2; default=$3; hint=${4:-Enter to generate}
  if [ -n "$current" ]; then ANSWER=$current; return; fi
  if [ "$TTY_FD" -eq 0 ]; then
    # Unattended installs accept the generated default (or an empty value for
    # optional secrets); required non-secret values are handled by prompt_for.
    ANSWER=$default
    return 0
  fi
  printf '%s (hidden; %s): ' "$label" "$hint" >&3
  if command -v stty >/dev/null 2>&1; then
    stty -echo <&3
    IFS= read -r ANSWER <&3 || ANSWER=""
    stty echo <&3
    printf '\n' >&3
  else
    IFS= read -r ANSWER <&3 || ANSWER=""
  fi
  [ -n "$ANSWER" ] || ANSWER=$default
}

OS=$(uname -s)
case "$OS" in
  Linux)  OS=linux ;;
  Darwin) OS=darwin ;;
  MINGW*|MSYS*|CYGWIN*) OS=windows ;;
  *) die "unsupported OS: $OS" ;;
esac
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $ARCH" ;;
esac

if [ "$MODE" != client ] && [ "$OS" != linux ]; then
  die "server and gateway modes require Linux (use client mode on $OS)"
fi
if [ "$MODE" != client ] && [ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ]; then
  die "server and gateway modes require root (or BASTIO_INSTALL_ROOT for a sandbox test)"
fi

case "$VERSION" in
  ""|*[!A-Za-z0-9._-]*) die "invalid version '$VERSION' (letters, digits, dot, dash, underscore)" ;;
esac
case "$BASE_URL" in
  ""|https://*) ;;
  http://127.0.0.1*|http://localhost*|file://*)
    [ "$ALLOW_INSECURE" = 1 ] || die "insecure base URL needs BASTIO_INSTALL_ALLOW_INSECURE=1" ;;
  *) die "BASTIO_INSTALL_BASE_URL must use https" ;;
esac

TMP=$(mktemp -d "${TMPDIR:-/tmp}/bastio-install.XXXXXX") || die "cannot create temp dir"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "need sha256sum or shasum to verify the artifact"; fi
}

# Verify, reject unsafe paths, extract. Used for both source and binary tarballs.
fetch_archive() {
  name=$1; dest=$2
  need_cmd curl tar
  if [ -n "$BASE_URL" ]; then
    url="$BASE_URL/$VERSION/$name"
  elif [ "$VERSION" = latest ]; then
    url="$RELEASES_URL/latest/download/$name"
  else
    url="$RELEASES_URL/download/$VERSION/$name"
  fi
  log "downloading $url"
  # https only (also across redirects); file:// / loopback http are test-only
  # and already gated by BASTIO_INSTALL_ALLOW_INSECURE above.
  proto=""
  case "$BASE_URL" in ""|https://*) proto="--proto =https --proto-redir =https" ;; esac
  # shellcheck disable=SC2086
  curl -fsSL $proto "$url" -o "$TMP/$name" || die "download failed: $url"
  # shellcheck disable=SC2086
  curl -fsSL $proto "$url.sha256" -o "$TMP/$name.sha256" || die "download failed: $url.sha256"
  expected=$(awk 'NR==1 {print $1}' "$TMP/$name.sha256")
  [ "$(printf '%s' "$expected" | wc -c | tr -d ' ')" = 64 ] || die "invalid checksum file for $name"
  [ "$(sha256_file "$TMP/$name")" = "$expected" ] || die "SHA-256 mismatch for $name: refusing to install"
  tar -tzf "$TMP/$name" | while IFS= read -r entry; do
    case "$entry" in
      /*|../*|*/../*|*/..) exit 1 ;;
    esac
  done || die "archive $name contains an unsafe path"
  # Symlinks and hardlinks can redirect later entries outside $dest.
  tar -tvzf "$TMP/$name" | while IFS= read -r entry; do
    case "$entry" in
      l*|h*) exit 1 ;;
    esac
  done || die "archive $name contains an unsafe path (link entry)"
  mkdir -p "$dest"
  tar -xzf "$TMP/$name" -C "$dest" || die "cannot extract $name"
}

# ---------------------------------------------------------------- client ---
if [ "$MODE" = client ]; then
  prompt_for 'Bastio API URL' "${BASTIO_API_URL:-}" 'https://bastio.example.com'
  API_URL=$ANSWER
  check_value BASTIO_API_URL "$API_URL"
  if [ -n "$BIN_DIR" ]; then
    [ -d "$BIN_DIR" ] || die "BASTIO_INSTALL_BIN_DIR is not a directory: $BIN_DIR"
    RELEASE=$BIN_DIR
  else
    fetch_archive "bastio-$OS-$ARCH.tar.gz" "$TMP/release"
    RELEASE="$TMP/release/bin"
  fi
  [ -f "$RELEASE/bastio" ] || die "artifact is missing bin/bastio"
  [ -n "${HOME:-}" ] || die "HOME is not set"
  mkdir -p "$HOME/.local/bin" "$HOME/.config/bastio"
  install -m 0755 "$RELEASE/bastio" "$HOME/.local/bin/bastio"
  CFG="$HOME/.config/bastio/config.yaml"
  if [ -f "$CFG" ]; then log "keeping existing $CFG"; else
    printf 'api_url: "%s"\n' "$API_URL" > "$CFG"; chmod 0600 "$CFG"; fi
  log "client installed to $HOME/.local/bin (add it to PATH); next: bastio login"
  exit 0
fi

# ------------------------------------------------------- gather settings ---
# An existing installation owns its secrets: re-running to upgrade must not
# rotate them just because the caller exported a different value.
EXISTING_ENV=""
case "$MODE:$LAYOUT" in
  server:docker)  EXISTING_ENV=$(syspath /opt/bastio-server/.env) ;;
  server:binary)  EXISTING_ENV=$(syspath /etc/bastio/bastiod.env) ;;
esac
OLD_DB_URL=""; OLD_OIDC_SECRET=""; OLD_REDIS_PASSWORD=""
OLD_OIDC_CLIENT=""; OLD_ADMIN_EMAILS=""; OLD_FAKEIDP_APPROVE=""; OLD_OIDC_ISSUER=""
if [ -n "$EXISTING_ENV" ] && [ -f "$EXISTING_ENV" ]; then
  SECRET=$(env_get "$EXISTING_ENV" BASTIO_ADMIN_JWT_SECRET)
  BOOTSTRAP=$(env_get "$EXISTING_ENV" BASTIO_GATEWAY_BOOTSTRAP_TOKEN)
  # The embedded Postgres volume keeps the first password forever, so a new
  # random one would break `bastiod -migrate` after an upgrade. Generated secrets
  # always come from the existing env; operator-supplied ones (OIDC client
  # secret, Redis password) are kept unless the caller passes a new value.
  OLD_DB_URL=$(env_get "$EXISTING_ENV" BASTIO_DATABASE_URL)
  OLD_OIDC_SECRET=$(env_get "$EXISTING_ENV" BASTIO_OIDC_CLIENT_SECRET)
  OLD_OIDC_CLIENT=$(env_get "$EXISTING_ENV" BASTIO_OIDC_CLIENT_ID)
  OLD_OIDC_ISSUER=$(env_get "$EXISTING_ENV" BASTIO_OIDC_ISSUER)
  OLD_ADMIN_EMAILS=$(env_get "$EXISTING_ENV" BASTIO_ADMIN_EMAILS)
  # The mock IdP approve secret lives next to the env file, not inside it: the
  # control plane never needs it.
  if [ -f "$(dirname "$EXISTING_ENV")/fakeidp-approve.token" ]; then
    OLD_FAKEIDP_APPROVE=$(head -n 1 "$(dirname "$EXISTING_ENV")/fakeidp-approve.token")
  fi
  OLD_REDIS_PASSWORD=$(env_get "$EXISTING_ENV" BASTIO_REDIS_PASSWORD)
  if [ "$(env_get "$EXISTING_ENV" BASTIO_DEV_MODE)" = 1 ] && [ "$DEV_MODE" != 1 ]; then
    log "previous install ran in dev mode; it is NOT preserved (re-run with --dev to keep it)"
  fi
else
  SECRET=""; BOOTSTRAP=""
fi

if [ "$MODE" = server ]; then
  prompt_for 'Public HTTPS URL' "${BASTIO_SERVER_PUBLIC_URL:-}" ''
  PUBLIC_URL=$ANSWER
  case "$PUBLIC_URL" in https://*) ;; *) die "BASTIO_SERVER_PUBLIC_URL must be HTTPS" ;; esac
  # Trailing slash would double in {public_url}/auth/google/callback.
  PUBLIC_URL=${PUBLIC_URL%/}
  prompt_for 'TLS mode (proxy|self)' "${BASTIO_INSTALL_TLS_MODE:-proxy}" 'proxy'
  TLS_MODE=$ANSWER
  case "$TLS_MODE" in proxy|self) ;; *) die "TLS mode must be proxy or self" ;; esac
  TLS_CERT=""; TLS_KEY=""
  if [ "$TLS_MODE" = self ]; then
    prompt_for 'TLS fullchain.pem path' "${BASTIO_TLS_CERT:-}" ''
    TLS_CERT=$ANSWER
    prompt_for 'TLS privkey.pem path' "${BASTIO_TLS_KEY:-}" ''
    TLS_KEY=$ANSWER
    [ -r "$TLS_CERT" ] && [ -r "$TLS_KEY" ] || die "certificate files are not readable"
  fi
  prompt_for 'HTTP port exposed by nginx' "${BASTIO_INSTALL_HTTP_PORT:-8080}" '8080'
  HTTP_PORT=$ANSWER
  if [ "$TLS_MODE" = self ]; then
    prompt_for 'HTTPS port exposed by nginx' "$HTTPS_PORT" '443'
    HTTPS_PORT=$ANSWER
    case "$HTTPS_PORT" in ''|*[!0-9]*) die 'HTTPS port must be numeric' ;; esac
  fi
  # The binary layout runs on the host, where the compose hostnames
  # `postgres`/`redis` do not exist: it needs external services.
  STORE_DEFAULT=embedded
  [ "$LAYOUT" != binary ] || STORE_DEFAULT=external
  prompt_for 'Database (embedded|external)' "${BASTIO_INSTALL_DB_MODE:-$STORE_DEFAULT}" "$STORE_DEFAULT"
  DB_MODE=$ANSWER
  case "$DB_MODE" in embedded|external) ;; *) die "DB mode must be embedded or external" ;; esac
  if [ "$DB_MODE" = external ]; then
    prompt_for 'External PostgreSQL DSN' "${OLD_DB_URL:-${BASTIO_DATABASE_URL:-}}" ''
    DB_URL=$ANSWER
  else
    DB_PASSWORD_OLD=""
    case "$OLD_DB_URL" in
      postgres://bastio:*@postgres:5432/bastio*)
        DB_PASSWORD_OLD=${OLD_DB_URL#postgres://bastio:}; DB_PASSWORD_OLD=${DB_PASSWORD_OLD%%@*} ;;
    esac
    prompt_secret 'PostgreSQL password' "${DB_PASSWORD_OLD:-${BASTIO_INSTALL_DB_PASSWORD:-}}" "$(random_secret)"
    DB_PASSWORD=$ANSWER
    # Embedded in a URL and in compose YAML: keep it to URL-unreserved chars.
    case "$DB_PASSWORD" in
      ''|*[!A-Za-z0-9._~-]*) die "PostgreSQL password may only contain letters, digits and . _ ~ -" ;;
    esac
    DB_URL="postgres://bastio:$DB_PASSWORD@postgres:5432/bastio?sslmode=disable"
  fi
  prompt_for 'Redis (embedded|external)' "${BASTIO_INSTALL_REDIS_MODE:-$STORE_DEFAULT}" "$STORE_DEFAULT"
  REDIS_MODE=$ANSWER
  case "$REDIS_MODE" in embedded|external) ;; *) die "Redis mode must be embedded or external" ;; esac
  if [ "$LAYOUT" = binary ] && { [ "$DB_MODE" = embedded ] || [ "$REDIS_MODE" = embedded ]; }; then
    die "the binary layout needs external PostgreSQL and Redis (BASTIO_INSTALL_DB_MODE=external BASTIO_INSTALL_REDIS_MODE=external)"
  fi
  if [ "$REDIS_MODE" = external ]; then
    prompt_for 'External Redis address' "${BASTIO_REDIS_ADDR:-}" ''
    REDIS_ADDR=$ANSWER
  else
    REDIS_ADDR='redis:6379'
  fi
  # Google is the only identity provider: a confidential OIDC web client whose
  # redirect URI is {public_url}/auth/google/callback. There is no IdP group and
  # no device authorization endpoint any more; admins are the email allowlist.
  TRIAL_APPROVE=""
  if [ "$TRIAL" = 1 ]; then
    OIDC_ISSUER="${PUBLIC_URL}/fakeidp"
    OIDC_CLIENT="${BASTIO_OIDC_CLIENT_ID:-bastio}"
    OIDC_SECRET="${BASTIO_OIDC_CLIENT_SECRET:-fake-client-secret}"
    ADMIN_EMAILS="${BASTIO_ADMIN_EMAILS:-alice@example.com}"
    TRIAL_APPROVE="${BASTIO_FAKEIDP_APPROVE_SECRET:-$OLD_FAKEIDP_APPROVE}"
    [ -n "$TRIAL_APPROVE" ] || TRIAL_APPROVE=$(random_secret)
    check_value BASTIO_FAKEIDP_APPROVE_SECRET "$TRIAL_APPROVE"
    log "trial mode: the mock IdP will be served at $OIDC_ISSUER (never for real data)"
  else
    OIDC_ISSUER="${BASTIO_OIDC_ISSUER:-${OLD_OIDC_ISSUER:-https://accounts.google.com}}"
    prompt_for 'Google OAuth client ID' "${BASTIO_OIDC_CLIENT_ID:-$OLD_OIDC_CLIENT}" ''
    OIDC_CLIENT=$ANSWER
    prompt_secret 'Google OAuth client secret' "${BASTIO_OIDC_CLIENT_SECRET:-$OLD_OIDC_SECRET}" '' 'required'
    OIDC_SECRET=$ANSWER
    prompt_for 'Admin Google emails (comma separated)' "${BASTIO_ADMIN_EMAILS:-$OLD_ADMIN_EMAILS}" ''
    ADMIN_EMAILS=$ANSWER
    [ -n "$OIDC_CLIENT" ] || die "a Google OAuth client ID is required: create an OAuth client of type Web application and set BASTIO_OIDC_CLIENT_ID"
    [ -n "$OIDC_SECRET" ] || die "a Google OAuth client secret is required (BASTIO_OIDC_CLIENT_SECRET)"
    [ -n "$ADMIN_EMAILS" ] || die "at least one admin Google address is required (BASTIO_ADMIN_EMAILS)"
  fi
  prompt_secret 'Admin JWT secret' "${SECRET:-${BASTIO_ADMIN_JWT_SECRET:-}}" "$(random_secret)"
  SECRET=$ANSWER
  check_admin_secret "$SECRET"
  prompt_secret 'Gateway bootstrap token' "${BOOTSTRAP:-${BASTIO_GATEWAY_BOOTSTRAP_TOKEN:-}}" "$(random_secret)"
  BOOTSTRAP=$ANSWER
  prompt_for 'WireGuard endpoint' "${BASTIO_WG_ENDPOINT:-}" "$(printf '%s' "$PUBLIC_URL" | sed 's|^https\?://||; s|/.*||'):51820"
  WG_ENDPOINT=$ANSWER
  prompt_for 'WireGuard subnet' "${BASTIO_WG_SUBNET:-}" '10.42.0.0/24'
  WG_SUBNET=$ANSWER
  prompt_for 'bastiod replicas (1|2)' "${BASTIO_INSTALL_REPLICAS:-2}" '2'
  REPLICAS=$ANSWER
  case "$REPLICAS" in 1|2) ;; *) die "replicas must be 1 or 2" ;; esac
  ADMIN_TTL="${BASTIO_ADMIN_TTL:-1h}"
  REDIS_PASSWORD="${BASTIO_REDIS_PASSWORD:-$OLD_REDIS_PASSWORD}"
  REDIS_DB="${BASTIO_REDIS_DB:-}"
else
  # gateway joining an existing cluster
  prompt_for 'Control plane URL' "${BASTIO_GW_CONTROL_URL:-}" ''
  GW_CONTROL=$ANSWER
  case "$GW_CONTROL" in https://*) ;; *) die "BASTIO_GW_CONTROL_URL must be HTTPS" ;; esac
  prompt_for 'Gateway name' "${BASTIO_GW_NAME:-}" ''
  GW_NAME=$ANSWER
  prompt_for 'Region' "${BASTIO_GW_REGION:-}" 'default'
  GW_REGION=$ANSWER
  prompt_for 'Gateway endpoint (host:port)' "${BASTIO_GW_ENDPOINT:-}" ''
  GW_ENDPOINT=$ANSWER
  prompt_for 'Lease subnet CIDR' "${BASTIO_GW_SUBNET:-}" ''
  GW_SUBNET=$ANSWER
  prompt_for 'Destination CIDRs (comma separated)' "${BASTIO_GW_DESTINATIONS:-}" ''
  GW_DESTS=$ANSWER
  prompt_for 'WireGuard interface' "${BASTIO_GW_INTERFACE:-}" 'wg0'
  GW_IFACE=$ANSWER
  prompt_secret 'Bootstrap or identity token' "${BASTIO_GW_TOKEN:-}" ''
  GW_TOKEN=$ANSWER
  GW_TOKEN_FILE="${BASTIO_GW_TOKEN_FILE:-}"
  if [ -z "$GW_TOKEN" ] && [ -z "$GW_TOKEN_FILE" ]; then
    die "set BASTIO_GW_TOKEN or BASTIO_GW_TOKEN_FILE"
  fi
fi

# Fail-closed even before any files are written. TLS mode/URL checks happen
# while gathering; here only the explicit dev-mode opt-in remains.
if [ "$INHERITED_DEV" = 1 ] && [ "$DEV_MODE" != 1 ]; then
  log "ignoring inherited BASTIO_DEV_MODE=1 (use --dev or BASTIO_INSTALL_DEV_MODE=1 to opt in)"
fi
if [ "$DEV_MODE" = 1 ]; then
  [ "$MODE" = server ] || die "dev mode only applies to --mode=server"
  log "WARNING: dev mode uses a fake data plane and skips production checks; never use it for real traffic"
  if [ "$TTY_FD" -ne 0 ]; then
    printf "Type 'dev' to confirm dev mode: " >&3
    IFS= read -r ANSWER <&3 || ANSWER=""
    [ "$ANSWER" = dev ] || die "dev mode not confirmed"
  else
    [ "$ALLOW_DEV" = 1 ] || die "dev mode without a TTY needs BASTIO_INSTALL_ALLOW_DEV=1"
  fi
fi

for pair in "PUBLIC_URL:${PUBLIC_URL:-}" "OIDC_CLIENT:${OIDC_CLIENT:-}" "ADMIN_EMAILS:${ADMIN_EMAILS:-}" \
            "SECRET:${SECRET:-}" "GW_CONTROL:${GW_CONTROL:-}" "GW_NAME:${GW_NAME:-}"; do
  key=${pair%%:*}; val=${pair#*:}
  [ -z "$val" ] || check_value "$key" "$val"
done

# ------------------------------------------------ acquire binaries / images ---
if [ "$LAYOUT" = docker ]; then
  INSTALL_DIR=$(syspath /opt/bastio-server)
  [ "$MODE" = gateway ] && INSTALL_DIR=$(syspath /opt/bastio-gateway)
  mkdir -p "$INSTALL_DIR"
  need_cmd docker
else
  if [ -n "$BIN_DIR" ]; then
    [ -d "$BIN_DIR" ] || die "BASTIO_INSTALL_BIN_DIR is not a directory: $BIN_DIR"
    RELEASE=$BIN_DIR
  else
    fetch_archive "bastio-$OS-$ARCH.tar.gz" "$TMP/release"
    RELEASE="$TMP/release/bin"
  fi
fi

# ----------------------------------------------------------- docker server ---
if [ "$MODE" = server ] && [ "$LAYOUT" = docker ]; then
  mkdir -p "$INSTALL_DIR/certs" "$INSTALL_DIR/state"
  # bastiod runs as uid 65532 and keeps its server key in /data (./state).
  chown 65532:65532 "$INSTALL_DIR/state" 2>/dev/null || chmod 0777 "$INSTALL_DIR/state"
  if [ "$TLS_MODE" = self ]; then
    install -m 0600 "$TLS_CERT" "$INSTALL_DIR/certs/fullchain.pem"
    install -m 0600 "$TLS_KEY" "$INSTALL_DIR/certs/privkey.pem"
  fi

  ENV_FILE="$INSTALL_DIR/.env"
  NEWENV="$TMP/docker.env"
  : > "$NEWENV"
  emit() { check_value "$1" "$2"; printf '%s=%s\n' "$1" "$2" >> "$NEWENV"; }
  emit BASTIO_SERVER_ADDR ':8080'
  emit BASTIO_SERVER_PUBLIC_URL "$PUBLIC_URL"
  emit BASTIO_TLS_UPSTREAM 1
  # nginx (this stack) is bastiod's only HTTP peer: believe its X-Forwarded-For so
  # rate limits count real clients, not the proxy address.
  emit BASTIO_TRUSTED_PROXIES "${BASTIO_TRUSTED_PROXIES:-172.16.0.0/12,192.168.0.0/16,10.0.0.0/8}"
  # The unprivileged container has no NET_ADMIN: bastiod is a control plane only
  # and gateways (--mode=gateway) terminate WireGuard. Unlike dev mode this
  # keeps every production check (HTTPS, TLS, strong admin secret) active.
  if [ "$DEV_MODE" = 1 ]; then emit BASTIO_DEV_MODE 1; else emit BASTIO_EMBEDDED_DATAPLANE 0; fi
  emit BASTIO_DATABASE_URL "$DB_URL"
  emit BASTIO_REDIS_ADDR "$REDIS_ADDR"
  [ -z "$REDIS_PASSWORD" ] || emit BASTIO_REDIS_PASSWORD "$REDIS_PASSWORD"
  [ -z "$REDIS_DB" ] || emit BASTIO_REDIS_DB "$REDIS_DB"
  emit BASTIO_OIDC_ISSUER "$OIDC_ISSUER"
  # An internal-only IdP (a docker service such as http://fakeidp:8089) is the one
  # case production validation lets through on http, and only for non-public
  # hosts: bastiod still refuses an http issuer on a public name.
  case "$OIDC_ISSUER" in http://*) emit BASTIO_OIDC_ALLOW_INSECURE_ISSUER 1 ;; esac
  emit BASTIO_OIDC_CLIENT_ID "$OIDC_CLIENT"
  emit BASTIO_OIDC_CLIENT_SECRET "$OIDC_SECRET"
  emit BASTIO_WG_ENDPOINT "$WG_ENDPOINT"
  emit BASTIO_WG_SUBNET "$WG_SUBNET"
  emit BASTIO_WG_KEY_FILE '/data/wg0.key'
  emit BASTIO_ADMIN_JWT_SECRET "$SECRET"
  emit BASTIO_ADMIN_EMAILS "$ADMIN_EMAILS"
  emit BASTIO_ADMIN_TTL "$ADMIN_TTL"
  emit BASTIO_GATEWAY_BOOTSTRAP_TOKEN "$BOOTSTRAP"
  install -m 0600 "$NEWENV" "$ENV_FILE"
  # Keep a copy of the bootstrap credential available to gateway hosts.
  printf '%s\n' "$BOOTSTRAP" > "$INSTALL_DIR/gateway-bootstrap.token"
  chmod 0600 "$INSTALL_DIR/gateway-bootstrap.token"
  if [ "$TRIAL" = 1 ]; then
    # Browser password for the mock IdP's /authorize page (basic auth; any
    # username, this value as the password).
    printf '%s\n' "$TRIAL_APPROVE" > "$INSTALL_DIR/fakeidp-approve.token"
    chmod 0600 "$INSTALL_DIR/fakeidp-approve.token"
  fi

  UPSTREAM="    server bastiod-1:8080 max_fails=2 fail_timeout=10s;"
  [ "$REPLICAS" != 2 ] || UPSTREAM="$UPSTREAM
    server bastiod-2:8080 max_fails=2 fail_timeout=10s;"
  {
    printf 'upstream bastiod {\n%s\n    keepalive 32;\n}\n\n' "$UPSTREAM"
    printf 'server {\n'
    if [ "$TLS_MODE" = self ]; then
      printf '    listen 443 ssl default_server;\n'
      printf '    ssl_certificate /etc/nginx/certs/fullchain.pem;\n'
      printf '    ssl_certificate_key /etc/nginx/certs/privkey.pem;\n'
    else
      printf '    listen %s default_server;\n' "$HTTP_PORT"
    fi
    cat <<'EOF'
    server_name _;
    location = /healthz { proxy_pass http://bastiod/healthz; proxy_http_version 1.1; proxy_set_header Connection ""; access_log off; }
    # Real readiness: bastiod /readyz pings Postgres and Redis. A constant 200
    # here would report ready with every backend down.
    location = /readyz { proxy_pass http://bastiod/readyz; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_next_upstream error timeout http_502 http_503 http_504; access_log off; }
    # Google sign-in starts and ends on bastiod: the state/PKCE redirect and the
    # authorization-code callback must never be cached or answered locally.
    location /auth/ {
        proxy_pass http://bastiod;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_read_timeout 30s;
    }
EOF
    if [ "$TRIAL" = 1 ]; then
      # The mock IdP is mounted under /fakeidp on the same domain, so its issuer
      # is the public HTTPS URL and the browser can reach /authorize.
      cat <<'EOF'
    location /fakeidp/ {
        proxy_pass http://fakeidp:8089/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_read_timeout 30s;
    }
EOF
    fi
    cat <<'EOF'
    location / {
        proxy_pass http://bastiod;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # Overwrite, never append (bastiod rate limits by the right-most untrusted
        # entry). Behind another proxy add set_real_ip_from/real_ip_header here.
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_read_timeout 65s;
    }
}
EOF
  } > "$INSTALL_DIR/nginx.conf"

  COMPOSE="$INSTALL_DIR/docker-compose.yml"
  {
    printf 'name: bastio\n\nservices:\n'
    if [ "$DB_MODE" = embedded ]; then
      printf '  postgres:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_USER: bastio\n      POSTGRES_PASSWORD: %s\n      POSTGRES_DB: bastio\n    volumes:\n      - pgdata:/var/lib/postgresql/data\n    healthcheck:\n      test: ["CMD-SHELL", "pg_isready -U bastio -d bastio"]\n      interval: 5s\n      timeout: 3s\n      retries: 10\n' "$DB_PASSWORD"
      printf '  redis:\n    image: redis:7-alpine\n    volumes:\n      - redata:/data\n    healthcheck:\n      test: ["CMD", "redis-cli", "ping"]\n      interval: 5s\n      timeout: 3s\n      retries: 10\n'
    fi
    for n in 1 2; do
      [ "$n" -le "$REPLICAS" ] || continue
      printf '  bastiod-%s:\n    image: %s/bastiod:${BASTIO_VERSION:-%s}\n    env_file: .env\n    volumes:\n      - ./state:/data\n' "$n" "$IMAGE_PREFIX" "${VERSION#v}"
      if [ "$DB_MODE" = embedded ] || [ "$REDIS_MODE" = embedded ]; then
        printf '    depends_on:\n'
        [ "$DB_MODE" != embedded ] || printf '      postgres:\n        condition: service_healthy\n'
        [ "$REDIS_MODE" != embedded ] || printf '      redis:\n        condition: service_healthy\n'
      fi
      printf '    restart: unless-stopped\n'
    done
    if [ "$TRIAL" = 1 ]; then
      # Mock OIDC provider from the control-plane image, reachable only through
      # nginx at /fakeidp/ (no published port). The browser signs in there with
      # basic auth: any username, the approve secret as the password.
      printf '  fakeidp:\n    image: %s/bastiod:${BASTIO_VERSION:-%s}\n    entrypoint: ["/usr/local/bin/fakeidp"]\n    environment:\n      BASTIO_FAKEIDP_PUBLIC_URL: "%s/fakeidp"\n      BASTIO_FAKEIDP_CLIENT_ID: "%s"\n      BASTIO_FAKEIDP_CLIENT_SECRET: "%s"\n      BASTIO_FAKEIDP_APPROVE_SECRET: "%s"\n    restart: unless-stopped\n' \
        "$IMAGE_PREFIX" "${VERSION#v}" "$PUBLIC_URL" "$OIDC_CLIENT" "$OIDC_SECRET" "$TRIAL_APPROVE"
    fi
    printf '  nginx:\n    image: nginx:1.27-alpine\n    ports:\n'
    if [ "$TLS_MODE" = self ]; then
      printf '      - "%s%s:443"\n    volumes:\n      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro\n      - ./certs:/etc/nginx/certs:ro\n' "${BIND_ADDR:+$BIND_ADDR:}" "$HTTPS_PORT"
    else
      # TLS is terminated by a proxy in front: bastiod trusts BASTIO_TLS_UPSTREAM, so
      # the plaintext port must not be reachable from outside the host.
      printf '      - "%s:%s:%s"\n    volumes:\n      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro\n' "${BIND_ADDR:-127.0.0.1}" "$HTTP_PORT" "$HTTP_PORT"
    fi
    printf '    depends_on:\n'
    n=1; while [ "$n" -le "$REPLICAS" ]; do printf '      - bastiod-%s\n' "$n"; n=$((n + 1)); done
    [ "$TRIAL" != 1 ] || printf '      - fakeidp\n'
    printf '    restart: unless-stopped\n'
    if [ "$DB_MODE" = embedded ] || [ "$REDIS_MODE" = embedded ]; then
      printf '\nvolumes:\n'
      [ "$DB_MODE" != embedded ] || printf '  pgdata:\n'
      [ "$REDIS_MODE" != embedded ] || printf '  redata:\n'
    fi
  } > "$COMPOSE"

  DC="docker compose -f $COMPOSE"
  if [ "$DB_MODE" = embedded ] || [ "$REDIS_MODE" = embedded ]; then
    svc=""
    [ "$DB_MODE" != embedded ] || svc="$svc postgres"
    [ "$REDIS_MODE" != embedded ] || svc="$svc redis"
    # shellcheck disable=SC2086
    $DC up -d $svc
  fi
  log "pulling images ($IMAGE_PREFIX/bastiod:${VERSION#v})"
  $DC pull bastiod-1 || die 'image pull failed'
  log 'applying migrations'
  $DC run --rm bastiod-1 -migrate || die 'migration failed'
  $DC up -d || die 'docker compose up failed'
  if [ "$SKIP_HEALTH" != 1 ]; then
    need_cmd curl
    [ -n "$HEALTH_URL" ] || {
      if [ "$TLS_MODE" = self ]; then HEALTH_URL="https://127.0.0.1:$HTTPS_PORT/healthz"; else HEALTH_URL="http://127.0.0.1:$HTTP_PORT/healthz"; fi
    }
    # Self-signed certs are expected in self mode; skip verification only for
    # this loopback probe (127.0.0.1, never the public URL) and never in the
    # generated nginx config.
    CURL_FLAGS='-fsS'
    [ "$TLS_MODE" != self ] || CURL_FLAGS='-kfsS'
    i=0
    while [ "$i" -lt 20 ]; do
      curl $CURL_FLAGS "$HEALTH_URL" >/dev/null 2>&1 && break
      i=$((i + 1)); sleep 1
    done
    [ "$i" -lt 20 ] || die "stack did not become healthy at $HEALTH_URL (check: docker compose -f $COMPOSE logs)"
  fi
  log "full stack installed in $INSTALL_DIR; admin UI at $PUBLIC_URL/ui/"
  log "gateway bootstrap token: $INSTALL_DIR/gateway-bootstrap.token"
  if [ "$TRIAL" = 1 ]; then
    log "TRIAL mock IdP: $OIDC_ISSUER (sign in there with any username and the password in $INSTALL_DIR/fakeidp-approve.token)"
    log "TRIAL identities: alice@example.com (admin), bob@example.com; never use this stack for real data"
  else
    log "Google OAuth redirect URI to register: $PUBLIC_URL/auth/google/callback"
    log "admin console accounts (Google emails): $ADMIN_EMAILS"
  fi
  exit 0
fi

# ------------------------------------------------------------ docker agent ---
if [ "$MODE" = gateway ] && [ "$LAYOUT" = docker ]; then
  mkdir -p "$INSTALL_DIR/state"
  GWENV="$TMP/gateway.env"
  : > "$GWENV"
  emit() { check_value "$1" "$2"; printf '%s=%s\n' "$1" "$2" >> "$GWENV"; }
  emit BASTIO_GW_CONTROL_URL "$GW_CONTROL"
  emit BASTIO_GW_NAME "$GW_NAME"
  [ -z "$GW_REGION" ] || emit BASTIO_GW_REGION "$GW_REGION"
  emit BASTIO_GW_ENDPOINT "$GW_ENDPOINT"
  emit BASTIO_GW_SUBNET "$GW_SUBNET"
  emit BASTIO_GW_INTERFACE "$GW_IFACE"
  [ -z "$GW_DESTS" ] || emit BASTIO_GW_DESTINATIONS "$GW_DESTS"
  emit BASTIO_GW_KEY_FILE '/data/gateway.key'
  if [ -n "$GW_TOKEN_FILE" ]; then
    [ -r "$GW_TOKEN_FILE" ] || die "BASTIO_GW_TOKEN_FILE is not readable"
    install -m 0600 "$GW_TOKEN_FILE" "$INSTALL_DIR/state/gateway.token"
    emit BASTIO_GW_TOKEN_FILE /data/gateway.token
  else
    emit BASTIO_GW_TOKEN "$GW_TOKEN"
  fi
  install -m 0600 "$GWENV" "$INSTALL_DIR/gateway.env"
  cat > "$INSTALL_DIR/docker-compose.yml" <<'EOF'
name: bastio-gateway
services:
  bastiogw:
    image: IMAGE_PLACEHOLDER
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
    env_file: ./gateway.env
    volumes:
      - ./state:/data
    restart: unless-stopped
EOF
  sed -i "s#IMAGE_PLACEHOLDER#$IMAGE_PREFIX/bastiogw:\${BASTIO_VERSION:-${VERSION#v}}#" "$INSTALL_DIR/docker-compose.yml"
  docker compose -f "$INSTALL_DIR/docker-compose.yml" pull || die 'gateway image pull failed'
  docker compose -f "$INSTALL_DIR/docker-compose.yml" up -d || die 'gateway compose up failed'
  log "gateway '$GW_NAME' joined $GW_CONTROL"
  log "host still needs ip_forward plus routes/SNAT back to $GW_SUBNET"
  exit 0
fi

# --------------------------------------------------------- binary install ---
CONF_DIR=$(syspath /etc/bastio)
STATE_DIR=$(syspath /var/lib/bastio)
UNIT_DIR=$(syspath /etc/systemd/system)
mkdir -p "$CONF_DIR" "$STATE_DIR" "$UNIT_DIR" "$(syspath /usr/local/bin)"
chmod 0700 "$CONF_DIR" "$STATE_DIR"
for b in bastiod bastio bastiogw; do [ -f "$RELEASE/$b" ] || die "artifact is missing bin/$b"; done

if [ "$MODE" = server ]; then
  ENV_FILE="$CONF_DIR/bastiod.env"
  check_admin_secret "$SECRET"
  CFG="$CONF_DIR/config.yaml"
  if [ ! -f "$CFG" ]; then
    cat > "$CFG" <<'EOF'
# Managed by scripts/install.sh; deployment values live in bastiod.env.
server:
  addr: ":8080"
wireguard:
  interface: "wg0"
  subnet: "10.42.0.0/24"
policy:
  default_action: "deny"
  session_ttl: 8h
  refresh_ttl: 720h
EOF
    chmod 0600 "$CFG"
  else
    log "keeping existing $CFG"
  fi
  NEWENV="$TMP/bastiod.env"
  : > "$NEWENV"
  emit() { check_value "$1" "$2"; printf '%s=%s\n' "$1" "$2" >> "$NEWENV"; }
  emit BASTIO_SERVER_ADDR ':8080'
  emit BASTIO_SERVER_PUBLIC_URL "$PUBLIC_URL"
  [ "$TLS_MODE" != proxy ] || emit BASTIO_TLS_UPSTREAM 1
  if [ "$TLS_MODE" = self ]; then
    emit BASTIO_TLS_CERT "$TLS_CERT"; emit BASTIO_TLS_KEY "$TLS_KEY"
  fi
  [ "$DEV_MODE" != 1 ] || emit BASTIO_DEV_MODE 1
  [ "${BASTIO_EMBEDDED_DATAPLANE:-1}" != 0 ] || emit BASTIO_EMBEDDED_DATAPLANE 0
  emit BASTIO_DATABASE_URL "$DB_URL"
  emit BASTIO_REDIS_ADDR "$REDIS_ADDR"
  [ -z "$REDIS_PASSWORD" ] || emit BASTIO_REDIS_PASSWORD "$REDIS_PASSWORD"
  emit BASTIO_OIDC_ISSUER "$OIDC_ISSUER"
  # An internal-only IdP (a docker service such as http://fakeidp:8089) is the one
  # case production validation lets through on http, and only for non-public
  # hosts: bastiod still refuses an http issuer on a public name.
  case "$OIDC_ISSUER" in http://*) emit BASTIO_OIDC_ALLOW_INSECURE_ISSUER 1 ;; esac
  emit BASTIO_OIDC_CLIENT_ID "$OIDC_CLIENT"
  emit BASTIO_OIDC_CLIENT_SECRET "$OIDC_SECRET"
  emit BASTIO_WG_ENDPOINT "$WG_ENDPOINT"
  emit BASTIO_WG_SUBNET "$WG_SUBNET"
  emit BASTIO_WG_KEY_FILE "$STATE_DIR/wg0.key"
  emit BASTIO_ADMIN_JWT_SECRET "$SECRET"
  emit BASTIO_ADMIN_EMAILS "$ADMIN_EMAILS"
  emit BASTIO_ADMIN_TTL "$ADMIN_TTL"
  emit BASTIO_GATEWAY_BOOTSTRAP_TOKEN "$BOOTSTRAP"
  install -m 0600 "$NEWENV" "$ENV_FILE"
  printf '%s\n' "$BOOTSTRAP" > "$CONF_DIR/gateway-bootstrap.token"
  chmod 0600 "$CONF_DIR/gateway-bootstrap.token"
  for b in bastiod bastio bastiogw; do install -m 0755 "$RELEASE/$b" "$(syspath /usr/local/bin)/$b"; done
  cat > "$UNIT_DIR/bastio.service" <<'EOF'
[Unit]
Description=Bastio control plane
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile=/etc/bastio/bastiod.env
ExecStart=/usr/local/bin/bastiod -config /etc/bastio/config.yaml
WorkingDirectory=/var/lib/bastio
Restart=on-failure
TimeoutStopSec=15s
[Install]
WantedBy=multi-user.target
EOF
  log 'applying migrations'
  # Migrate with exactly the environment the service will see (TLS, dev mode,
  # DSN, ...): the same fail-closed validation runs for `-migrate`. Parsed
  # line by line instead of sourced, so values with & or ? stay inert.
  (
    while IFS= read -r line; do
      case "$line" in
        BASTIO_*=*) export "${line%%=*}=${line#*=}" ;;
      esac
    done < "$ENV_FILE"
    "$(syspath /usr/local/bin)/bastiod" -config "$CFG" -migrate
  ) || die 'migration failed'
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable --now bastio.service
    if [ "$SKIP_HEALTH" != 1 ]; then
      need_cmd curl
      i=0
      while [ "$i" -lt 20 ]; do
        curl -fsS "http://127.0.0.1:8080/healthz" >/dev/null 2>&1 && break
        i=$((i + 1)); sleep 1
      done
      [ "$i" -lt 20 ] || die 'service did not become healthy; check journalctl -u bastio'
    fi
  else
    log 'systemctl not found: start /usr/local/bin/bastiod manually'
  fi
  log "control plane installed; admin UI at $PUBLIC_URL/ui/"
  log "Google OAuth redirect URI to register: $PUBLIC_URL/auth/google/callback"
  log "admin console accounts (Google emails): $ADMIN_EMAILS"
  exit 0
fi

# binary gateway
GWENV="$CONF_DIR/gateway.env"
NEWENV="$TMP/gateway.env"
: > "$NEWENV"
emit() { check_value "$1" "$2"; printf '%s=%s\n' "$1" "$2" >> "$NEWENV"; }
emit BASTIO_GW_CONTROL_URL "$GW_CONTROL"
[ -z "$GW_TOKEN" ] || emit BASTIO_GW_TOKEN "$GW_TOKEN"
if [ -n "$GW_TOKEN_FILE" ]; then
  install -m 0600 "$GW_TOKEN_FILE" "$CONF_DIR/gateway.token"
  emit BASTIO_GW_TOKEN_FILE "$CONF_DIR/gateway.token"
fi
emit BASTIO_GW_NAME "$GW_NAME"
[ -z "$GW_REGION" ] || emit BASTIO_GW_REGION "$GW_REGION"
emit BASTIO_GW_ENDPOINT "$GW_ENDPOINT"
emit BASTIO_GW_SUBNET "$GW_SUBNET"
emit BASTIO_GW_INTERFACE "$GW_IFACE"
[ -z "$GW_DESTS" ] || emit BASTIO_GW_DESTINATIONS "$GW_DESTS"
emit BASTIO_GW_KEY_FILE "$STATE_DIR/gateway.key"
install -m 0600 "$NEWENV" "$GWENV"
install -m 0755 "$RELEASE/bastiogw" "$(syspath /usr/local/bin)/bastiogw"
cat > "$UNIT_DIR/bastio-gateway.service" <<'EOF'
[Unit]
Description=Bastio gateway agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile=/etc/bastio/gateway.env
ExecStart=/usr/local/bin/bastiogw
WorkingDirectory=/var/lib/bastio
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now bastio-gateway.service
else
  log 'systemctl not found: start /usr/local/bin/bastiogw manually'
fi
log "gateway '$GW_NAME' joined $GW_CONTROL"
log 'host still needs ip_forward plus routes/SNAT back to the lease subnet'
