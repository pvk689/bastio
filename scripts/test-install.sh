#!/bin/sh
# Regression test for scripts/install.sh. Runs both layouts in a sandbox with
# stubbed systemctl/docker/curl and local artifact directories, so it
# never touches the host's real /etc, /opt or /usr/local.
set -eu

REPO=$(CDPATH="" cd -- "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/bastio-install-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1"; }
check() { if "$@"; then ok "$*"; else fail "$*"; fi; }

mkdir -p "$TMP/stub" "$TMP/bin" "$TMP/gh" "$TMP/root" "$TMP/home"
for b in bastio bastiogw; do
  printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "$BASTIO_TEST_LOG"\nexit 0\n' > "$TMP/bin/$b"
  chmod 0755 "$TMP/bin/$b"
done
# bastiod stub: `-migrate` applies the same fail-closed checks as the real binary
# (production TLS, no compose-only hostnames), using the environment it gets.
cat > "$TMP/bin/bastiod" <<'STUB'
#!/bin/sh
printf 'bastiod %s\n' "$*" >> "$BASTIO_TEST_LOG"
case "$*" in
  *-migrate*)
    if [ -z "${BASTIO_DEV_MODE:-}" ] && [ -z "${BASTIO_TLS_UPSTREAM:-}" ] && [ -z "${BASTIO_TLS_CERT:-}" ]; then
      echo 'production requires TLS' >&2; exit 1
    fi
    case "${BASTIO_DATABASE_URL:-}" in *@postgres:*) echo 'compose-only host' >&2; exit 1 ;; esac
    ;;
esac
exit 0
STUB
chmod 0755 "$TMP/bin/bastiod"

cat > "$TMP/stub/systemctl" <<'EOF'
#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$BASTIO_TEST_LOG"
exit 0
EOF
cat > "$TMP/stub/docker" <<'EOF'
#!/bin/sh
printf 'docker %s\n' "$*" >> "$BASTIO_TEST_LOG"
exit 0
EOF
cat > "$TMP/stub/curl" <<'EOF'
#!/bin/sh
out=""; wait_out=0; url=""
for a in "$@"; do
  if [ "$wait_out" = 1 ]; then out="$a"; wait_out=0; continue; fi
  case "$a" in
    -o) wait_out=1 ;;
    http://*|https://*|file://*) url="$a" ;;
  esac
done
printf 'curl %s\n' "$url" >> "$BASTIO_TEST_LOG"
case "$url" in
  */healthz) printf '{"status":"ok"}\n'; exit 0 ;;
  https://github.com/pvk689/bastio/releases/*)
    f="$BASTIO_TEST_GH/${url##*/}"; [ -f "$f" ] && [ -n "$out" ] || exit 1; cat "$f" > "$out"; exit 0 ;;
  file://*) [ -n "$out" ] || exit 1; cat "${url#file://}" > "$out"; exit 0 ;;
  *) printf 'stub curl: unexpected URL %s\n' "$url" >&2; exit 1 ;;
esac
EOF
chmod 0755 "$TMP/stub/systemctl" "$TMP/stub/docker" "$TMP/stub/curl"

export PATH="$TMP/stub:$PATH"
export BASTIO_TEST_LOG="$TMP/commands.log"
export BASTIO_TEST_GH="$TMP/gh"
export BASTIO_INSTALL_NO_TTY=1
: > "$BASTIO_TEST_LOG"

BASE_ENV="BASTIO_INSTALL_LAYOUT=binary
BASTIO_SERVER_PUBLIC_URL=https://bastio.example.com
BASTIO_INSTALL_TLS_MODE=proxy
BASTIO_INSTALL_DB_PASSWORD=test-db-pass
BASTIO_INSTALL_DB_MODE=external
BASTIO_INSTALL_REDIS_MODE=external
BASTIO_DATABASE_URL=postgres://bastio:bastio@localhost:5432/bastio?sslmode=disable
BASTIO_REDIS_ADDR=localhost:6379
BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com
BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value
BASTIO_ADMIN_EMAILS=admin@example.com
BASTIO_ADMIN_JWT_SECRET=strong-admin-secret-value
BASTIO_GATEWAY_BOOTSTRAP_TOKEN=bootstrap-secret-value"

printf '\n=== binary server install ===\n'
env $BASE_ENV BASTIO_INSTALL_ROOT="$TMP/root" BASTIO_INSTALL_BIN_DIR="$TMP/bin" \
  BASTIO_INSTALL_MODE=server sh "$REPO/scripts/install.sh" >"$TMP/out1" 2>&1 || {
  cat "$TMP/out1"; printf 'FAIL: binary server install\n'; FAIL=$((FAIL + 1)); }
check test -x "$TMP/root/usr/local/bin/bastiod"
check test -x "$TMP/root/usr/local/bin/bastio"
check test -f "$TMP/root/etc/bastio/config.yaml"
check test -f "$TMP/root/etc/systemd/system/bastio.service"
grep -q 'EnvironmentFile=/etc/bastio/bastiod.env' "$TMP/root/etc/systemd/system/bastio.service" \
  && ok 'unit uses EnvironmentFile' || fail 'unit uses EnvironmentFile'
grep -q -- '-migrate' "$BASTIO_TEST_LOG" && ok 'migration ran before start' || fail 'migration ran before start'
grep -q 'enable --now bastio.service' "$BASTIO_TEST_LOG" && ok 'service enabled' || fail 'service enabled'
SECRET=$(sed -n 's/^BASTIO_ADMIN_JWT_SECRET=//p' "$TMP/root/etc/bastio/bastiod.env")
[ "${#SECRET}" -ge 16 ] && ok 'admin secret is strong' || fail 'admin secret is strong'
[ "$(stat -c '%a' "$TMP/root/etc/bastio/bastiod.env")" = 600 ] && ok 'env file is 0600' || fail 'env file is 0600'
[ "$(stat -c '%a' "$TMP/root/etc/bastio/gateway-bootstrap.token")" = 600 ] \
  && ok 'bootstrap token is 0600' || fail 'bootstrap token is 0600'
if grep -q "$SECRET" "$TMP/out1"; then fail 'secret never printed'; else ok 'secret never printed'; fi

grep -q 'BASTIO_TLS_UPSTREAM=1' "$TMP/root/etc/bastio/bastiod.env" \
  && ok 'binary layout migrates with the same env (stub bastiod saw TLS upstream)' \
  || fail 'binary layout migrates with the same env'
grep -q '^BASTIO_OIDC_ISSUER=https://accounts.google.com$' "$TMP/root/etc/bastio/bastiod.env" \
  && ok 'binary layout writes the Google issuer' || fail 'binary layout writes the Google issuer'
grep -q '^BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value$' "$TMP/root/etc/bastio/bastiod.env" \
  && ok 'binary layout writes the Google client secret' || fail 'binary layout writes the Google client secret'
grep -q '^BASTIO_ADMIN_EMAILS=admin@example.com$' "$TMP/root/etc/bastio/bastiod.env" \
  && ok 'binary layout writes the admin email allowlist' || fail 'binary layout writes the admin email allowlist'
if grep -q 'BASTIO_ADMIN_GROUP' "$TMP/root/etc/bastio/bastiod.env"; then
  fail 'binary layout has no admin group'
else
  ok 'binary layout has no admin group'
fi
grep -q 'Google OAuth redirect URI to register: https://bastio.example.com/auth/google/callback' "$TMP/out1" \
  && ok 'binary layout prints the Google redirect URI' || fail 'binary layout prints the Google redirect URI'

printf '\n=== re-install preserves secret and config ===\n'
printf 'custom-value\n' > "$TMP/root/etc/bastio/config.yaml"
env $BASE_ENV BASTIO_INSTALL_ROOT="$TMP/root" BASTIO_INSTALL_BIN_DIR="$TMP/bin" \
  BASTIO_INSTALL_MODE=server BASTIO_ADMIN_JWT_SECRET=another-secret-value \
  sh "$REPO/scripts/install.sh" >"$TMP/out2" 2>&1 || { cat "$TMP/out2"; FAIL=$((FAIL + 1)); }
SECRET2=$(sed -n 's/^BASTIO_ADMIN_JWT_SECRET=//p' "$TMP/root/etc/bastio/bastiod.env")
[ "$SECRET2" = "$SECRET" ] && ok 'existing secret preserved' || fail 'existing secret preserved'
grep -q 'custom-value' "$TMP/root/etc/bastio/config.yaml" && ok 'existing config preserved' || fail 'existing config preserved'

printf '\n=== client install ===\n'
: > "$BASTIO_TEST_LOG"
env HOME="$TMP/home" BASTIO_INSTALL_ROOT="$TMP/root" BASTIO_INSTALL_MODE=client \
  BASTIO_INSTALL_BIN_DIR="$TMP/bin" BASTIO_API_URL=https://bastio.example.com \
  sh "$REPO/scripts/install.sh" >"$TMP/out3" 2>&1 || { cat "$TMP/out3"; FAIL=$((FAIL + 1)); }
check test -x "$TMP/home/.local/bin/bastio"
grep -q 'api_url: "https://bastio.example.com"' "$TMP/home/.config/bastio/config.yaml" \
  && ok 'client api_url written' || fail 'client api_url written'
[ ! -s "$BASTIO_TEST_LOG" ] && ok 'client mode never calls systemctl/docker' || fail 'client mode never calls systemctl/docker'

printf '\n=== artifact download + checksum ===\n'
mkdir -p "$TMP/artifacts/test" "$TMP/pack/bin"
cp "$TMP/bin/bastiod" "$TMP/bin/bastio" "$TMP/bin/bastiogw" "$TMP/pack/bin/"
tar -czf "$TMP/artifacts/test/bastio-linux-amd64.tar.gz" -C "$TMP/pack" bin
(cd "$TMP/artifacts/test" && sha256sum bastio-linux-amd64.tar.gz > bastio-linux-amd64.tar.gz.sha256)
ROOT2="$TMP/root2"
env $BASE_ENV BASTIO_INSTALL_ROOT="$ROOT2" BASTIO_INSTALL_MODE=server \
  BASTIO_INSTALL_BASE_URL="file://$TMP/artifacts" BASTIO_INSTALL_VERSION=test \
  BASTIO_INSTALL_ALLOW_INSECURE=1 sh "$REPO/scripts/install.sh" >"$TMP/out4" 2>&1 \
  && ok 'download + SHA-256 install succeeded' || { cat "$TMP/out4"; fail 'download + SHA-256 install succeeded'; }
check test -x "$ROOT2/usr/local/bin/bastiod"
printf '0000000000000000000000000000000000000000000000000000000000000000  bastio-linux-amd64.tar.gz\n' \
  > "$TMP/artifacts/test/bastio-linux-amd64.tar.gz.sha256"
ROOT3="$TMP/root3"
if env $BASE_ENV BASTIO_INSTALL_ROOT="$ROOT3" BASTIO_INSTALL_MODE=server \
  BASTIO_INSTALL_BASE_URL="file://$TMP/artifacts" BASTIO_INSTALL_VERSION=test \
  BASTIO_INSTALL_ALLOW_INSECURE=1 sh "$REPO/scripts/install.sh" >"$TMP/out5" 2>&1; then
  fail 'checksum mismatch rejected'
else
  grep -q 'SHA-256 mismatch' "$TMP/out5" && ok 'checksum mismatch rejected' || fail 'checksum mismatch rejected'
fi
[ ! -e "$ROOT3/usr/local/bin/bastiod" ] && ok 'no binary installed on mismatch' || fail 'no binary installed on mismatch'

printf '\n=== default source is the GitHub Release ===\n'
case "$(uname -m)" in aarch64|arm64) GH_ARCH=arm64 ;; *) GH_ARCH=amd64 ;; esac
tar -czf "$TMP/gh/bastio-linux-$GH_ARCH.tar.gz" -C "$TMP/pack" bin
(cd "$TMP/gh" && sha256sum "bastio-linux-$GH_ARCH.tar.gz" > "bastio-linux-$GH_ARCH.tar.gz.sha256")
: > "$BASTIO_TEST_LOG"
env HOME="$TMP/home-gh" BASTIO_INSTALL_ROOT="$TMP/root-gh" BASTIO_INSTALL_MODE=client \
  BASTIO_API_URL=https://bastio.example.com sh "$REPO/scripts/install.sh" >"$TMP/out-gh1" 2>&1 \
  && ok 'client install from the latest release' || { cat "$TMP/out-gh1"; fail 'client install from the latest release'; }
grep -q "https://github.com/pvk689/bastio/releases/latest/download/bastio-linux-$GH_ARCH.tar.gz\$" "$BASTIO_TEST_LOG" \
  && ok 'latest release URL used' || fail 'latest release URL used'
check test -x "$TMP/home-gh/.local/bin/bastio"
: > "$BASTIO_TEST_LOG"
env HOME="$TMP/home-gh2" BASTIO_INSTALL_ROOT="$TMP/root-gh2" BASTIO_INSTALL_MODE=client \
  BASTIO_API_URL=https://bastio.example.com BASTIO_VERSION=v0.1.0 sh "$REPO/scripts/install.sh" >"$TMP/out-gh2" 2>&1 \
  && ok 'client install pinned to a version' || { cat "$TMP/out-gh2"; fail 'client install pinned to a version'; }
grep -q "https://github.com/pvk689/bastio/releases/download/v0.1.0/bastio-linux-$GH_ARCH.tar.gz\$" "$BASTIO_TEST_LOG" \
  && ok 'pinned release URL used' || fail 'pinned release URL used'
if env HOME="$TMP/home-gh3" BASTIO_INSTALL_ROOT="$TMP/root-gh3" BASTIO_INSTALL_MODE=client \
  BASTIO_API_URL=https://bastio.example.com BASTIO_VERSION='../x' sh "$REPO/scripts/install.sh" >"$TMP/out-gh3" 2>&1; then
  fail 'unsafe version string rejected'
else
  grep -q 'invalid version' "$TMP/out-gh3" && ok 'unsafe version string rejected' || fail 'unsafe version string rejected'
fi
# Pinned Docker install bakes the tag (without the leading v) as the compose default.
env BASTIO_INSTALL_ROOT="$TMP/root-pin" BASTIO_INSTALL_MODE=server BASTIO_INSTALL_LAYOUT=docker \
  BASTIO_VERSION=v0.1.0 BASTIO_SERVER_PUBLIC_URL=https://bastio.example.com BASTIO_INSTALL_TLS_MODE=proxy \
  BASTIO_INSTALL_DB_PASSWORD=pin-db-pass-1234 \
  BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com \
  BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value BASTIO_ADMIN_EMAILS=admin@example.com \
  BASTIO_ADMIN_JWT_SECRET=pinned-admin-secret-123456 \
  BASTIO_GATEWAY_BOOTSTRAP_TOKEN=pinned-bootstrap-token-123456 \
  sh "$REPO/scripts/install.sh" >"$TMP/out-pin" 2>&1 || { cat "$TMP/out-pin"; FAIL=$((FAIL + 1)); }
grep -q 'bastiod:${BASTIO_VERSION:-0.1.0}' "$TMP/root-pin/opt/bastio-server/docker-compose.yml" \
  && ok 'pinned version becomes the compose image default' || fail 'pinned version becomes the compose image default'

printf '\n=== fail-closed non-HTTPS URL ===\n'
if env $BASE_ENV BASTIO_INSTALL_ROOT="$TMP/root4" BASTIO_INSTALL_BIN_DIR="$TMP/bin" \
  BASTIO_INSTALL_MODE=server BASTIO_SERVER_PUBLIC_URL=http://bastio.example.com \
  sh "$REPO/scripts/install.sh" >"$TMP/out6" 2>&1; then
  fail 'non-HTTPS public URL rejected'
else
  grep -q 'must be HTTPS' "$TMP/out6" && ok 'non-HTTPS public URL rejected' || fail 'non-HTTPS public URL rejected'
fi

printf '\n=== full Docker server install (self TLS, custom HTTPS port) ===\n'
: > "$BASTIO_TEST_LOG"
ROOT5="$TMP/root5"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=bastio.example.com' -keyout "$TMP/tls.key" -out "$TMP/tls.crt" >/dev/null 2>&1
env BASTIO_INSTALL_ROOT="$ROOT5" BASTIO_INSTALL_MODE=server BASTIO_INSTALL_LAYOUT=docker \
  BASTIO_SERVER_PUBLIC_URL=https://bastio.example.com:8443 \
  BASTIO_INSTALL_TLS_MODE=self BASTIO_TLS_CERT="$TMP/tls.crt" BASTIO_TLS_KEY="$TMP/tls.key" \
  BASTIO_INSTALL_HTTPS_PORT=8443 BASTIO_INSTALL_DB_PASSWORD=test-db-pass \
  BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com \
  BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value BASTIO_ADMIN_EMAILS=admin@example.com \
  BASTIO_ADMIN_JWT_SECRET=strong-admin-secret-value \
  BASTIO_GATEWAY_BOOTSTRAP_TOKEN=bootstrap-secret-value \
  sh "$REPO/scripts/install.sh" >"$TMP/out7" 2>&1 || { cat "$TMP/out7"; FAIL=$((FAIL + 1)); }
check test -f "$ROOT5/opt/bastio-server/docker-compose.yml"
check test -f "$ROOT5/opt/bastio-server/.env"
check test -f "$ROOT5/opt/bastio-server/nginx.conf"
check test -f "$ROOT5/opt/bastio-server/gateway-bootstrap.token"
[ "$(stat -c '%a' "$ROOT5/opt/bastio-server/.env")" = 600 ] && ok 'docker .env is 0600' || fail 'docker .env is 0600'
grep -q 'postgres:' "$ROOT5/opt/bastio-server/docker-compose.yml" && ok 'embedded postgres service' || fail 'embedded postgres service'
grep -q 'redis:' "$ROOT5/opt/bastio-server/docker-compose.yml" && ok 'embedded redis service' || fail 'embedded redis service'
grep -q 'bastiod-2:' "$ROOT5/opt/bastio-server/docker-compose.yml" && ok 'two bastiod replicas' || fail 'two bastiod replicas'
grep -q 'run --rm bastiod-1 -migrate' "$BASTIO_TEST_LOG" && ok 'migration runs before stack start' || fail 'migration runs before stack start'
grep -q '/healthz' "$BASTIO_TEST_LOG" && ok 'health check polled' || fail 'health check polled'
grep -q "CURL_FLAGS='-kfsS'" "$REPO/scripts/install.sh" \
  && ok 'self-TLS health probe skips cert check' || fail 'self-TLS health probe skips cert check'
grep -q '"8443:443"' "$ROOT5/opt/bastio-server/docker-compose.yml" \
  && ok 'custom HTTPS port mapped' || fail 'custom HTTPS port mapped'
grep -q 'listen 443 ssl' "$ROOT5/opt/bastio-server/nginx.conf" \
  && ok 'nginx listens 443 inside container' || fail 'nginx listens 443 inside container'
grep -q 'BASTIO_TLS_UPSTREAM=1' "$ROOT5/opt/bastio-server/.env" && ok 'bastiod trusts upstream TLS' || fail 'bastiod trusts upstream TLS'
grep -q '^BASTIO_OIDC_ISSUER=https://accounts.google.com$' "$ROOT5/opt/bastio-server/.env" \
  && ok 'Google issuer written to .env' || fail 'Google issuer written to .env'
grep -q '^BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com$' "$ROOT5/opt/bastio-server/.env" \
  && ok 'Google client id written to .env' || fail 'Google client id written to .env'
grep -q '^BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value$' "$ROOT5/opt/bastio-server/.env" \
  && ok 'Google client secret written to .env (0600)' || fail 'Google client secret written to .env (0600)'
grep -q '^BASTIO_ADMIN_EMAILS=admin@example.com$' "$ROOT5/opt/bastio-server/.env" \
  && ok 'admin email allowlist written to .env' || fail 'admin email allowlist written to .env'
if grep -rq 'BASTIO_ADMIN_GROUP' "$ROOT5/opt/bastio-server/.env" "$ROOT5/opt/bastio-server/docker-compose.yml" "$ROOT5/opt/bastio-server/nginx.conf"; then
  fail 'no admin group config remains'
else
  ok 'no admin group config remains'
fi
grep -q 'location /auth/' "$ROOT5/opt/bastio-server/nginx.conf" \
  && ok 'nginx sends /auth/ to bastiod' || fail 'nginx sends /auth/ to bastiod'
if grep -rqi 'keycloak' "$ROOT5/opt/bastio-server/docker-compose.yml" "$ROOT5/opt/bastio-server/nginx.conf" "$ROOT5/opt/bastio-server/.env"; then
  fail 'no Keycloak in the generated stack'
else
  ok 'no Keycloak in the generated stack'
fi
grep -q 'Google OAuth redirect URI to register: https://bastio.example.com:8443/auth/google/callback' "$TMP/out7" \
  && ok 'installer prints the Google redirect URI' || fail 'installer prints the Google redirect URI'
if grep -q 'fakeidp' "$ROOT5/opt/bastio-server/docker-compose.yml" "$ROOT5/opt/bastio-server/nginx.conf"; then
  fail 'mock IdP is not part of a normal install'
else
  ok 'mock IdP is not part of a normal install'
fi
grep -q 'image: ghcr.io/pvk689/bastiod:${BASTIO_VERSION:-latest}' "$ROOT5/opt/bastio-server/docker-compose.yml" \
  && ok 'compose uses the latest release image by default' || fail 'compose uses the latest release image by default'
if grep -q 'build:' "$ROOT5/opt/bastio-server/docker-compose.yml"; then fail 'compose has no build section'; else ok 'compose has no build section'; fi
[ ! -e "$ROOT5/opt/bastio-server/app" ] && ok 'no source tree is installed' || fail 'no source tree is installed'
grep -q 'pull bastiod-1' "$BASTIO_TEST_LOG" && ok 'images are pulled before migration' || fail 'images are pulled before migration'

printf '\n=== gateway joining an existing cluster (Docker) ===\n'
: > "$BASTIO_TEST_LOG"
ROOT6="$TMP/root6"
env BASTIO_INSTALL_ROOT="$ROOT6" BASTIO_INSTALL_MODE=gateway BASTIO_INSTALL_LAYOUT=docker \
  BASTIO_GW_CONTROL_URL=https://bastio.example.com \
  BASTIO_GW_NAME=sg-1 BASTIO_GW_REGION=ap BASTIO_GW_ENDPOINT=sg1.example.com:51820 \
  BASTIO_GW_SUBNET=10.43.0.0/24 BASTIO_GW_DESTINATIONS=10.29.0.0/16,10.57.0.0/16 \
  BASTIO_GW_TOKEN=bootstrap-secret-value \
  sh "$REPO/scripts/install.sh" >"$TMP/out8" 2>&1 || { cat "$TMP/out8"; FAIL=$((FAIL + 1)); }
check test -f "$ROOT6/opt/bastio-gateway/docker-compose.yml"
grep -q 'image: ghcr.io/pvk689/bastiogw:${BASTIO_VERSION:-latest}' "$ROOT6/opt/bastio-gateway/docker-compose.yml" \
  && ok 'gateway compose uses the latest release image' || fail 'gateway compose uses the latest release image'
if grep -q 'build:' "$ROOT6/opt/bastio-gateway/docker-compose.yml"; then fail 'gateway compose has no build section'; else ok 'gateway compose has no build section'; fi
check test -f "$ROOT6/opt/bastio-gateway/gateway.env"
grep -q 'network_mode: host' "$ROOT6/opt/bastio-gateway/docker-compose.yml" \
  && ok 'gateway uses host network' || fail 'gateway uses host network'
grep -q 'NET_ADMIN' "$ROOT6/opt/bastio-gateway/docker-compose.yml" \
  && ok 'gateway has NET_ADMIN' || fail 'gateway has NET_ADMIN'
if grep -q 'bastiod-\|postgres:' "$ROOT6/opt/bastio-gateway/docker-compose.yml"; then
  fail 'gateway compose has no control-plane services'
else
  ok 'gateway compose has no control-plane services'
fi
grep -q 'BASTIO_GW_DESTINATIONS=10.29.0.0/16,10.57.0.0/16' "$ROOT6/opt/bastio-gateway/gateway.env" \
  && ok 'destination CIDRs written' || fail 'destination CIDRs written'
[ "$(stat -c '%a' "$ROOT6/opt/bastio-gateway/gateway.env")" = 600 ] && ok 'gateway env is 0600' || fail 'gateway env is 0600'

printf '\n=== unattended mode fails clearly when a value is missing ===\n'
if env BASTIO_INSTALL_ROOT="$TMP/root7" BASTIO_INSTALL_MODE=server BASTIO_INSTALL_LAYOUT=docker \
  sh "$REPO/scripts/install.sh" >"$TMP/out9" 2>&1; then
  fail 'missing required value rejected'
else
  grep -q 'no TTY' "$TMP/out9" && ok 'missing required value rejected' || fail 'missing required value rejected'
fi

printf '\n=== interactive prompts via /dev/tty ===\n'
if command -v script >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
  ROOT8="$TMP/root8"
  { i=0; while [ "$i" -lt 20 ]; do printf '\n'; i=$((i + 1)); done; } | \
    timeout 45 env PATH="$TMP/stub:$PATH" BASTIO_TEST_LOG="$BASTIO_TEST_LOG" \
      script -qec "BASTIO_INSTALL_NO_TTY=0 BASTIO_INSTALL_ROOT=$ROOT8 BASTIO_INSTALL_MODE=server \
BASTIO_INSTALL_LAYOUT=docker \
BASTIO_SERVER_PUBLIC_URL=https://bastio.example.com BASTIO_INSTALL_TLS_MODE=proxy \
BASTIO_INSTALL_DB_PASSWORD=db-pass-1234 BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com \
BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value BASTIO_ADMIN_EMAILS=admin@example.com \
BASTIO_ADMIN_JWT_SECRET=admin-secret-123456 \
BASTIO_GATEWAY_BOOTSTRAP_TOKEN=boot-secret-123456 sh $REPO/scripts/install.sh" /dev/null \
      >"$TMP/out10" 2>&1 \
    && grep -q 'BASTIO_ADMIN_EMAILS=admin@example.com' "$ROOT8/opt/bastio-server/.env" \
    && ok 'interactive prompts read from /dev/tty' \
    || { tail -5 "$TMP/out10"; fail 'interactive prompts read from /dev/tty'; }
else
  log_skip='script/timeout unavailable; interactive prompt test skipped'
  printf 'SKIP: %s\n' "$log_skip"
fi

printf '\n=== re-run keeps DB password / OIDC secret ===\n'
ROOT9="$TMP/root9"
DOCKER_BASE="BASTIO_INSTALL_ROOT=$ROOT9 BASTIO_INSTALL_MODE=server BASTIO_INSTALL_LAYOUT=docker
BASTIO_SERVER_PUBLIC_URL=https://bastio.example.com BASTIO_INSTALL_TLS_MODE=proxy
BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com
BASTIO_OIDC_CLIENT_SECRET=google-client-secret-value
BASTIO_ADMIN_EMAILS=admin@example.com
BASTIO_ADMIN_JWT_SECRET=strong-admin-secret-value BASTIO_GATEWAY_BOOTSTRAP_TOKEN=bootstrap-secret-value"
# first run: generated DB password, OIDC secret supplied; BASTIO_DEV_MODE inherited through sudo -E
env $DOCKER_BASE BASTIO_OIDC_CLIENT_SECRET=oidc-secret-one BASTIO_DEV_MODE=1 \
  sh "$REPO/scripts/install.sh" >"$TMP/out11" 2>&1 || { cat "$TMP/out11"; FAIL=$((FAIL + 1)); }
DSN1=$(sed -n 's/^BASTIO_DATABASE_URL=//p' "$ROOT9/opt/bastio-server/.env")
PGPW1=$(sed -n 's/^ *POSTGRES_PASSWORD: //p' "$ROOT9/opt/bastio-server/docker-compose.yml")
# second run: no OIDC secret supplied (empty = keep the stored one), a different
# DB password is offered
env $DOCKER_BASE BASTIO_OIDC_CLIENT_SECRET= BASTIO_INSTALL_DB_PASSWORD=totally-different-pass \
  sh "$REPO/scripts/install.sh" >"$TMP/out12" 2>&1 || { cat "$TMP/out12"; FAIL=$((FAIL + 1)); }
DSN2=$(sed -n 's/^BASTIO_DATABASE_URL=//p' "$ROOT9/opt/bastio-server/.env")
PGPW2=$(sed -n 's/^ *POSTGRES_PASSWORD: //p' "$ROOT9/opt/bastio-server/docker-compose.yml")
[ -n "$DSN1" ] && [ "$DSN1" = "$DSN2" ] && ok 're-run keeps the database DSN' || fail 're-run keeps the database DSN'
[ -n "$PGPW1" ] && [ "$PGPW1" = "$PGPW2" ] && ok 're-run keeps POSTGRES_PASSWORD (pgdata volume stays valid)' || fail 're-run keeps POSTGRES_PASSWORD'
case "$DSN2" in *"$PGPW2"@*) ok 'DSN password matches compose password' ;; *) fail 'DSN password matches compose password' ;; esac
grep -q '^BASTIO_OIDC_CLIENT_SECRET=oidc-secret-one$' "$ROOT9/opt/bastio-server/.env" \
  && ok 're-run keeps the OIDC client secret' || fail 're-run keeps the OIDC client secret'

printf '\n=== Docker install is control-plane-only, not dev mode ===\n'
if grep -q 'BASTIO_DEV_MODE' "$ROOT9/opt/bastio-server/.env"; then fail 'inherited BASTIO_DEV_MODE must not reach .env'; else ok 'inherited BASTIO_DEV_MODE is ignored'; fi
grep -q 'inherited BASTIO_DEV_MODE' "$TMP/out11" && ok 'installer says it ignored the inherited dev mode' || fail 'installer says it ignored the inherited dev mode'
grep -q '^BASTIO_EMBEDDED_DATAPLANE=0$' "$ROOT9/opt/bastio-server/.env" && ok '.env sets BASTIO_EMBEDDED_DATAPLANE=0' || fail '.env sets BASTIO_EMBEDDED_DATAPLANE=0'
grep -q './state:/data' "$ROOT9/opt/bastio-server/docker-compose.yml" && ok 'bastiod mounts ./state:/data' || fail 'bastiod mounts ./state:/data'
if grep -q 'BASTIO_DEV_MODE' "$ROOT9/opt/bastio-server/docker-compose.yml"; then fail 'compose has no BASTIO_DEV_MODE'; else ok 'compose has no BASTIO_DEV_MODE'; fi
grep -q '"127.0.0.1:8080:8080"' "$ROOT9/opt/bastio-server/docker-compose.yml" \
  && ok 'proxy mode publishes the plaintext port on 127.0.0.1 only' || fail 'proxy mode publishes the plaintext port on 127.0.0.1 only'
grep -q 'proxy_pass http://bastiod/readyz' "$ROOT9/opt/bastio-server/nginx.conf" && ok 'nginx /readyz is proxied to bastiod' || fail 'nginx /readyz is proxied to bastiod'
if grep -q "return 200" "$ROOT9/opt/bastio-server/nginx.conf"; then fail 'nginx has no constant 200 readiness'; else ok 'nginx has no constant 200 readiness'; fi
env $DOCKER_BASE BASTIO_INSTALL_ROOT="$TMP/root9b" BASTIO_INSTALL_BIND=0.0.0.0 \
  sh "$REPO/scripts/install.sh" >"$TMP/out13" 2>&1 || { cat "$TMP/out13"; FAIL=$((FAIL + 1)); }
grep -q '"0.0.0.0:8080:8080"' "$TMP/root9b/opt/bastio-server/docker-compose.yml" \
  && ok 'BASTIO_INSTALL_BIND overrides the bind address' || fail 'BASTIO_INSTALL_BIND overrides the bind address'

printf '\n=== dev mode is explicit ===\n'
if env $DOCKER_BASE BASTIO_INSTALL_ROOT="$TMP/root10" sh "$REPO/scripts/install.sh" --dev >"$TMP/out14" 2>&1; then
  fail '--dev without TTY and without BASTIO_INSTALL_ALLOW_DEV is refused'
else
  grep -q 'BASTIO_INSTALL_ALLOW_DEV' "$TMP/out14" && ok '--dev without TTY and without BASTIO_INSTALL_ALLOW_DEV is refused' \
    || fail '--dev without TTY and without BASTIO_INSTALL_ALLOW_DEV is refused'
fi
env $DOCKER_BASE BASTIO_INSTALL_ROOT="$TMP/root10" BASTIO_INSTALL_ALLOW_DEV=1 \
  sh "$REPO/scripts/install.sh" --dev >"$TMP/out15" 2>&1 || { cat "$TMP/out15"; FAIL=$((FAIL + 1)); }
grep -q '^BASTIO_DEV_MODE=1$' "$TMP/root10/opt/bastio-server/.env" \
  && ok 'explicit --dev + ALLOW_DEV writes BASTIO_DEV_MODE=1' || fail 'explicit --dev + ALLOW_DEV writes BASTIO_DEV_MODE=1'

printf '\n=== trial mode runs the mock IdP (opt-in) ===\n'
ROOT_TRIAL="$TMP/root-trial"
env BASTIO_INSTALL_ROOT="$ROOT_TRIAL" BASTIO_INSTALL_MODE=server BASTIO_INSTALL_LAYOUT=docker \
  BASTIO_SERVER_PUBLIC_URL=https://trial.example.com BASTIO_INSTALL_TLS_MODE=proxy \
  BASTIO_INSTALL_DB_PASSWORD=trial-db-pass-1234 \
  BASTIO_ADMIN_JWT_SECRET=strong-admin-secret-value \
  BASTIO_GATEWAY_BOOTSTRAP_TOKEN=bootstrap-secret-value \
  sh "$REPO/scripts/install.sh" --trial >"$TMP/out-trial" 2>&1 \
  || { cat "$TMP/out-trial"; FAIL=$((FAIL + 1)); }
grep -q '^BASTIO_OIDC_ISSUER=https://trial.example.com/fakeidp$' "$ROOT_TRIAL/opt/bastio-server/.env" \
  && ok 'trial issuer is the public mock IdP path' || fail 'trial issuer is the public mock IdP path'
grep -q '^BASTIO_OIDC_CLIENT_ID=bastio$' "$ROOT_TRIAL/opt/bastio-server/.env" \
  && ok 'trial uses the fake client id' || fail 'trial uses the fake client id'
grep -q '^BASTIO_ADMIN_EMAILS=alice@example.com$' "$ROOT_TRIAL/opt/bastio-server/.env" \
  && ok 'trial admin is alice' || fail 'trial admin is alice'
grep -q 'fakeidp:' "$ROOT_TRIAL/opt/bastio-server/docker-compose.yml" \
  && ok 'trial compose runs the fakeidp service' || fail 'trial compose runs the fakeidp service'
grep -q 'entrypoint: \["/usr/local/bin/fakeidp"\]' "$ROOT_TRIAL/opt/bastio-server/docker-compose.yml" \
  && ok 'trial runs fakeidp from the control-plane image' || fail 'trial runs fakeidp from the control-plane image'
grep -q 'BASTIO_FAKEIDP_APPROVE_SECRET: "' "$ROOT_TRIAL/opt/bastio-server/docker-compose.yml" \
  && ok 'trial fakeidp requires the approve secret' || fail 'trial fakeidp requires the approve secret'
grep -q 'location /fakeidp/' "$ROOT_TRIAL/opt/bastio-server/nginx.conf" \
  && ok 'trial nginx proxies /fakeidp/ to fakeidp' || fail 'trial nginx proxies /fakeidp/ to fakeidp'
[ -s "$ROOT_TRIAL/opt/bastio-server/fakeidp-approve.token" ] \
  && [ "$(stat -c '%a' "$ROOT_TRIAL/opt/bastio-server/fakeidp-approve.token")" = 600 ] \
  && ok 'trial approve secret file is 0600' || fail 'trial approve secret file is 0600'
TRIAL_APPROVE=$(head -n 1 "$ROOT_TRIAL/opt/bastio-server/fakeidp-approve.token")
if [ -n "$TRIAL_APPROVE" ] && ! grep -q "$TRIAL_APPROVE" "$TMP/out-trial"; then
  ok 'trial approve secret is never printed'
else
  fail 'trial approve secret is never printed'
fi
grep -q 'TRIAL mock IdP' "$TMP/out-trial" && ok 'trial install warns it is a PoC' || fail 'trial install warns it is a PoC'
if env BASTIO_INSTALL_ROOT="$TMP/root-trial-binary" BASTIO_INSTALL_MODE=server BASTIO_INSTALL_LAYOUT=binary \
  BASTIO_INSTALL_BIN_DIR="$TMP/bin" BASTIO_SERVER_PUBLIC_URL=https://trial.example.com \
  BASTIO_ADMIN_JWT_SECRET=strong-admin-secret-value \
  sh "$REPO/scripts/install.sh" --trial >"$TMP/out-trial-binary" 2>&1; then
  fail '--trial needs the Docker layout'
else
  grep -q 'Docker layout' "$TMP/out-trial-binary" && ok '--trial needs the Docker layout' || fail '--trial needs the Docker layout'
fi

printf '\n=== weak admin secrets and bad flags ===\n'
for weak in dev-admin-jwt-secret-shared-across-dev-replicas DEV-ADMIN-JWT-SECRET short; do
  if env $DOCKER_BASE BASTIO_INSTALL_ROOT="$TMP/root11" BASTIO_ADMIN_JWT_SECRET=$weak \
    sh "$REPO/scripts/install.sh" >"$TMP/out16" 2>&1; then
    fail "weak admin secret rejected: $weak"
  else
    ok "weak admin secret rejected: $weak"
  fi
done
if env $DOCKER_BASE sh "$REPO/scripts/install.sh" --mode=bogus >"$TMP/out17" 2>&1; then
  fail '--mode=bogus rejected'
else
  grep -q "invalid mode 'bogus'" "$TMP/out17" && ok '--mode=bogus rejected' || fail '--mode=bogus rejected'
fi
if env $DOCKER_BASE sh "$REPO/scripts/install.sh" --layout=bogus >"$TMP/out18" 2>&1; then
  fail '--layout=bogus rejected'
else
  grep -q "invalid layout 'bogus'" "$TMP/out18" && ok '--layout=bogus rejected' || fail '--layout=bogus rejected'
fi
if env $DOCKER_BASE BASTIO_INSTALL_ROOT="$TMP/root12" BASTIO_INSTALL_DB_PASSWORD='bad/pass@word' \
  sh "$REPO/scripts/install.sh" >"$TMP/out19" 2>&1; then
  fail 'DB password with URL metacharacters rejected'
else
  ok 'DB password with URL metacharacters rejected'
fi

printf '\n=== binary layout needs external services ===\n'
if env $BASE_ENV BASTIO_INSTALL_DB_MODE=embedded BASTIO_INSTALL_ROOT="$TMP/root13" BASTIO_INSTALL_BIN_DIR="$TMP/bin" \
  BASTIO_INSTALL_MODE=server sh "$REPO/scripts/install.sh" >"$TMP/out20" 2>&1; then
  fail 'binary layout with embedded DB rejected'
else
  grep -q 'external PostgreSQL' "$TMP/out20" && ok 'binary layout with embedded DB rejected' || fail 'binary layout with embedded DB rejected'
fi

printf '\n=== archive with a symlink is refused ===\n'
mkdir -p "$TMP/artifacts/link" "$TMP/linkpack/bin"
cp "$TMP/bin/bastiod" "$TMP/bin/bastio" "$TMP/bin/bastiogw" "$TMP/linkpack/bin/"
ln -s /etc/passwd "$TMP/linkpack/bin/evil"
tar -czf "$TMP/artifacts/link/bastio-linux-amd64.tar.gz" -C "$TMP/linkpack" bin
(cd "$TMP/artifacts/link" && sha256sum bastio-linux-amd64.tar.gz > bastio-linux-amd64.tar.gz.sha256)
if env $BASE_ENV BASTIO_INSTALL_ROOT="$TMP/root14" BASTIO_INSTALL_MODE=server \
  BASTIO_INSTALL_BASE_URL="file://$TMP/artifacts" BASTIO_INSTALL_VERSION=link \
  BASTIO_INSTALL_ALLOW_INSECURE=1 sh "$REPO/scripts/install.sh" >"$TMP/out21" 2>&1; then
  fail 'tarball with a symlink entry rejected'
else
  grep -q 'unsafe path' "$TMP/out21" && ok 'tarball with a symlink entry rejected' || fail 'tarball with a symlink entry rejected'
fi
[ ! -e "$TMP/root14/usr/local/bin/bastiod" ] && ok 'nothing installed from the unsafe archive' || fail 'nothing installed from the unsafe archive'

printf '\n=== static: deploy files do not expose backing services ===\n'
if grep -E '^ +- "[0-9]+:[0-9]+"' "$REPO/deploy/docker-compose.yml" >/dev/null; then
  fail 'dev compose binds every port to 127.0.0.1'
else
  ok 'dev compose binds every port to 127.0.0.1'
fi
grep -q 'location = /readyz' "$REPO/deploy/ha-nginx.conf" && ! grep -q "return 200" "$REPO/deploy/ha-nginx.conf" \
  && ok 'HA nginx /readyz is proxied, not a constant 200' || fail 'HA nginx /readyz is proxied, not a constant 200'
grep -q 'BASTIO_HA_BIND:-127.0.0.1' "$REPO/deploy/docker-compose.ha.yml" \
  && ok 'HA compose publishes nginx on 127.0.0.1 by default' || fail 'HA compose publishes nginx on 127.0.0.1 by default'
grep -q 'wg0.key' "$REPO/.dockerignore" && grep -q '\*.key' "$REPO/.dockerignore" \
  && ok '.dockerignore excludes keys' || fail '.dockerignore excludes keys'
if grep -rqi 'keycloak' "$REPO/deploy/docker-compose.yml" "$REPO/deploy/docker-compose.ha.yml" "$REPO/deploy/ha-nginx.conf"; then
  fail 'deploy files no longer mention Keycloak'
else
  ok 'deploy files no longer mention Keycloak'
fi
grep -q 'profiles: \["trial"\]' "$REPO/deploy/docker-compose.yml" \
  && ok 'dev compose keeps fakeidp behind the trial profile' || fail 'dev compose keeps fakeidp behind the trial profile'
if grep -q 'BASTIO_ADMIN_GROUP' "$REPO/deploy/docker-compose.ha.yml"; then
  fail 'HA compose has no admin group'
else
  ok 'HA compose has no admin group'
fi
grep -q 'BASTIO_ADMIN_EMAILS' "$REPO/deploy/docker-compose.ha.yml" \
  && ok 'HA compose configures the admin email allowlist' || fail 'HA compose configures the admin email allowlist'
grep -q 'location /auth/' "$REPO/deploy/ha-nginx.conf" \
  && ok 'HA nginx forwards /auth/ to bastiod' || fail 'HA nginx forwards /auth/ to bastiod'
grep -q 'BASTIO_OIDC_CLIENT_SECRET:?' "$REPO/deploy/docker-compose.ha.yml" \
  && ok 'HA compose requires the Google client secret' || fail 'HA compose requires the Google client secret'

printf '\nTOTAL: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
