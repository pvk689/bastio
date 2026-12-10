#!/bin/sh
# Regression test for scripts/install-client.sh. Everything runs in a sandbox:
# a stub curl serves local artifacts and the install prefix is a temp
# directory, so the host's real /usr/local is never touched.
set -eu

command -v python3 >/dev/null 2>&1 || {
  printf 'FAIL: python3 is required for the archive traversal/hardlink tests\n' >&2
  exit 1
}

REPO=$(CDPATH="" cd -- "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/bastio-client-install-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1"; }
check() { if "$@"; then ok "$*"; else fail "$*"; fi; }
file_mode() { if stat -c '%a' "$1" >/dev/null 2>&1; then stat -c '%a' "$1"; else stat -f '%Lp' "$1"; fi; }
file_owner() { if stat -c '%u:%g' "$1" >/dev/null 2>&1; then stat -c '%u:%g' "$1"; else stat -f '%u:%g' "$1"; fi; }

mkdir -p "$TMP/stub" "$TMP/pack/bin" "$TMP/gh-latest" "$TMP/gh-pinned" "$TMP/gh-bad" "$TMP/gh-link" \
  "$TMP/gh-traversal" "$TMP/gh-hardlink"
chmod 0755 "$TMP"

# A stand-in binary: the installer only copies the file.
cat > "$TMP/pack/bin/bastio" <<'EOF'
#!/bin/sh
echo bastio-client-test
EOF
chmod 0755 "$TMP/pack/bin/bastio"
printf 'v0.2.1\n' > "$TMP/pack/VERSION"

case "$(uname -m)" in aarch64|arm64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac
OS=$(uname -s)
case "$OS" in Darwin) OS=darwin ;; *) OS=linux ;; esac
ASSET="bastio-$OS-$ARCH.tar.gz"

make_release() { # <dir> [symlink]
  dir=$1
  if [ "${2:-}" = symlink ]; then
    mkdir -p "$TMP/linkpack/bin"
    cp "$TMP/pack/bin/bastio" "$TMP/linkpack/bin/bastio"
    ln -s /etc/passwd "$TMP/linkpack/bin/evil"
    tar -czf "$dir/$ASSET" -C "$TMP/linkpack" .
  else
    tar -czf "$dir/$ASSET" -C "$TMP/pack" .
  fi
  (cd "$dir" && sha256sum "$ASSET" > "$ASSET.sha256")
}
make_release "$TMP/gh-latest"
make_release "$TMP/gh-pinned"
make_release "$TMP/gh-link" symlink
make_release "$TMP/gh-bad"

# Archive with "../" and an absolute member, plus a valid binary so only the
# path check can reject it.
python3 - "$TMP/gh-traversal/$ASSET" "$TMP/pack/bin/bastio" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    for name in ("../evil", "/abs/evil"):
        info = tarfile.TarInfo(name)
        info.size = 1
        t.addfile(info, io.BytesIO(b"x"))
    data = open(sys.argv[2], "rb").read()
    info = tarfile.TarInfo("./bin/bastio")
    info.size = len(data)
    t.addfile(info, io.BytesIO(data))
PY
(cd "$TMP/gh-traversal" && sha256sum "$ASSET" > "$ASSET.sha256")

# Archive with a hardlink member.
python3 - "$TMP/gh-hardlink/$ASSET" "$TMP/pack/bin/bastio" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    data = open(sys.argv[2], "rb").read()
    info = tarfile.TarInfo("./bin/bastio")
    info.size = len(data)
    t.addfile(info, io.BytesIO(data))
    link = tarfile.TarInfo("./bin/hard")
    link.type = tarfile.LNKTYPE
    link.linkname = "./bin/bastio"
    t.addfile(link)
PY
(cd "$TMP/gh-hardlink" && sha256sum "$ASSET" > "$ASSET.sha256")
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ASSET" \
  > "$TMP/gh-bad/$ASSET.sha256"

# Stub curl: only github.com release URLs are served, from $BASTIO_TEST_GH.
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
  https://github.com/pvk689/bastio/releases/*)
    f="$BASTIO_TEST_GH/${url##*/}"
    [ -f "$f" ] && [ -n "$out" ] || exit 1
    cat "$f" > "$out"; exit 0 ;;
  *) printf 'stub curl: unexpected URL %s\n' "$url" >&2; exit 1 ;;
esac
EOF
chmod 0755 "$TMP/stub/curl"

export PATH="$TMP/stub:$PATH"
export BASTIO_TEST_LOG="$TMP/curl.log"
: > "$BASTIO_TEST_LOG"

# The installer refuses to run as non-root unless the test-only escape hatch
# for a sandbox prefix is set. Root does not need it.
INSTALLER="$REPO/scripts/install-client.sh"
if [ "$(id -u)" -ne 0 ]; then
  TEST_ENV="BASTIO_CLIENT_INSTALL_TEST_NONROOT=1"
else
  TEST_ENV=""
fi

run_install() { # <gh-dir> <prefix> [version]
  gh=$1; prefix=$2; version=${3:-}
  # shellcheck disable=SC2086
  env $TEST_ENV BASTIO_TEST_GH="$gh" BASTIO_CLIENT_INSTALL_PREFIX="$prefix" \
    BASTIO_VERSION="$version" sh "$INSTALLER"
}

printf '\n=== system install from the latest GitHub release ===\n'
PREFIX1="$TMP/prefix1"
: > "$BASTIO_TEST_LOG"
if run_install "$TMP/gh-latest" "$PREFIX1" >"$TMP/out1" 2>&1; then
  ok 'latest install succeeded'
else
  cat "$TMP/out1"; fail 'latest install succeeded'
fi
grep -q "https://github.com/pvk689/bastio/releases/latest/download/$ASSET\$" "$BASTIO_TEST_LOG" \
  && ok 'latest release URL used' || fail 'latest release URL used'
check test -f "$PREFIX1/bin/bastio"
check test -x "$PREFIX1/bin/bastio"
[ "$(file_mode "$PREFIX1/bin/bastio")" = 755 ] \
  && ok 'binary is 0755' || fail 'binary is 0755'
if [ "$(id -u)" -eq 0 ]; then
  [ "$(file_owner "$PREFIX1/bin/bastio")" = "0:0" ] \
    && ok 'binary is root:root' || fail 'binary is root:root'
fi
[ "$("$PREFIX1/bin/bastio")" = bastio-client-test ] && ok 'installed binary runs' || fail 'installed binary runs'
[ "$(find "$PREFIX1" -type f | wc -l | tr -d ' ')" = 1 ] \
  && ok 'installer wrote no config/state/token files' || fail 'installer wrote no config/state/token files'
grep -q 'sudo bastio connect' "$TMP/out1" && ok 'next steps mention sudo connect' || fail 'next steps mention sudo connect'
grep -q 'sudo bastio update' "$TMP/out1" && ok 'next steps mention sudo update' || fail 'next steps mention sudo update'
grep -q 'bastio login' "$TMP/out1" && ok 'next steps mention user login' || fail 'next steps mention user login'

printf '\n=== pinned version ===\n'
PREFIX2="$TMP/prefix2"
: > "$BASTIO_TEST_LOG"
if run_install "$TMP/gh-pinned" "$PREFIX2" v0.1.0 >"$TMP/out2" 2>&1; then
  ok 'pinned install succeeded'
else
  cat "$TMP/out2"; fail 'pinned install succeeded'
fi
grep -q "https://github.com/pvk689/bastio/releases/download/v0.1.0/$ASSET\$" "$BASTIO_TEST_LOG" \
  && ok 'pinned release URL used' || fail 'pinned release URL used'
check test -x "$PREFIX2/bin/bastio"

printf '\n=== wrong checksum is rejected ===\n'
PREFIX3="$TMP/prefix3"
if run_install "$TMP/gh-bad" "$PREFIX3" >"$TMP/out3" 2>&1; then
  fail 'wrong checksum rejected'
else
  grep -q 'SHA-256 mismatch' "$TMP/out3" && ok 'wrong checksum rejected' || fail 'wrong checksum rejected'
fi
[ ! -e "$PREFIX3/bin/bastio" ] && ok 'nothing installed after a bad checksum' || fail 'nothing installed after a bad checksum'

printf '\n=== archive with a symlink is rejected ===\n'
PREFIX4="$TMP/prefix4"
if run_install "$TMP/gh-link" "$PREFIX4" >"$TMP/out4" 2>&1; then
  fail 'symlink archive rejected'
else
  grep -q 'link entry' "$TMP/out4" && ok 'symlink archive rejected' || fail 'symlink archive rejected'
fi
[ ! -e "$PREFIX4/bin/bastio" ] && ok 'nothing installed from the unsafe archive' || fail 'nothing installed from the unsafe archive'

printf '\n=== archive traversal and hardlink are rejected ===\n'
PREFIX_T="$TMP/prefix-traversal"
if run_install "$TMP/gh-traversal" "$PREFIX_T" >"$TMP/out-traversal" 2>&1; then
  fail 'traversal archive rejected'
else
  grep -q 'unsafe path' "$TMP/out-traversal" && ok 'traversal archive rejected' || fail 'traversal archive rejected'
fi
[ ! -e "$PREFIX_T/bin/bastio" ] && ok 'nothing installed from the traversal archive' || fail 'nothing installed from the traversal archive'
PREFIX_H="$TMP/prefix-hardlink"
if run_install "$TMP/gh-hardlink" "$PREFIX_H" >"$TMP/out-hardlink" 2>&1; then
  fail 'hardlink archive rejected'
else
  grep -q 'link entry' "$TMP/out-hardlink" && ok 'hardlink archive rejected' || fail 'hardlink archive rejected'
fi
[ ! -e "$PREFIX_H/bin/bastio" ] && ok 'nothing installed from the hardlink archive' || fail 'nothing installed from the hardlink archive'

printf '\n=== unsafe version is rejected before downloading ===\n'
: > "$BASTIO_TEST_LOG"
for bad_version in '../latest' '..' '.'; do
  if run_install "$TMP/gh-latest" "$TMP/prefix5" "$bad_version" >"$TMP/out5" 2>&1; then
    fail "unsafe version rejected: $bad_version"
  else
    grep -q 'invalid BASTIO_VERSION' "$TMP/out5" && ok "unsafe version rejected: $bad_version" || fail "unsafe version rejected: $bad_version"
  fi
done
[ ! -s "$BASTIO_TEST_LOG" ] && ok 'invalid version caused no download' || fail 'invalid version caused no download'

printf '\n=== non-root refuses and points at sudo ===\n'
# Run a world-readable copy so a dropped-privilege user can execute it even
# when the checkout itself is not world-traversable.
cp "$INSTALLER" "$TMP/install-client.sh"
chmod 0755 "$TMP/install-client.sh"
chmod 0755 "$TMP/stub" "$TMP/gh-latest" 2>/dev/null || true
if [ "$(id -u)" -eq 0 ] && command -v setpriv >/dev/null 2>&1; then
  if setpriv --reuid=65534 --regid=65534 --clear-groups \
      env PATH="$TMP/stub:$PATH" BASTIO_TEST_GH="$TMP/gh-latest" \
      BASTIO_CLIENT_INSTALL_PREFIX="$TMP/prefix-nonroot" \
      sh "$TMP/install-client.sh" >"$TMP/out6" 2>&1; then
    fail 'non-root install refused'
  else
    grep -q 'must run as root' "$TMP/out6" && grep -q 'sudo' "$TMP/out6" \
      && ok 'non-root install refused with a sudo hint' || fail 'non-root install refused with a sudo hint'
  fi
  [ ! -e "$TMP/prefix-nonroot/bin/bastio" ] && ok 'non-root install wrote nothing' || fail 'non-root install wrote nothing'
  # The test-only bypass must never be usable for the real system prefix.
  if setpriv --reuid=65534 --regid=65534 --clear-groups \
      env PATH="$TMP/stub:$PATH" BASTIO_CLIENT_INSTALL_TEST_NONROOT=1 \
      BASTIO_CLIENT_INSTALL_PREFIX=/usr/local sh "$TMP/install-client.sh" >"$TMP/out7" 2>&1; then
    fail 'non-root test mode cannot target /usr/local'
  else
    grep -q 'sandbox' "$TMP/out7" && ok 'non-root test mode cannot target /usr/local' || fail 'non-root test mode cannot target /usr/local'
  fi
elif [ "$(id -u)" -ne 0 ]; then
  if env PATH="$TMP/stub:$PATH" BASTIO_CLIENT_INSTALL_PREFIX="$TMP/prefix-nonroot" \
      sh "$TMP/install-client.sh" >"$TMP/out6" 2>&1; then
    fail 'non-root install refused'
  else
    grep -q 'must run as root' "$TMP/out6" && ok 'non-root install refused with a sudo hint' || fail 'non-root install refused with a sudo hint'
  fi
else
  printf 'SKIP: setpriv unavailable; non-root refusal not executed\n'
fi

printf '\n=== release workflow publishes the installer and its checksum ===\n'
check grep -q 'cp scripts/install-client.sh dist/install-client.sh' \
  "$REPO/.github/workflows/release.yml"
check grep -q 'dist/install-client.sh.sha256' "$REPO/.github/workflows/release.yml"
check grep -q 'sha256sum install-client.sh' "$REPO/.github/workflows/release.yml"
check grep -q 'install-client.sh' "$REPO/docs/deployment.md"
check test -x "$INSTALLER"

printf '\nTOTAL: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
