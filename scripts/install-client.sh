#!/bin/sh
# System-wide Bastio CLI installer.
#
# The WireGuard client needs root for `connect`, so this installs the single
# binary into /usr/local/bin (0755 root:root). It never writes configuration,
# state or tokens: each user signs in and connects with their own files.
#
#   curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install-client.sh | sudo sh
#
# BASTIO_VERSION pins a release (default: latest). The release tarball
# bastio-<os>-<arch>.tar.gz and its .sha256 are downloaded from GitHub Releases
# and verified before anything is installed.
#
# Test-only overrides (never needed on a real host):
#   BASTIO_CLIENT_INSTALL_PREFIX     install prefix (default /usr/local)
#   BASTIO_CLIENT_BASE_URL           mirror laid out as <base>/<version>/<file>
#   BASTIO_CLIENT_ALLOW_INSECURE=1   allow file:// or loopback http mirrors
#   BASTIO_CLIENT_INSTALL_TEST_NONROOT=1
#                                    skip the root check for a sandbox prefix
set -eu

RELEASES_URL="${BASTIO_CLIENT_RELEASES_URL:-https://github.com/pvk689/bastio/releases}"
VERSION="${BASTIO_VERSION:-latest}"
PREFIX="${BASTIO_CLIENT_INSTALL_PREFIX:-/usr/local}"
BASE_URL="${BASTIO_CLIENT_BASE_URL:-}"
ALLOW_INSECURE="${BASTIO_CLIENT_ALLOW_INSECURE:-0}"
TEST_NONROOT="${BASTIO_CLIENT_INSTALL_TEST_NONROOT:-0}"

say() { printf '%s\n' "$*"; }
die() { printf 'bastio install-client: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- root ---
if [ "$(id -u)" -ne 0 ]; then
  [ "$TEST_NONROOT" = 1 ] || die "this installer must run as root: rerun it with sudo, for example 'curl -fsSL <url> | sudo sh'"
  case "$PREFIX" in
    /usr/local|/usr/local/*) die "the test-only non-root mode cannot install into $PREFIX; set BASTIO_CLIENT_INSTALL_PREFIX to a sandbox directory" ;;
  esac
fi

case "$VERSION" in
  ""|.|..|*..*|*[!A-Za-z0-9._-]*) die "invalid BASTIO_VERSION '$VERSION' (letters, digits, dot, dash, underscore; no path components)" ;;
esac

# ---------------------------------------------------------------- os/arch ---
OS=$(uname -s)
case "$OS" in
  Linux)  OS=linux ;;
  Darwin) OS=darwin ;;
  *) die "unsupported OS $OS: this installer publishes Linux and macOS binaries; on Windows install from the release tarball or use install.sh --mode=client" ;;
esac
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)   ARCH=amd64 ;;
  aarch64|arm64)  ARCH=arm64 ;;
  *) die "unsupported architecture $ARCH: releases publish amd64 and arm64 only" ;;
esac
NAME="bastio-$OS-$ARCH.tar.gz"

case "$BASE_URL" in
  ""|https://*) ;;
  file://*|http://127.0.0.1*|http://localhost*)
    [ "$ALLOW_INSECURE" = 1 ] || die "insecure BASTIO_CLIENT_BASE_URL needs BASTIO_CLIENT_ALLOW_INSECURE=1" ;;
  *) die "BASTIO_CLIENT_BASE_URL must use https (test mirrors may use file:// or loopback http)" ;;
esac

if [ -n "$BASE_URL" ]; then
  URL="$BASE_URL/$VERSION/$NAME"
elif [ "$VERSION" = latest ]; then
  URL="$RELEASES_URL/latest/download/$NAME"
else
  URL="$RELEASES_URL/download/$VERSION/$NAME"
fi

command -v curl >/dev/null 2>&1 || die "curl is required to download the release"
command -v tar  >/dev/null 2>&1 || die "tar is required to unpack the release"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/bastio-client-install.XXXXXX") || die "cannot create a temporary directory"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "need sha256sum or shasum to verify the download"; fi
}

# https only, also across redirects. file:// and loopback http exist only for
# the sandbox test and are already gated by BASTIO_CLIENT_ALLOW_INSECURE.
proto=""
case "$BASE_URL" in ""|https://*) proto="--proto =https --proto-redir =https" ;; esac

say "Downloading $NAME ($VERSION) from $URL"
# shellcheck disable=SC2086
curl -fsSL $proto "$URL" -o "$TMP/$NAME" || die "download failed: $URL"
# shellcheck disable=SC2086
curl -fsSL $proto "$URL.sha256" -o "$TMP/$NAME.sha256" || die "download failed: $URL.sha256"
EXPECTED=$(awk 'NR==1 {print tolower($1)}' "$TMP/$NAME.sha256")
[ "$(printf '%s' "$EXPECTED" | wc -c | tr -d ' ')" = 64 ] || die "invalid checksum file for $NAME"
ACTUAL=$(sha256_file "$TMP/$NAME")
[ "$ACTUAL" = "$EXPECTED" ] || die "SHA-256 mismatch for $NAME: refusing to install an unverified binary"

# Reject absolute paths, ".." and link entries before extracting anything. The
# listings are captured first so a failing tar is an error, not a silent empty
# loop (a pipeline's exit status belongs to the last command).
tar -tzf "$TMP/$NAME" >"$TMP/$NAME.list" || die "cannot list archive $NAME"
BAD=""
while IFS= read -r entry; do
  case "$entry" in
    /*|../*|*/../*|*/..) BAD=$entry; break ;;
  esac
done <"$TMP/$NAME.list"
[ -z "$BAD" ] || die "archive $NAME contains an unsafe path '$BAD'"
tar -tvzf "$TMP/$NAME" >"$TMP/$NAME.verbose" || die "cannot list archive $NAME"
BAD=""
while IFS= read -r entry; do
  case "$entry" in
    -*) ;;
    d*) ;;
    l*|h*) BAD="link entry '$entry'"; break ;;
    *) BAD="unsupported entry '$entry'"; break ;;
  esac
done <"$TMP/$NAME.verbose"
[ -z "$BAD" ] || die "archive $NAME contains a $BAD"
mkdir -p "$TMP/release"
tar -xzf "$TMP/$NAME" -C "$TMP/release" || die "cannot extract $NAME"
SRC="$TMP/release/bin/bastio"
[ -f "$SRC" ] || die "archive $NAME is missing bin/bastio"

mkdir -p "$PREFIX/bin" || die "cannot create $PREFIX/bin"
DEST="$PREFIX/bin/bastio"
NEW="$PREFIX/bin/.bastio.new.$$"
trap 'rm -rf "$TMP"; rm -f "$NEW"' EXIT HUP INT TERM
if [ "$(id -u)" -eq 0 ]; then
  install -m 0755 -o 0 -g 0 "$SRC" "$NEW" || die "cannot install into $PREFIX/bin"
else
  install -m 0755 "$SRC" "$NEW" || die "cannot install into $PREFIX/bin"
fi
mv -f "$NEW" "$DEST" || die "cannot replace $DEST"
chmod 0755 "$DEST"
INSTALLED_VERSION=$(head -n 1 "$TMP/release/VERSION" 2>/dev/null || true)
[ -n "$INSTALLED_VERSION" ] || INSTALLED_VERSION=$VERSION

say ""
say "Installed $DEST ($INSTALLED_VERSION)."
say ""
say "Next steps (root runs the data plane; your own files hold the session):"
say "  1. Sign in as yourself:   BASTIO_KEYCHAIN=file bastio login"
say "  2. Open the tunnel:       sudo bastio connect"
say "  3. Status / update:       bastio status"
say "                            sudo bastio update"
say ""
say "State and tokens stay in your own config directory (~/.config/bastio);"
say "'sudo bastio connect' reads and writes that user's files, never root's."
say "The BASTIO_KEYCHAIN=file choice is remembered so a later sudo connect"
say "uses the same 0600 token file. If 'bastio' is not found, add $PREFIX/bin"
say "to your PATH."
