#!/usr/bin/env bash
# Real data-plane E2E inside a hardware-virtualized KVM guest.
#
# e2e/dataplane.sh proves WireGuard + nftables in network namespaces on the
# host kernel. This script proves the same data plane runs in the kernel of a
# real KVM VM (hardware virtualization via /dev/kvm, not TCG emulation):
#
#   * boots an Alpine linux-virt kernel with -accel kvm -cpu host
#   * the guest builds three namespaces (vcli/vgw/vres) and a WireGuard tunnel
#   * nftables rules rendered by the production renderer (internal/peer/firewall.go via
#     e2e/dataplane/fwrender) enforce
#     destination, port and protocol, for IPv4 and IPv6
#   * the guest powers off and the host asserts the recorded evidence
#
# No disk image, no project Postgres/Redis, no project ports: the guest runs
# from a gzip initramfs in RAM and only uses private RFC1918/ULA addresses.
#
# Prerequisites
#   - Linux x86_64 host with VT-x/AMD-V exposed and /dev/kvm readable+writable
#     (root, or user in the kvm group)
#   - qemu-system-x86_64 (Debian/Ubuntu: apt-get install qemu-system-x86)
#   - cpio, gzip, tar, curl, python3, timeout (coreutils)
#   - outbound HTTPS to https://dl-cdn.alpinelinux.org (first run downloads
#     ~120 MiB of Alpine packages; apk signatures are not verified because the
#     throw-away rootfs has no keyring - the mirror is HTTPS)
#   - ~1 GiB free RAM (guest -m 768) and ~400 MiB free in /tmp/opencode
#
# Usage
#   bash e2e/vm/dataplane-vm.sh          # boot, test, print PASS/FAIL, clean up
#   BASTIO_VM_KEEP=1 bash e2e/vm/dataplane-vm.sh   # also keep the serial log
#   BASTIO_VM_MEM=1024 BASTIO_VM_TIMEOUT=420 bash e2e/vm/dataplane-vm.sh
#   BASTIO_VM_ALPINE=v3.24 bash e2e/vm/dataplane-vm.sh   # pin the Alpine branch
#
# Exit status: 0 only when the guest reported PASS for every check, the guest
# actually ran under KVM, and the VM powered off cleanly.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
NETPROBE="$REPO_ROOT/e2e/dataplane/netprobe.py"

WORK="${BASTIO_VM_WORKDIR:-/tmp/opencode/bastio-vm}"
KEEP="${BASTIO_VM_KEEP:-0}"
MEM="${BASTIO_VM_MEM:-768}"
SMP="${BASTIO_VM_SMP:-2}"
BOOT_TIMEOUT="${BASTIO_VM_TIMEOUT:-300}"
ALPINE="${BASTIO_VM_ALPINE:-latest-stable}"
ARCH="x86_64"
MIRROR="https://dl-cdn.alpinelinux.org/alpine/$ALPINE"
GUEST_PKGS="alpine-base linux-virt wireguard-tools nftables iproute2 python3 kmod"

say() { printf '\n=== %s ===\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  local rc=$?
  set +e
  if [ "$KEEP" = 1 ]; then
    cp "$WORK/serial.log" /tmp/opencode/bastio-vm-serial.log 2>/dev/null
    printf '\nBASTIO_VM_KEEP=1: kept %s (serial log copied to /tmp/opencode/bastio-vm-serial.log)\n' "$WORK"
  else
    rm -rf "$WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
fi

say "preflight"
[ "$(uname -s)" = "Linux" ] || fail "Linux host required"
[ "$(uname -m)" = "x86_64" ] || fail "x86_64 host required"
[ -c /dev/kvm ] || fail "/dev/kvm is missing: hardware virtualization is not exposed to this host"
[ -r /dev/kvm ] && [ -w /dev/kvm ] ||
  fail "no read/write access to /dev/kvm (run as root or add this user to the kvm group)"
for bin in qemu-system-x86_64 cpio gzip tar curl python3 timeout; do
  command -v "$bin" >/dev/null 2>&1 ||
    fail "missing '$bin' (Debian/Ubuntu: apt-get install qemu-system-x86 cpio gzip curl python3)"
done
[ -f "$NETPROBE" ] || fail "missing $NETPROBE (run from the repository)"
qemu-system-x86_64 -accel help 2>/dev/null | grep -x kvm >/dev/null ||
  fail "this qemu-system-x86_64 was built without KVM support"
pass "KVM available ($(qemu-system-x86_64 --version | head -1))"
printf 'host kernel: %s\n' "$(uname -r)"
printf 'host cpu: %s\n' "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"

mkdir -p "$WORK"
rm -rf "${WORK:?}"/*

say "fetch Alpine apk-tools-static ($ALPINE/$ARCH)"
APK_TOOLS_APK="$WORK/apk-tools-static.apk"
if [ ! -s "$APK_TOOLS_APK" ]; then
  APK_TOOLS_NAME=$(curl -fsSL "$MIRROR/main/$ARCH/" |
    grep -oE 'apk-tools-static-[0-9][^"<]*\.apk' | head -1 || true)
  [ -n "$APK_TOOLS_NAME" ] || fail "could not find apk-tools-static in $MIRROR/main/$ARCH/"
  curl -fsSL "$MIRROR/main/$ARCH/$APK_TOOLS_NAME" -o "$APK_TOOLS_APK" ||
    fail "download of $APK_TOOLS_NAME failed"
fi
mkdir -p "$WORK/apk-tools"
tar -xzf "$APK_TOOLS_APK" -C "$WORK/apk-tools" 2>/dev/null ||
  fail "could not unpack $APK_TOOLS_APK"
APK="$WORK/apk-tools/sbin/apk.static"
[ -x "$APK" ] || fail "apk.static not found after unpacking"
pass "apk.static ready"

say "build guest rootfs (Alpine $ALPINE, packages: $GUEST_PKGS)"
mkdir -p "$WORK/rootfs"
# A non-root runner (CI) must let apk create its database in user mode.
APK_MODE=""
[ "$(id -u)" = 0 ] || APK_MODE="--usermode"
# shellcheck disable=SC2086 # APK_MODE is empty or a single flag
if ! "$APK" $APK_MODE --root "$WORK/rootfs" --initdb --arch "$ARCH" --allow-untrusted --no-scripts \
  -X "$MIRROR/main" -X "$MIRROR/community" add $GUEST_PKGS >"$WORK/apk.log" 2>&1; then
  tail -25 "$WORK/apk.log" >&2
  fail "apk.static could not install the guest packages"
fi
[ -s "$WORK/rootfs/boot/vmlinuz-virt" ] || fail "guest kernel (vmlinuz-virt) missing from the rootfs"
# apk was run with --no-scripts (the linux-virt post-install would call mkinitfs),
# so the busybox applet symlinks were never created. Create them now; the guest
# init repeats this as a fallback when the host cannot chroot.
chroot "$WORK/rootfs" /bin/busybox --install -s >/dev/null 2>&1 || true
[ -e "$WORK/rootfs/bin/mount" ] || printf 'WARNING: busybox applets not installed on the host; guest init will do it\n' >&2
pass "guest rootfs built ($(du -sh "$WORK/rootfs" | cut -f1))"

say "install guest test + init"
install -m 0755 "$SCRIPT_DIR/guest-dataplane.sh" "$WORK/rootfs/test-dataplane.sh"
install -m 0644 "$NETPROBE" "$WORK/rootfs/netprobe.py"
# The production firewall renderer, so the guest enforces its real output.
mkdir -p "$WORK/rootfs/usr/local/bin"
(cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux go build -o "$WORK/rootfs/usr/local/bin/fwrender" ./e2e/dataplane/fwrender) ||
  fail "could not build e2e/dataplane/fwrender"
uname -r >"$WORK/rootfs/etc/vm-host-kernel"
grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //; s/[[:space:]]*$//' \
  >"$WORK/rootfs/etc/vm-host-cpu"

cat >"$WORK/rootfs/init" <<'INIT'
#!/bin/sh
# PID 1 inside the KVM guest: mount the pseudo filesystems the test needs,
# run the data-plane suite, then power the VM off so the host can assert on the
# captured serial console.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
/bin/busybox --install -s >/dev/null 2>&1 || true
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /run
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm
hostname bastio-kvm-guest
echo "GUEST_BOOT_OK"
echo "GUEST_KERNEL=$(uname -r)"
depmod -a >/dev/null 2>&1 || true
bash /test-dataplane.sh
rc=$?
echo "VM_TEST_RC=$rc"
sync
poweroff -f
sleep 5
echo o > /proc/sysrq-trigger
sleep 5
INIT
chmod 0755 "$WORK/rootfs/init"

say "pack initramfs"
( cd "$WORK/rootfs" && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -1 ) \
  >"$WORK/initramfs.cpio.gz"
[ -s "$WORK/initramfs.cpio.gz" ] || fail "initramfs is empty"
pass "initramfs packed ($(du -h "$WORK/initramfs.cpio.gz" | cut -f1))"

say "boot KVM guest (-accel kvm -cpu host -m $MEM -smp $SMP)"
set +e
timeout --foreground "$BOOT_TIMEOUT" qemu-system-x86_64 \
  -accel kvm -cpu host -m "$MEM" -smp "$SMP" \
  -kernel "$WORK/rootfs/boot/vmlinuz-virt" \
  -initrd "$WORK/initramfs.cpio.gz" \
  -append "console=ttyS0 rdinit=/init panic=-1 loglevel=7" \
  -display none -serial stdio -monitor none -no-reboot \
  2>&1 | tr -d '\r' | tee "$WORK/serial.log"
QEMU_RC=${PIPESTATUS[0]}
set -e

say "verify evidence from the guest"
if [ "$QEMU_RC" -eq 124 ]; then
  fail "VM did not power off within ${BOOT_TIMEOUT}s (serial log tail below)"
fi
[ "$QEMU_RC" -eq 0 ] || fail "qemu exited with status $QEMU_RC"
# The guest prints this sentinel while the kernel is still booting, and the
# serial console can glue the next printk line onto it on a fast runner
# ("GUEST_BOOT_OK[    1.113307] rodata_test: ..."). Match the marker itself,
# not a whole line, so console interleaving cannot fail a healthy boot.
grep -q 'GUEST_BOOT_OK' "$WORK/serial.log" ||
  fail "guest never reached the test init (kernel boot failure?)"
grep -q 'Hypervisor detected: KVM' "$WORK/serial.log" ||
  fail "guest kernel did not report the KVM hypervisor"
grep -q '^PASS: guest runs its own kernel' "$WORK/serial.log" ||
  fail "guest kernel is not distinct from the host kernel"
grep -q '^PASS: -cpu host passthrough' "$WORK/serial.log" ||
  fail "guest CPU is not the host CPU model (KVM -cpu host expected)"
grep -q '^VM_TEST_RC=0$' "$WORK/serial.log" ||
  fail "guest test suite returned a non-zero status"
if grep -q '^FAIL:' "$WORK/serial.log"; then
  fail "guest reported at least one FAIL (see log above)"
fi
grep -q '^ALL VM DATA-PLANE CHECKS PASSED$' "$WORK/serial.log" ||
  fail "guest did not print the final PASS sentinel"
GUEST_PASSES=$(grep -c '^PASS:' "$WORK/serial.log" || true)
[ "$GUEST_PASSES" -ge 25 ] || fail "only $GUEST_PASSES guest checks passed (expected >= 25)"
if ip netns list 2>/dev/null | grep -wE 'vcli|vgw|vres' >/dev/null; then
  fail "guest namespaces leaked onto the host (vcli/vgw/vres present on host)"
fi
pass "guest kernel is KVM-isolated and reported $GUEST_PASSES passing checks"

say "summary"
printf 'PASS: VM data-plane E2E passed inside the KVM guest kernel (%s)\n' \
  "$(grep -m1 '^GUEST_KERNEL=' "$WORK/serial.log" | cut -d= -f2-)"
printf '      guest kernel : %s\n' "$(grep -m1 '^GUEST_KERNEL=' "$WORK/serial.log" | cut -d= -f2-)"
printf '      host kernel  : %s\n' "$(uname -r)"
printf '      hypervisor   : KVM (guest dmesg), -cpu host passthrough\n'
printf '      checks       : %s PASS, 0 FAIL\n' "$GUEST_PASSES"
printf '      workdir      : %s (removed on exit)\n' "$WORK"
