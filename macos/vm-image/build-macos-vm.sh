#!/usr/bin/env bash
# Build Rootless Alpine Micro-Linux VM Image for UniMount macOS
# Supports BOTH `arm64` (Apple Silicon Virtualization.framework) and `x86_64` (Intel HVF / AMD TCG)
# Zero Docker required — mirrors `windows/whpx-vm/build-whpx-image.sh` 100% open-source pipeline.

set -euo pipefail

ARCH="${1:-$(uname -m)}"
case "$ARCH" in
  arm64|aarch64) ALPINE_ARCH="aarch64"; OUT_ARCH="arm64" ;;
  x86_64|amd64)  ALPINE_ARCH="x86_64";  OUT_ARCH="x86_64" ;;
  *) echo "Unsupported arch: $ARCH (use arm64 or x86_64)" >&2; exit 2 ;;
esac

OUT_DIR="${2:-/Library/Application Support/UniMount/vm-image}"
ALPINE_VER="3.21"
MIRROR="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER}"

echo "[unimount-vm] Target arch=${OUT_ARCH} (Alpine ${ALPINE_VER} ${ALPINE_ARCH}) -> ${OUT_DIR}"
mkdir -p "$OUT_DIR"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "[unimount-vm] Downloading Alpine minirootfs (${ALPINE_ARCH})..."
MINI_INDEX="$(curl -fsSL "${MIRROR}/releases/${ALPINE_ARCH}/latest-releases.yaml")"
TARBALL="$(printf '%s\n' "$MINI_INDEX" | awk '/file: alpine-minirootfs-.*tar\.gz/{print $2; exit}')"
curl -fsSL "${MIRROR}/releases/${ALPINE_ARCH}/${TARBALL}" -o "${WORK_DIR}/rootfs.tar.gz"

mkdir -p "${WORK_DIR}/rootfs"
tar -xzf "${WORK_DIR}/rootfs.tar.gz" -C "${WORK_DIR}/rootfs"

cat > "${WORK_DIR}/rootfs/init" <<'INIT_EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /mnt/src /mnt/virtiofs
FS_TYPE="$(sed -n 's/.*unimount_fs=\([^ ]*\).*/\1/p' /proc/cmdline)"
RO_FLAG="$(sed -n 's/.*unimount_ro=\([^ ]*\).*/\1/p' /proc/cmdline)"
OPTS="defaults"
[ "$RO_FLAG" = "1" ] && OPTS="ro,noload"
mount -t virtiofs unimount_share /mnt/virtiofs 2>/dev/null || true
if [ -b /dev/vda ]; then
  mount -t "${FS_TYPE:-auto}" -o "$OPTS" /dev/vda /mnt/virtiofs || mount -o ro /dev/vda /mnt/virtiofs
fi
exec /bin/sh
INIT_EOF
chmod +x "${WORK_DIR}/rootfs/init"

echo "[unimount-vm] Downloading Alpine netboot kernel (vmlinuz-virt -> vmlinuz-${OUT_ARCH})..."
KERNEL_RAW="${WORK_DIR}/vmlinuz-virt"
curl -fsSL "${MIRROR}/releases/${ALPINE_ARCH}/netboot/vmlinuz-virt" -o "$KERNEL_RAW"
if [ "$OUT_ARCH" = "arm64" ] && gzip -t "$KERNEL_RAW" 2>/dev/null; then
  # Apple Virtualization.framework VZLinuxBootLoader requires an uncompressed ARM64 Image
  gzip -dc "$KERNEL_RAW" > "${OUT_DIR}/vmlinuz-${OUT_ARCH}"
else
  cp "$KERNEL_RAW" "${OUT_DIR}/vmlinuz-${OUT_ARCH}"
fi
chmod 644 "${OUT_DIR}/vmlinuz-${OUT_ARCH}"

echo "[unimount-vm] Packing initramfs-${OUT_ARCH}.cpio.zst..."
(cd "${WORK_DIR}/rootfs" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | zstd -19 -q > "${OUT_DIR}/initramfs-${OUT_ARCH}.cpio.zst")
echo "[unimount-vm] Ready: ${OUT_DIR}/vmlinuz-${OUT_ARCH} + ${OUT_DIR}/initramfs-${OUT_ARCH}.cpio.zst"

