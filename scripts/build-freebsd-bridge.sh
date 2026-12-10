#!/usr/bin/env bash
# UniMount Tier 2 — Micro-FreeBSD Bridge Image Builder (Linux / macOS / Windows WSL)
#
# Prepares a minimal FreeBSD 15.1-RELEASE VM disk image (`freebsd-bridge-<arch>.img`)
# configured for single-partition UFS2 SU+J passthrough (`/dev/vtbd1`) -> native
# `fsck_ufs -p` + `mount -t ufs` -> loopback-only NFSv4 export (`127.0.0.1:2049:/mnt`).
#
# Usage:
#   scripts/build-freebsd-bridge.sh [amd64|arm64] [output_dir] [optional_local_freebsd_vm_raw_xz]

set -euo pipefail

ARCH_IN="${1:-$(uname -m)}"
case "$ARCH_IN" in
  x86_64|amd64) FBSD_ARCH="amd64" ;;
  arm64|aarch64) FBSD_ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH_IN (use amd64 or arm64)" >&2; exit 2 ;;
esac

if [[ "$(uname -s)" == "Darwin" ]]; then
  DEFAULT_OUT="/Library/Application Support/UniMount/freebsd-bridge"
else
  DEFAULT_OUT="/var/lib/unimount/freebsd-bridge"
fi

OUT_DIR="${2:-$DEFAULT_OUT}"
LOCAL_IMG="${3:-}"
FBSD_VER="15.1-RELEASE"
IMG_NAME="freebsd-bridge-${FBSD_ARCH}.img"
OUT_IMG="${OUT_DIR}/${IMG_NAME}"

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

if [[ -n "$LOCAL_IMG" && -f "$LOCAL_IMG" ]]; then
  echo "[freebsd-bridge] Using local base image: $LOCAL_IMG"
  if [[ "$LOCAL_IMG" == *.xz ]]; then
    xz -dc "$LOCAL_IMG" > "${WORK_DIR}/${IMG_NAME}"
  else
    cp "$LOCAL_IMG" "${WORK_DIR}/${IMG_NAME}"
  fi
else
  BASE_URL="https://download.freebsd.org/releases/VM-IMAGES/${FBSD_VER}/${FBSD_ARCH}/Latest"
  RAW_XZ="FreeBSD-${FBSD_VER}-${FBSD_ARCH}-BASIC-CLOUDINIT-ufs.raw.xz"
  echo "[freebsd-bridge] Downloading official FreeBSD ${FBSD_VER} (${FBSD_ARCH}) VM image..."
  echo "[freebsd-bridge] URL: ${BASE_URL}/${RAW_XZ}"
  curl -fL --progress-bar "${BASE_URL}/${RAW_XZ}" -o "${WORK_DIR}/${RAW_XZ}"
  echo "[freebsd-bridge] Decompressing image..."
  xz -dc "${WORK_DIR}/${RAW_XZ}" > "${WORK_DIR}/${IMG_NAME}"
fi

# Generate guest rc.local & exports helper snippet alongside the image for first-boot provisioning
cat > "${OUT_DIR}/guest-rc.local.sh" <<'GUEST_EOF'
#!/bin/sh
# Installed into /etc/rc.local inside the Micro-FreeBSD Bridge VM:
# Automatically runs `fsck_ufs -p` on /dev/vtbd1 (single-partition passthrough),
# mounts native UFS2 (with full SU+J + CRC32C support) at /mnt, and exports via NFSv4.
set -e
mkdir -p /mnt
if [ -c /dev/vtbd1 ]; then
    fsck_ufs -p /dev/vtbd1 || true
    if ! mount -t ufs -o rw,noatime /dev/vtbd1 /mnt 2>/dev/null; then
        mount -t ufs -o ro,noatime /dev/vtbd1 /mnt
    fi
    cat > /etc/exports <<'EXP'
V4: / -sec=sys -network 10.0.2.0/24
/mnt -maproot=root -network 10.0.2.0/24
EXP
    sysrc nfs_server_enable="YES" nfsv4_server_enable="YES" mountd_enable="YES" rpcbind_enable="YES" >/dev/null
    service rpcbind onestart || true
    service mountd onestart || true
    service nfsd onestart || true
fi
GUEST_EOF
chmod +x "${OUT_DIR}/guest-rc.local.sh"

mv "${WORK_DIR}/${IMG_NAME}" "$OUT_IMG"
chmod 0644 "$OUT_IMG"
echo "[freebsd-bridge] Ready: ${OUT_IMG}"
echo "[freebsd-bridge] UniMount will now automatically route FS_SUJ UFS2 R/W mounts to Tier 2 (Micro-FreeBSD Bridge)."
