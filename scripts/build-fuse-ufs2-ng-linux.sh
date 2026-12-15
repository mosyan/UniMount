#!/usr/bin/env bash
# UniMount Linux 1-Click Source Builder — Hardened `fuse-ufs2-ng` (FreeBSD 12-15 CRC32C)
#
# Builds UniMount's hardened `fuse-ufs2-ng` (from local `vendor/fuse-ufs2-src` if present,
# or sparse checkout from https://github.com/mosyan/UniMount) into `/usr/local/bin/fuse-ufs`
# and verifies the `fuse-ufs2-ng:crc32c_sb_cg_ino` capability signature required by
# UniMount's fail-closed UFS2 CRC32C guard.
#
# License separation: `fuse-ufs2-ng` (GPL-2.0 / BSD-2-Clause) is installed as a separate
# CLI binary and invoked by UniMount (MIT) strictly as a subprocess.

set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[fuse-ufs2-ng] ERROR: Run as root (or via pkexec/sudo)." >&2
  exit 1
fi

echo "[fuse-ufs2-ng] Installing build dependencies..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -qq || true
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y \
    git autoconf automake libtool gcc make pkg-config libfuse-dev
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y git autoconf automake libtool gcc make pkgconf-pkg-config fuse-devel
elif command -v yum >/dev/null 2>&1; then
  yum install -y git autoconf automake libtool gcc make pkgconfig fuse-devel
elif command -v pacman >/dev/null 2>&1; then
  pacman -S --noconfirm --needed git autoconf automake libtool gcc make pkgconf fuse2
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install git autoconf automake libtool gcc make pkg-config fuse-devel
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache git autoconf automake libtool gcc make musl-dev pkgconf fuse-dev
elif command -v xbps-install >/dev/null 2>&1; then
  xbps-install -Sy git autoconf automake libtool gcc make pkg-config fuse-devel
else
  echo "[fuse-ufs2-ng] ERROR: No supported package manager found." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

SRC_DIR=""
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
for cand in \
  "${SCRIPT_DIR}/../vendor/fuse-ufs2-src" \
  "/usr/share/unimount/vendor/fuse-ufs2-src" \
  "/usr/local/share/unimount/vendor/fuse-ufs2-src"; do
  if [[ -d "$cand" && -f "$cand/configure.ac" ]]; then
    cp -a "$cand" "${WORK_DIR}/fuse-ufs2-src"
    SRC_DIR="${WORK_DIR}/fuse-ufs2-src"
    break
  fi
done

if [[ -z "$SRC_DIR" ]]; then
  echo "[fuse-ufs2-ng] Fetching vendor/fuse-ufs2-src from official UniMount repository..."
  git clone --depth 1 --filter=blob:none --sparse \
    https://github.com/mosyan/UniMount.git "${WORK_DIR}/repo"
  (cd "${WORK_DIR}/repo" && git sparse-checkout set vendor/fuse-ufs2-src)
  SRC_DIR="${WORK_DIR}/repo/vendor/fuse-ufs2-src"
fi

cd "$SRC_DIR"
echo "[fuse-ufs2-ng] Building hardened FreeBSD 12-15 CRC32C fuse-ufs..."
if [[ -x ./autogen.sh ]]; then
  ./autogen.sh
else
  autoreconf -fi
fi
./configure --prefix=/usr/local
make -j"$(nproc 2>/dev/null || echo 2)"

FUSE_UFS_BIN=""
for b in fuse-ufs/fuse-ufs src/fuse-ufs fuse-ufs; do
  if [[ -x "$b" && -f "$b" ]]; then
    FUSE_UFS_BIN="$b"
    break
  fi
done
if [[ -z "$FUSE_UFS_BIN" ]]; then
  make install
  FUSE_UFS_BIN="/usr/local/bin/fuse-ufs"
else
  install -m 0755 "$FUSE_UFS_BIN" /usr/local/bin/fuse-ufs
  FUSE_UFS_BIN="/usr/local/bin/fuse-ufs"
fi

if grep -a -q "fuse-ufs2-ng:crc32c_sb_cg_ino" "$FUSE_UFS_BIN"; then
  echo "[fuse-ufs2-ng] SUKSES: Verified CRC32C capability signature in ${FUSE_UFS_BIN}"
else
  echo "[fuse-ufs2-ng] WARN: Installed ${FUSE_UFS_BIN} (signature check did not match)." >&2
fi
