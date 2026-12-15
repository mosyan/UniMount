#!/usr/bin/env bash
# UniMount Linux 1-Click Source Builder — Apple APFS FUSE (`sgan81/apfs-fuse`)
#
# Installs distro build prerequisites via the active Linux package manager,
# compiles `apfs-fuse` (GPL-2.0) as an independent CLI binary under
# `/usr/local/bin/apfs-fuse`, and cleans up all temporary build files.
#
# License separation: UniMount (MIT) invokes `/usr/local/bin/apfs-fuse`
# strictly as an external subprocess.

set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[apfs-fuse] ERROR: Run as root (or via pkexec/sudo)." >&2
  exit 1
fi

echo "[apfs-fuse] Installing build dependencies..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -qq || true
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y \
    git cmake g++ pkg-config libfuse3-dev bzip2 libbz2-dev zlib1g-dev libattr1-dev
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y git cmake gcc-c++ pkgconf-pkg-config fuse3-devel bzip2-devel zlib-devel libattr-devel
elif command -v yum >/dev/null 2>&1; then
  yum install -y git cmake gcc-c++ pkgconfig fuse3-devel bzip2-devel zlib-devel libattr-devel
elif command -v pacman >/dev/null 2>&1; then
  pacman -S --noconfirm --needed git cmake gcc pkgconf fuse3 bzip2 zlib attr
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install git cmake gcc-c++ pkg-config fuse3-devel libbz2-devel zlib-devel libattr-devel
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache git cmake g++ make pkgconf fuse3-dev bzip2-dev zlib-dev attr-dev
elif command -v xbps-install >/dev/null 2>&1; then
  xbps-install -Sy git cmake gcc make pkg-config fuse3-devel bzip2-devel zlib-devel attr-devel
else
  echo "[apfs-fuse] ERROR: No supported package manager found." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "[apfs-fuse] Cloning sgan81/apfs-fuse..."
git clone --depth 1 --recurse-submodules --shallow-submodules \
  https://github.com/sgan81/apfs-fuse.git "${WORK_DIR}/apfs-fuse"

mkdir -p "${WORK_DIR}/apfs-fuse/build"
cd "${WORK_DIR}/apfs-fuse/build"
echo "[apfs-fuse] Configuring & compiling..."
cmake .. -DCMAKE_BUILD_TYPE=Release -DUSE_FUSE3=ON
make -j"$(nproc 2>/dev/null || echo 2)"

install -m 0755 apfs-fuse /usr/local/bin/apfs-fuse
if [[ -f apfsutil ]]; then
  install -m 0755 apfsutil /usr/local/bin/apfsutil
fi

echo "[apfs-fuse] SUKSES: Installed /usr/local/bin/apfs-fuse"
