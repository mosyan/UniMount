#!/usr/bin/env bash
# Build Arch Linux `.pkg.tar.zst` (natively via makepkg, or via Arch container if on non-Arch host)
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ARCH_DIR="${REPO_ROOT}/linux/packaging/arch"
OUT_DIR="${REPO_ROOT}/linux/packaging/out"
mkdir -p "${OUT_DIR}"

if command -v makepkg >/dev/null 2>&1; then
  WORK="${REPO_ROOT}/linux/packaging/work/arch"
  rm -rf "${WORK}" && mkdir -p "${WORK}"
  cp "${ARCH_DIR}/PKGBUILD" "${ARCH_DIR}/unimount.install" "${WORK}/"
  sed -i "s|^pkgver=.*|pkgver=${VERSION}|" "${WORK}/PKGBUILD"
  (cd "${WORK}" && UNIMOUNT_REPO_ROOT="${REPO_ROOT}" PKGDEST="${OUT_DIR}" PKGEXT='.pkg.tar.zst' makepkg -f --nodeps --skipinteg)
  echo "[ARCH] Built .pkg.tar.zst in ${OUT_DIR}"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker run --rm -v "${REPO_ROOT}:/src" archlinux:latest bash -c "
    pacman -Sy --noconfirm base-devel zstd &&
    useradd -m builder &&
    su - builder -c 'cd /src/linux/packaging/arch && bash build-arch.sh ${VERSION} ${ARCH}'
  "
else
  echo "[ARCH] Neither makepkg nor running Docker daemon found; build inside Arch Linux or GitHub Actions." >&2
  exit 1
fi
