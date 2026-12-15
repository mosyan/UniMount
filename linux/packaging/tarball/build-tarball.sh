#!/usr/bin/env bash
# Build portable universal `.tar.gz` and `.tar.xz` archives
# Automatically prefers zero-glibc static `musl` core binaries when compiled, and supports
# CORE_ONLY=1 (for 32-bit i686/armv7 and legacy Kernel 3.10/4.x+ distributions).
# Usage: build-tarball.sh [VERSION] [ARCH] [CORE_BIN_DIR] [GUI_BIN_DIR]
set -euo pipefail

VERSION="${1:-2.1.0}"
ARCH="${2:-$(uname -m)}"
CORE_ONLY="${CORE_ONLY:-0}"

case "$ARCH" in
  x86_64|amd64) MUSL_TRIPLE="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) MUSL_TRIPLE="aarch64-unknown-linux-musl" ;;
  i686|i386|x86) MUSL_TRIPLE="i686-unknown-linux-musl"; CORE_ONLY=1 ;;
  armv7*|armhf) MUSL_TRIPLE="armv7-unknown-linux-musleabihf"; CORE_ONLY=1 ;;
  *) MUSL_TRIPLE="" ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"

if [[ -n "${3:-}" ]]; then
  CORE_BIN_DIR="$3"
elif [[ -n "${MUSL_TRIPLE}" && -f "${LINUX_DIR}/target/${MUSL_TRIPLE}/release/unimount" ]]; then
  CORE_BIN_DIR="${LINUX_DIR}/target/${MUSL_TRIPLE}/release"
else
  CORE_BIN_DIR="${LINUX_DIR}/target/release"
fi
GUI_BIN_DIR="${4:-${LINUX_DIR}/target/release}"

SUFFIX=""
[[ "${CORE_ONLY}" -eq 1 ]] && SUFFIX="-static"
STAGE_NAME="unimount-${VERSION}-linux-${ARCH}${SUFFIX}"
STAGE_DIR="${LINUX_DIR}/packaging/work/${STAGE_NAME}"

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/share/unimount/system" "${STAGE_DIR}/share/unimount/scripts" "${STAGE_DIR}/share/icons" "${OUT_DIR}"

install -m755 "${CORE_BIN_DIR}/unimount" "${STAGE_DIR}/bin/unimount"
install -m755 "${CORE_BIN_DIR}/unimountd" "${STAGE_DIR}/bin/unimountd"
install -m755 "${LINUX_DIR}/system/bin/unimount-webui" "${STAGE_DIR}/bin/unimount-webui"
if [[ "${CORE_ONLY}" -eq 0 ]]; then
  [[ -f "${GUI_BIN_DIR}/unimount-gui" ]] && install -m755 "${GUI_BIN_DIR}/unimount-gui" "${STAGE_DIR}/bin/unimount-gui"
  [[ -f "${GUI_BIN_DIR}/unimount-setup" ]] && install -m755 "${GUI_BIN_DIR}/unimount-setup" "${STAGE_DIR}/bin/unimount-setup"
fi

cp -r "${LINUX_DIR}/system/"* "${STAGE_DIR}/share/unimount/system/"
for s in build-freebsd-bridge.sh build-apfs-fuse-linux.sh build-fuse-ufs2-ng-linux.sh; do
  [[ -f "${REPO_ROOT}/scripts/${s}" ]] && install -m755 "${REPO_ROOT}/scripts/${s}" "${STAGE_DIR}/share/unimount/scripts/${s}"
done
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${STAGE_DIR}/share/icons/com.mosyans.UniMount.png"
install -m755 "${LINUX_DIR}/packaging/install-unimount.sh" "${STAGE_DIR}/install.sh"
install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${STAGE_DIR}/install-deps.sh"
install -m755 "${LINUX_DIR}/packaging/uninstall-unimount.sh" "${STAGE_DIR}/uninstall-unimount.sh"
install -m644 "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
install -m644 "${REPO_ROOT}/README.md" "${STAGE_DIR}/README.md"

tar -C "${LINUX_DIR}/packaging/work" -czf "${OUT_DIR}/${STAGE_NAME}.tar.gz" "${STAGE_NAME}"
tar -C "${LINUX_DIR}/packaging/work" -cJf "${OUT_DIR}/${STAGE_NAME}.tar.xz" "${STAGE_NAME}"

echo "[TARBALL] Built ${OUT_DIR}/${STAGE_NAME}.tar.gz & .tar.xz"
