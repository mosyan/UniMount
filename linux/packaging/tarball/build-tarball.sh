#!/usr/bin/env bash
# Build portable universal `.tar.gz` and `.tar.xz` archives (CLI + GUI + Multi-Init)
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
BIN_DIR="${LINUX_DIR}/target/release"
OUT_DIR="${LINUX_DIR}/packaging/out"
STAGE_NAME="unimount-${VERSION}-linux-${ARCH}"
STAGE_DIR="${LINUX_DIR}/packaging/work/${STAGE_NAME}"

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/share/unimount/system" "${STAGE_DIR}/share/icons" "${OUT_DIR}"

install -m755 "${BIN_DIR}/unimount" "${STAGE_DIR}/bin/unimount"
install -m755 "${BIN_DIR}/unimountd" "${STAGE_DIR}/bin/unimountd"
[[ -f "${BIN_DIR}/unimount-gui" ]] && install -m755 "${BIN_DIR}/unimount-gui" "${STAGE_DIR}/bin/unimount-gui"
[[ -f "${BIN_DIR}/unimount-setup" ]] && install -m755 "${BIN_DIR}/unimount-setup" "${STAGE_DIR}/bin/unimount-setup"

cp -r "${LINUX_DIR}/system/"* "${STAGE_DIR}/share/unimount/system/"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${STAGE_DIR}/share/icons/com.mosyans.UniMount.png"
install -m755 "${LINUX_DIR}/packaging/install-unimount.sh" "${STAGE_DIR}/install.sh"
install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${STAGE_DIR}/install-deps.sh"
install -m755 "${LINUX_DIR}/packaging/uninstall-unimount.sh" "${STAGE_DIR}/uninstall-unimount.sh"
install -m644 "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
install -m644 "${REPO_ROOT}/README.md" "${STAGE_DIR}/README.md"

tar -C "${LINUX_DIR}/packaging/work" -czf "${OUT_DIR}/${STAGE_NAME}.tar.gz" "${STAGE_NAME}"
tar -C "${LINUX_DIR}/packaging/work" -cJf "${OUT_DIR}/${STAGE_NAME}.tar.xz" "${STAGE_NAME}"

echo "[TARBALL] Built ${OUT_DIR}/${STAGE_NAME}.tar.gz & .tar.xz"
