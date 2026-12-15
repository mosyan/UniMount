#!/usr/bin/env bash
# Build `.snap` package (classic confinement) via snapcraft
set -euo pipefail

VERSION="${1:-2.1.0}"
ARCH="${2:-$(uname -m)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
BIN_DIR="${LINUX_DIR}/target/release"
OUT_DIR="${LINUX_DIR}/packaging/out"
WORK="${LINUX_DIR}/packaging/work/snap"
rm -rf "${WORK}"
mkdir -p "${WORK}/snap" "${WORK}/bin" "${WORK}/share/desktop" "${WORK}/share/icons" "${WORK}/share/scripts" "${OUT_DIR}"

cp "${LINUX_DIR}/packaging/snap/snapcraft.yaml" "${WORK}/snap/snapcraft.yaml"
sed -i "s|^version:.*|version: '${VERSION}'|" "${WORK}/snap/snapcraft.yaml"
install -m755 "${BIN_DIR}/unimount" "${WORK}/bin/unimount"
install -m755 "${BIN_DIR}/unimountd" "${WORK}/bin/unimountd"
install -m755 "${LINUX_DIR}/system/bin/unimount-webui" "${WORK}/bin/unimount-webui"
[[ -f "${BIN_DIR}/unimount-gui" ]] && install -m755 "${BIN_DIR}/unimount-gui" "${WORK}/bin/unimount-gui"
[[ -f "${BIN_DIR}/unimount-setup" ]] && install -m755 "${BIN_DIR}/unimount-setup" "${WORK}/bin/unimount-setup"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${WORK}/share/desktop/com.mosyans.UniMount.desktop"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${WORK}/share/icons/com.mosyans.UniMount.png"
for ic in unimount-disk-rw.svg unimount-disk-ro.svg unimount-disk-cow.svg; do
  install -m644 "${LINUX_DIR}/system/icons/${ic}" "${WORK}/share/icons/${ic}"
done
for s in build-freebsd-bridge.sh build-apfs-fuse-linux.sh build-fuse-ufs2-ng-linux.sh; do
  install -m755 "${REPO_ROOT}/scripts/${s}" "${WORK}/share/scripts/${s}"
done
install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${WORK}/share/install-deps.sh"

if ! command -v snapcraft >/dev/null 2>&1; then
  echo "[SNAP] snapcraft not installed; staged snap workspace at ${WORK}." >&2
  exit 1
fi

(cd "${WORK}" && snapcraft --destructive-mode)
mv "${WORK}"/*.snap "${OUT_DIR}/unimount_${VERSION}_${ARCH}.snap"
echo "[SNAP] Built ${OUT_DIR}/unimount_${VERSION}_${ARCH}.snap"
