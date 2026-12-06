#!/usr/bin/env bash
# Build Void Linux `.xbps` package (with runit service) via xbps-create or voidlinux container
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
CORE_BIN_DIR="${3:-${LINUX_DIR}/target/release}"
GUI_BIN_DIR="${4:-${LINUX_DIR}/target/release}"
OUT_DIR="${LINUX_DIR}/packaging/out"
WORK_DIR="${LINUX_DIR}/packaging/work/xbps_${ARCH}"
mkdir -p "${OUT_DIR}"

if command -v xbps-create >/dev/null 2>&1; then
  rm -rf "${WORK_DIR}"
  mkdir -p "${WORK_DIR}/usr/bin" \
    "${WORK_DIR}/etc/sv/unimountd" \
    "${WORK_DIR}/usr/share/polkit-1/actions" \
    "${WORK_DIR}/usr/share/applications" \
    "${WORK_DIR}/usr/share/metainfo" \
    "${WORK_DIR}/usr/share/mime/packages" \
    "${WORK_DIR}/usr/lib/udev/rules.d" \
    "${WORK_DIR}/usr/share/unimount" \
    "${WORK_DIR}/usr/share/icons/hicolor/128x128/apps"

  install -m755 "${CORE_BIN_DIR}/unimount" "${WORK_DIR}/usr/bin/unimount"
  install -m755 "${CORE_BIN_DIR}/unimountd" "${WORK_DIR}/usr/bin/unimountd"
  install -m755 "${LINUX_DIR}/system/bin/unimount-webui" "${WORK_DIR}/usr/bin/unimount-webui"

  DEPS="fuse3>=3.0 util-linux>=2.30"
  if [[ -f "${GUI_BIN_DIR}/unimount-gui" && ( "${ARCH}" == "x86_64" || "${ARCH}" == "aarch64" ) ]]; then
    install -m755 "${GUI_BIN_DIR}/unimount-gui" "${WORK_DIR}/usr/bin/unimount-gui"
    [[ -f "${GUI_BIN_DIR}/unimount-setup" ]] && install -m755 "${GUI_BIN_DIR}/unimount-setup" "${WORK_DIR}/usr/bin/unimount-setup"
    install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
    DEPS="${DEPS} gtk+3>=3.24 webkit2gtk41>=2.40 libayatana-appindicator>=0.5"
  else
    sed "s|^Exec=unimount-gui.*|Exec=/usr/bin/unimount-webui|g" \
      "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" \
      > "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
    chmod 644 "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
  fi

  install -m755 "${LINUX_DIR}/system/runit/unimountd/run" "${WORK_DIR}/etc/sv/unimountd/run"
  install -m755 "${LINUX_DIR}/system/runit/unimountd/finish" "${WORK_DIR}/etc/sv/unimountd/finish"
  install -m644 "${LINUX_DIR}/system/polkit/com.mosyans.unimount.policy" "${WORK_DIR}/usr/share/polkit-1/actions/com.mosyans.unimount.policy"
  install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.metainfo.xml" "${WORK_DIR}/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml"
  install -m644 "${LINUX_DIR}/system/mime/unimount-images.xml" "${WORK_DIR}/usr/share/mime/packages/unimount-images.xml"
  install -m644 "${LINUX_DIR}/system/udev/99-unimount.rules" "${WORK_DIR}/usr/lib/udev/rules.d/99-unimount.rules"
  install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${WORK_DIR}/usr/share/unimount/install-deps.sh"
  install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${WORK_DIR}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png"

  (
    cd "${OUT_DIR}"
    xbps-create \
      --architecture "${ARCH}" \
      --pkgver "unimount-${VERSION}_1" \
      --desc "Universal Partition Mounter, Forensic 0-Bit Write-Blocker & Disk Image Engine" \
      --homepage "https://github.com/mosyans/UniMount" \
      --license "MIT" \
      --maintainer "Mochamad Syaiful Anwar <mosyans@users.noreply.github.com>" \
      --dependencies "${DEPS}" \
      "${WORK_DIR}"
  )
  echo "[VOID] Built unimount-${VERSION}_1.${ARCH}.xbps in ${OUT_DIR}"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker run --rm -v "${REPO_ROOT}:/src" ghcr.io/void-linux/void-glibc-full:latest bash -c "
    xbps-install -Suy xbps &&
    bash /src/linux/packaging/void/build-void.sh ${VERSION} ${ARCH}
  "
else
  echo "[VOID] Neither xbps-create nor running Docker daemon found; build inside Void container or GitHub Actions." >&2
  exit 1
fi
