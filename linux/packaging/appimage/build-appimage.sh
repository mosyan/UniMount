#!/usr/bin/env bash
# Build portable `.AppImage` bundling static musl core + Tauri v2 GUI + Embedded Web UI fallback
# Supports:
#   ./UniMount.AppImage          (Tauri v2 GUI, auto-falling back to Embedded Web UI if WebKit2GTK missing)
#   ./UniMount.AppImage --web    (Embedded Modern Web Control Center)
#   ./UniMount.AppImage --cli    (CLI passthrough)
#   ./UniMount.AppImage --setup  (4-Step GUI Setup Wizard)
set -euo pipefail

VERSION="${1:-2.1.0}"
ARCH="${2:-$(uname -m)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
CORE_BIN_DIR="${3:-${LINUX_DIR}/target/release}"
GUI_BIN_DIR="${4:-${LINUX_DIR}/target/release}"
OUT_DIR="${LINUX_DIR}/packaging/out"
APPDIR="${LINUX_DIR}/packaging/work/UniMount.AppDir"

if [[ -z "${3:-}" && -f "${LINUX_DIR}/target/${ARCH}-unknown-linux-musl/release/unimount" ]]; then
  CORE_BIN_DIR="${LINUX_DIR}/target/${ARCH}-unknown-linux-musl/release"
fi

rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/icons/hicolor/128x128/apps" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/places" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/emblems" \
  "${APPDIR}/usr/share/unimount/system" \
  "${APPDIR}/usr/share/unimount/scripts" \
  "${OUT_DIR}"

install -m755 "${CORE_BIN_DIR}/unimount" "${APPDIR}/usr/bin/unimount"
install -m755 "${CORE_BIN_DIR}/unimountd" "${APPDIR}/usr/bin/unimountd"
install -m755 "${LINUX_DIR}/system/bin/unimount-webui" "${APPDIR}/usr/bin/unimount-webui"
[[ -f "${GUI_BIN_DIR}/unimount-gui" ]] && install -m755 "${GUI_BIN_DIR}/unimount-gui" "${APPDIR}/usr/bin/unimount-gui"
[[ -f "${GUI_BIN_DIR}/unimount-setup" ]] && install -m755 "${GUI_BIN_DIR}/unimount-setup" "${APPDIR}/usr/bin/unimount-setup"
cp -r "${LINUX_DIR}/system/"* "${APPDIR}/usr/share/unimount/system/"
for s in build-freebsd-bridge.sh build-apfs-fuse-linux.sh build-fuse-ufs2-ng-linux.sh; do
  [[ -f "${REPO_ROOT}/scripts/${s}" ]] && install -m755 "${REPO_ROOT}/scripts/${s}" "${APPDIR}/usr/share/unimount/scripts/${s}"
done
for ic in unimount-disk-rw.svg unimount-disk-ro.svg unimount-disk-cow.svg; do
  [[ -f "${LINUX_DIR}/system/icons/${ic}" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}" "${APPDIR}/usr/share/icons/hicolor/scalable/places/${ic}"
done
for em in emblem-unimount-rw.svg emblem-unimount-ro.svg emblem-unimount-cow.svg; do
  [[ -f "${LINUX_DIR}/system/icons/${em}" ]] && install -m644 "${LINUX_DIR}/system/icons/${em}" "${APPDIR}/usr/share/icons/hicolor/scalable/emblems/${em}"
done
install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${APPDIR}/usr/share/unimount/install-deps.sh"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${APPDIR}/com.mosyans.UniMount.desktop"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${APPDIR}/usr/share/applications/com.mosyans.UniMount.desktop"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${APPDIR}/com.mosyans.UniMount.png"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${APPDIR}/.DirIcon"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${APPDIR}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png"

# Bundle non-core GTK/AppIndicator shared libs via linuxdeploy when present
if command -v linuxdeploy >/dev/null 2>&1 && [[ -f "${APPDIR}/usr/bin/unimount-gui" ]]; then
  APPIMAGE_EXTRACT_AND_RUN=1 linuxdeploy \
    --appdir "${APPDIR}" \
    --executable "${APPDIR}/usr/bin/unimount-gui" \
    --desktop-file "${APPDIR}/usr/share/applications/com.mosyans.UniMount.desktop" \
    --icon-file "${APPDIR}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png" || true
fi

cat > "${APPDIR}/AppRun" <<'EOF'
#!/bin/sh
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export PATH="${HERE}/usr/bin:${PATH}"
export LD_LIBRARY_PATH="${HERE}/usr/lib:${LD_LIBRARY_PATH:-}"
case "${1:-}" in
  --cli)
    shift
    exec "${HERE}/usr/bin/unimount" "$@"
    ;;
  --daemon)
    shift
    exec "${HERE}/usr/bin/unimountd" "$@"
    ;;
  --web|--webui)
    shift
    exec "${HERE}/usr/bin/unimount" web "$@"
    ;;
  --setup)
    shift
    exec "${HERE}/usr/bin/unimount-setup" "$@"
    ;;
  *)
    if [ -x "${HERE}/usr/bin/unimount-gui" ] && ! (ldd "${HERE}/usr/bin/unimount-gui" 2>&1 | grep -q "not found"); then
      exec "${HERE}/usr/bin/unimount-gui" "$@"
    else
      echo "[UniMount AppImage] Native WebKit2GTK runtime not found on host; launching Embedded Modern Web Control Center..." >&2
      exec "${HERE}/usr/bin/unimount" web "$@"
    fi
    ;;
esac
EOF
chmod +x "${APPDIR}/AppRun"

if ! command -v appimagetool >/dev/null 2>&1; then
  echo "[APPIMAGE] appimagetool not found; AppDir prepared cleanly at ${APPDIR}." >&2
  exit 1
fi

APPIMAGE_EXTRACT_AND_RUN=1 ARCH="${ARCH}" appimagetool "${APPDIR}" "${OUT_DIR}/UniMount-${VERSION}-linux-${ARCH}.AppImage"
echo "[APPIMAGE] Built ${OUT_DIR}/UniMount-${VERSION}-linux-${ARCH}.AppImage"
