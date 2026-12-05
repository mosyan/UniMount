#!/usr/bin/env bash
# Build portable `.AppImage` bundling unimount-gui, unimount CLI, unimountd & unimount-setup
# Supports: ./UniMount.AppImage (GUI), ./UniMount.AppImage --cli <args>, ./UniMount.AppImage --setup
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
BIN_DIR="${LINUX_DIR}/target/release"
OUT_DIR="${LINUX_DIR}/packaging/out"
APPDIR="${LINUX_DIR}/packaging/work/UniMount.AppDir"

rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/icons/hicolor/128x128/apps" \
  "${APPDIR}/usr/share/unimount/system" \
  "${OUT_DIR}"

install -m755 "${BIN_DIR}/unimount" "${APPDIR}/usr/bin/unimount"
install -m755 "${BIN_DIR}/unimountd" "${APPDIR}/usr/bin/unimountd"
install -m755 "${BIN_DIR}/unimount-gui" "${APPDIR}/usr/bin/unimount-gui"
[[ -f "${BIN_DIR}/unimount-setup" ]] && install -m755 "${BIN_DIR}/unimount-setup" "${APPDIR}/usr/bin/unimount-setup"
cp -r "${LINUX_DIR}/system/"* "${APPDIR}/usr/share/unimount/system/"
install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${APPDIR}/usr/share/unimount/install-deps.sh"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${APPDIR}/com.mosyans.UniMount.desktop"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${APPDIR}/usr/share/applications/com.mosyans.UniMount.desktop"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${APPDIR}/com.mosyans.UniMount.png"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${APPDIR}/.DirIcon"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${APPDIR}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${HERE}/usr/bin:${PATH}"
case "${1:-}" in
  --cli)
    shift
    exec "${HERE}/usr/bin/unimount" "$@"
    ;;
  --daemon)
    shift
    exec "${HERE}/usr/bin/unimountd" "$@"
    ;;
  --setup)
    shift
    exec "${HERE}/usr/bin/unimount-setup" "$@"
    ;;
  *)
    exec "${HERE}/usr/bin/unimount-gui" "$@"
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
