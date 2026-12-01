#!/bin/zsh
set -e

# =============================================================================
# UniMount by Mosyans — Distribution PKG Builder (`build-pkg.sh`)
# Creates a standalone macOS Installer Package (.pkg) with automatic driver setup
# =============================================================================

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$PROJECT_ROOT/dist"
APP_NAME="UniMount.app"
APP_PATH="$DIST_DIR/$APP_NAME"
VERSION="1.0.0"
IDENTIFIER="com.mosyans.unimount.pkg"
PKG_FINAL="$DIST_DIR/UniMount-${VERSION}.pkg"
SCRIPTS_DIR="$PROJECT_ROOT/scripts/pkg-scripts"

echo "================================================================="
echo "Memulai pembuatan Paket Installer macOS (PKG): UniMount-${VERSION}.pkg"
echo "================================================================="

# 1. Ensure latest self-contained UniMount.app is built
if [ ! -d "$APP_PATH" ]; then
    echo "[1/3] UniMount.app belum ada di dist/, menjalankan build-app.sh..."
    "$PROJECT_ROOT/scripts/build-app.sh"
else
    echo "[1/3] Menggunakan bundle terkini: $APP_PATH"
fi

# 2. Build component package using pkgbuild --root + --component-plist (BundleIsRelocatable=false)
echo "[2/3] Membangun paket installer dengan pkgbuild..."
rm -f "$PKG_FINAL"
PKG_ROOT="/tmp/unimount_pkg_root"
COMP_PLIST="/tmp/unimount_pkg_component.plist"
rm -rf "$PKG_ROOT" "$COMP_PLIST"
mkdir -p "$PKG_ROOT"
cp -a "$APP_PATH" "$PKG_ROOT/"

/usr/bin/pkgbuild --analyze --root "$PKG_ROOT" "$COMP_PLIST" >/dev/null 2>&1 || true
if [ -f "$COMP_PLIST" ]; then
    /usr/bin/python3 -c "import plistlib,sys; p=sys.argv[1]; d=plistlib.load(open(p,'rb')); [x.__setitem__('BundleIsRelocatable', False) for x in d]; plistlib.dump(d, open(p,'wb'))" "$COMP_PLIST" 2>/dev/null || true
    /usr/bin/pkgbuild \
        --root "$PKG_ROOT" \
        --component-plist "$COMP_PLIST" \
        --install-location "/Applications" \
        --scripts "$SCRIPTS_DIR" \
        --identifier "$IDENTIFIER" \
        --version "$VERSION" \
        "$PKG_FINAL"
else
    /usr/bin/pkgbuild \
        --component "$APP_PATH" \
        --install-location "/Applications" \
        --scripts "$SCRIPTS_DIR" \
        --identifier "$IDENTIFIER" \
        --version "$VERSION" \
        "$PKG_FINAL"
fi
rm -rf "$PKG_ROOT" "$COMP_PLIST"

echo "================================================================="
echo "SUKSES! File PKG siap didistribusikan:"
echo "$PKG_FINAL ($(ls -lh "$PKG_FINAL" | awk '{print $5}'))"
echo "================================================================="
