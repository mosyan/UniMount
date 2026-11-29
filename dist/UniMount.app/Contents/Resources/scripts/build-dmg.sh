#!/bin/zsh
set -e

# =============================================================================
# UniMount by Mosyans — Distribution DMG Builder (`build-dmg.sh`)
# Creates a compressed, drag-and-drop .dmg image with bundled drivers & /Applications symlink
# =============================================================================

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$PROJECT_ROOT/dist"
APP_NAME="UniMount.app"
APP_PATH="$DIST_DIR/$APP_NAME"
VERSION="1.0.0"
DMG_NAME="UniMount-${VERSION}.dmg"
DMG_FINAL="$DIST_DIR/$DMG_NAME"
DMG_STAGING="/tmp/unimount_dmg_staging_$$"

echo "================================================================="
echo "Memulai pembuatan Distribusi Disk Image (DMG): $DMG_NAME"
echo "================================================================="

# 1. Ensure latest self-contained UniMount.app is built
if [ ! -d "$APP_PATH" ]; then
    echo "[1/4] UniMount.app belum ada di dist/, menjalankan build-app.sh..."
    "$PROJECT_ROOT/scripts/build-app.sh"
else
    echo "[1/4] Menggunakan bundle terkini: $APP_PATH"
fi

# 2. Prepare DMG Staging Folder
echo "[2/4] Menyiapkan struktur staging folder DMG..."
rm -rf "$DMG_STAGING"
mkdir -p "$DMG_STAGING"

# Copy UniMount.app to staging
cp -R "$APP_PATH" "$DMG_STAGING/"

# Create /Applications symlink for drag-and-drop installation
ln -s /Applications "$DMG_STAGING/Applications"

# 3. Create compressed DMG image using native hdiutil
echo "[3/4] Mengompresi paket DMG menggunakan hdiutil (format UDZO)..."
rm -f "$DMG_FINAL"
/usr/bin/hdiutil create \
    -volname "UniMount ${VERSION}" \
    -srcfolder "$DMG_STAGING" \
    -ov \
    -format UDZO \
    "$DMG_FINAL"

# 4. Clean up staging
rm -rf "$DMG_STAGING"

echo "================================================================="
echo "SUKSES! File DMG siap didistribusikan:"
echo "$DMG_FINAL ($(ls -lh "$DMG_FINAL" | awk '{print $5}'))"
echo "================================================================="
