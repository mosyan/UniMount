#!/bin/zsh
set -e

PROJECT_ROOT="/Users/mosyans/Sites/UniMount"
APP_NAME="UniMount.app"
DIST_APP="$PROJECT_ROOT/dist/$APP_NAME"
APPLICATIONS_APP="/Applications/$APP_NAME"

mkdir -p "$PROJECT_ROOT/dist"
rm -rf "$DIST_APP"

mkdir -p "$DIST_APP/Contents/MacOS"
mkdir -p "$DIST_APP/Contents/Resources"

# Bundle internal resources into Contents/Resources for standalone execution
echo "Mengemas resources (app, bin, daemon, config, scripts, vendor)..."
mkdir -p "$DIST_APP/Contents/Resources"
cp -R "$PROJECT_ROOT/app" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/bin" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/config" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/daemon" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/scripts" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/vendor" "$DIST_APP/Contents/Resources/"
rm -f "$DIST_APP/Contents/Resources/vendor/macfuse.dmg"
echo "window.__UNIMOUNT_LIVE_STATE__ = {};" > "$DIST_APP/Contents/Resources/app/ui/live_state.js"

# Copy AppIcon ICNS variants (default light + dark mode variant)
if [ -d "$PROJECT_ROOT/app/resources" ]; then
    cp "$PROJECT_ROOT/app/resources"/AppIcon*.icns "$DIST_APP/Contents/Resources/" 2>/dev/null || true
fi

# Compile Native Mach-O Cocoa Launcher as Universal Binary (Apple Silicon arm64 + Intel x86_64, macOS 11.0+)
echo "Mengompilasi Native Mach-O Cocoa Launcher (Universal arm64 + x86_64, macOS 11.0+)..."
clang -arch arm64 -arch x86_64 -framework Cocoa -framework WebKit -framework OSAKit -mmacosx-version-min=11.0 -O2 \
    "$PROJECT_ROOT/app/native/main.m" \
    -o "$DIST_APP/Contents/MacOS/UniMount"
chmod +x "$DIST_APP/Contents/MacOS/UniMount"

# Create Info.plist with explicit bundle naming & identifier
cat << 'PLIST_EOF' > "$DIST_APP/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>UniMount by Mosyans</string>
    <key>CFBundleExecutable</key>
    <string>UniMount</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIconName</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.mosyans.unimount</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>UniMount</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>100</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>LSArchitecturePriority</key>
    <array>
        <string>arm64</string>
        <string>x86_64</string>
    </array>
    <key>NSAppleEventsUsageDescription</key>
    <string>UniMount uses macOS automation to open Finder volumes and elevate disk management tasks.</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeName</key>
            <string>Disk Image or Archive</string>
            <key>CFBundleTypeRole</key>
            <string>Viewer</string>
            <key>LSHandlerRank</key>
            <string>Alternate</string>
            <key>CFBundleTypeExtensions</key>
            <array>
                <string>dmg</string><string>iso</string><string>cdr</string><string>sparseimage</string>
                <string>img</string><string>raw</string><string>dd</string>
                <string>qcow2</string><string>vmdk</string><string>vdi</string><string>vhd</string><string>vhdx</string>
                <string>zip</string><string>tar</string><string>gz</string><string>xz</string><string>zst</string><string>7z</string><string>rar</string>
                <string>squashfs</string><string>appimage</string><string>erofs</string><string>wim</string><string>esd</string>
                <string>bin</string><string>cue</string><string>nrg</string><string>mdf</string><string>ccd</string><string>chd</string>
                <string>e01</string><string>ex01</string><string>aff</string><string>ova</string><string>ipsw</string><string>hc</string><string>tc</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
PLIST_EOF

# Create PkgInfo (Essential for macOS LaunchServices to recognize standard GUI bundle)
echo -n "APPL????" > "$DIST_APP/Contents/PkgInfo"

# Strip any quarantine flags & apply Ad-Hoc Code Signature (REQUIRED on Apple Silicon M1-M4 / macOS 15-26)
xattr -cr "$DIST_APP" 2>/dev/null || true
codesign --force --deep --sign - "$DIST_APP"

# Copy to /Applications if writable or if /Applications/UniMount.app is writable
if [ -w "/Applications" ]; then
    rm -rf "$APPLICATIONS_APP"
    cp -R "$DIST_APP" "$APPLICATIONS_APP"
    touch "$APPLICATIONS_APP"
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APPLICATIONS_APP" 2>/dev/null || true
    echo "[OK] UniMount.app berhasil dipasang di $APPLICATIONS_APP"
elif [ -w "$APPLICATIONS_APP" ]; then
    rm -rf "$APPLICATIONS_APP"/*
    cp -R "$DIST_APP"/* "$APPLICATIONS_APP"/
    touch "$APPLICATIONS_APP"
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APPLICATIONS_APP" 2>/dev/null || true
    echo "[OK] UniMount.app berhasil diperbarui di $APPLICATIONS_APP"
else
    echo "[OK] UniMount.app berhasil dibuat di $DIST_APP"
fi
