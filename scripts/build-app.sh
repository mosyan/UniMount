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
echo "Mengemas resources (app, daemon, config, scripts, vendor)..."
mkdir -p "$DIST_APP/Contents/Resources"
cp -R "$PROJECT_ROOT/app" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/config" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/daemon" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/scripts" "$DIST_APP/Contents/Resources/"
cp -R "$PROJECT_ROOT/vendor" "$DIST_APP/Contents/Resources/"

# Copy AppIcon ICNS variants (default light + dark mode variant)
if [ -d "$PROJECT_ROOT/app/resources" ]; then
    cp "$PROJECT_ROOT/app/resources"/AppIcon*.icns "$DIST_APP/Contents/Resources/" 2>/dev/null || true
fi

# Create smart executable launcher inside UniMount.app
cat << 'EOF' > "$DIST_APP/Contents/MacOS/UniMount"
#!/bin/zsh
DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$DIR/Resources/app/UniMountLauncher.jxa.js" ]; then
    exec /usr/bin/osascript -l JavaScript "$DIR/Resources/app/UniMountLauncher.jxa.js"
elif [ -f "/Users/mosyans/Sites/UniMount/app/UniMountLauncher.jxa.js" ]; then
    exec /usr/bin/osascript -l JavaScript "/Users/mosyans/Sites/UniMount/app/UniMountLauncher.jxa.js"
else
    exec /usr/bin/osascript -l JavaScript "/Applications/UniMount.app/Contents/Resources/app/UniMountLauncher.jxa.js"
fi
EOF
chmod +x "$DIST_APP/Contents/MacOS/UniMount"

# Create Info.plist
cat << 'EOF' > "$DIST_APP/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>id</string>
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
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
</dict>
</plist>
EOF

# Create PkgInfo (Essential for macOS LaunchServices to recognize standard GUI bundle)
echo -n "APPL????" > "$DIST_APP/Contents/PkgInfo"

# Copy to /Applications if writable
if [ -w "/Applications" ]; then
    rm -rf "$APPLICATIONS_APP"
    cp -R "$DIST_APP" "$APPLICATIONS_APP"
    touch "$APPLICATIONS_APP"
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APPLICATIONS_APP" 2>/dev/null || true
    echo "[OK] UniMount.app berhasil dipasang di $APPLICATIONS_APP"
else
    echo "[OK] UniMount.app berhasil dibuat di $DIST_APP"
fi
