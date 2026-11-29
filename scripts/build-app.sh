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

# Copy AppIcon ICNS variants (default light + dark mode variant)
if [ -d "$PROJECT_ROOT/app/resources" ]; then
    cp "$PROJECT_ROOT/app/resources"/AppIcon*.icns "$DIST_APP/Contents/Resources/" 2>/dev/null || true
fi

# Create executable launcher inside UniMount.app
cat << 'EOF' > "$DIST_APP/Contents/MacOS/UniMount"
#!/bin/zsh
exec /usr/bin/osascript -l JavaScript /Users/mosyans/Sites/UniMount/app/UniMountLauncher.jxa.js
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

    # Stamp custom icon attribute via Cocoa NSWorkspace
    if [ -f "$PROJECT_ROOT/app/resources/AppIcon.icns" ]; then
        /usr/bin/osascript -l JavaScript -e '
            ObjC.import("Cocoa");
            const ws = $.NSWorkspace.sharedWorkspace;
            const img = $.NSImage.alloc.initWithContentsOfFile("'"$PROJECT_ROOT/app/resources/AppIcon.icns"'");
            if (img) ws.setIconForFileOptions(img, "/Applications/'"$APP_NAME"'", 0);
        ' 2>/dev/null || true
    fi
    echo "[OK] UniMount.app berhasil dipasang di $APPLICATIONS_APP"
else
    echo "[OK] UniMount.app berhasil dibuat di $DIST_APP"
fi
