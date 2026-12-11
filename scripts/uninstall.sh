#!/bin/zsh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DAEMON_RB="$PROJECT_ROOT/daemon/unimountd.rb"
if [ ! -f "$DAEMON_RB" ] && [ -f "/Applications/UniMount.app/Contents/Resources/daemon/unimountd.rb" ]; then
    DAEMON_RB="/Applications/UniMount.app/Contents/Resources/daemon/unimountd.rb"
fi
echo "Menjalankan safe unmount untuk semua partisi..."
[ -f "$DAEMON_RB" ] && /usr/bin/ruby "$DAEMON_RB" unmount-all --shutdown || true

if [ "$(id -u)" -eq 0 ]; then
    /bin/launchctl bootout system /Library/LaunchDaemons/com.mosyans.unimountd.plist 2>/dev/null || true
    rm -f /Library/LaunchDaemons/com.mosyans.unimountd.plist
fi

echo "LaunchDaemon com.mosyans.unimountd berhasil dilepas."
