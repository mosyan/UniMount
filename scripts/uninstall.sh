#!/bin/zsh
set -e

echo "Menjalankan safe unmount untuk semua partisi..."
/usr/bin/ruby /Users/mosyans/Sites/UniMount/daemon/unimountd.rb unmount-all --shutdown || true

if [ "$(id -u)" -eq 0 ]; then
    /bin/launchctl bootout system /Library/LaunchDaemons/com.mosyans.unimountd.plist 2>/dev/null || true
    rm -f /Library/LaunchDaemons/com.mosyans.unimountd.plist
fi

echo "LaunchDaemon com.mosyans.unimountd berhasil dilepas."
