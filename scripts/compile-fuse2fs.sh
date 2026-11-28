#!/bin/zsh
set -e

PROJECT_ROOT="/Users/mosyans/Sites/UniMount"
VENDOR_FUSE2FS="$PROJECT_ROOT/vendor/e2fsprogs/1.47.0/sbin/fuse2fs"
LOG_FILE="/var/log/unimountd.log"

if [ -x "$VENDOR_FUSE2FS" ]; then
    cp "$VENDOR_FUSE2FS" /usr/local/sbin/fuse2fs
    chmod 755 /usr/local/sbin/fuse2fs
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [COMPILER] SUKSES! /usr/local/sbin/fuse2fs (EXT4 Read-Write) berhasil dipasang." | tee -a "$LOG_FILE"
fi

# Trigger launchd KeepAlive respawn of unimountd in background after 0.5s so it loads latest unimountd.rb
(sleep 0.5 && pkill -9 -f "unimountd.rb --daemon") >/dev/null 2>&1 &
exit 0
