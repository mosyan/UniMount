#!/bin/zsh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENDOR_FUSE2FS="$PROJECT_ROOT/vendor/e2fsprogs/1.47.0/sbin/fuse2fs"
LOG_FILE="/var/log/unimountd.log"

if [ -x "$VENDOR_FUSE2FS" ]; then
    cp "$VENDOR_FUSE2FS" /usr/local/sbin/fuse2fs
    chmod 755 /usr/local/sbin/fuse2fs
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [COMPILER] SUKSES! /usr/local/sbin/fuse2fs (EXT4 Read-Write) berhasil dipasang." | tee -a "$LOG_FILE"
fi

exit 0
