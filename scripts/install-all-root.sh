#!/bin/zsh
set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENDOR_DIR="$PROJECT_ROOT/vendor"
LOG_FILE="/var/log/unimountd.log"

log_msg() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [INSTALLER] $1" | tee -a "$LOG_FILE"
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Script ini harus dijalankan sebagai root (sudo)."
    exit 1
fi

touch "$LOG_FILE"
chmod 644 "$LOG_FILE"
log_msg "Memulai instalasi Bundled Drivers & Root LaunchDaemon untuk UniMount by Mosyans..."

# 1. Check FUSE backend: FUSE-T (Kext-less) or macFUSE (user-installed via Homebrew / official release)
if [ ! -d "/Library/Filesystems/macfuse.fs" ] && [ ! -d "/Library/Application Support/fuse-t" ]; then
    CONSOLE_USER=$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null || true)
    BREW_BIN=$(command -v brew || ([ -x /opt/homebrew/bin/brew ] && echo /opt/homebrew/bin/brew) || ([ -x /usr/local/bin/brew ] && echo /usr/local/bin/brew) || true)
    if [ -n "$BREW_BIN" ] && [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ]; then
        log_msg "Memasang FUSE-T (Kext-less NFSv4 FUSE) via Homebrew untuk user $CONSOLE_USER..."
        /usr/bin/su -l "$CONSOLE_USER" -c "$BREW_BIN install --cask macos-fuse-t/homebrew-cask/fuse-t" || true
    elif [ -f "$VENDOR_DIR/macfuse.dmg" ]; then
        log_msg "Memasang macFUSE lokal dari $VENDOR_DIR/macfuse.dmg..."
        MOUNT_OUT=$(/usr/bin/hdiutil attach "$VENDOR_DIR/macfuse.dmg" -nobrowse -readonly)
        VOL_PATH=$(echo "$MOUNT_OUT" | grep "/Volumes/" | sed 's/.*\(\/Volumes\/.*\)/\1/' | head -n 1)
        PKG_PATH=$(find "$VOL_PATH" -name "*macFUSE*.pkg" -maxdepth 3 | head -n 1)
        if [ -n "$PKG_PATH" ]; then
            /usr/sbin/installer -pkg "$PKG_PATH" -target /
            log_msg "macFUSE berhasil dipasang."
        fi
        /usr/bin/hdiutil detach "$VOL_PATH" -quiet || true
    else
        log_msg "INFO: Tidak ada FUSE-T/macFUSE terpasang. Jalankan 'brew install --cask macos-fuse-t/homebrew-cask/fuse-t' atau 'brew install --cask macfuse'."
    fi
fi

# Load macFUSE kernel extension immediately (SIP Kext Signing is already disabled)
if [ -x "/Library/Filesystems/macfuse.fs/Contents/Resources/load_macfuse" ]; then
    /Library/Filesystems/macfuse.fs/Contents/Resources/load_macfuse || true
fi

# 2. Install bundled Monterey x86_64 binaries into /usr/local
mkdir -p /usr/local/Cellar /usr/local/bin /usr/local/sbin /usr/local/lib /usr/local/opt

for pkg in ntfs-3g-mac e2fsprogs ext4fuse-mac ext2fuse-mac gettext; do
    if [ -d "$VENDOR_DIR/$pkg" ]; then
        rm -rf "/usr/local/Cellar/$pkg"
        cp -R "$VENDOR_DIR/$pkg" "/usr/local/Cellar/$pkg"
        VER_DIR=$(ls -1 "/usr/local/Cellar/$pkg" | head -n 1)
        ln -sfn "/usr/local/Cellar/$pkg/$VER_DIR" "/usr/local/opt/$pkg"
    fi
done

# Symlink binaries and libraries into /usr/local/{bin,sbin,lib}
for binfile in /usr/local/Cellar/*/*/bin/*(N); do
    ln -sfn "$binfile" "/usr/local/bin/$(basename "$binfile")"
done
for sbinfile in /usr/local/Cellar/*/*/sbin/*(N); do
    ln -sfn "$sbinfile" "/usr/local/sbin/$(basename "$sbinfile")"
done
for libfile in /usr/local/Cellar/*/*/lib/*.dylib(N); do
    ln -sfn "$libfile" "/usr/local/lib/$(basename "$libfile")"
done

# Copy custom native engines (fuse-ufs / fuse-ufs.probe) into /usr/local/bin
if [ -d "$VENDOR_DIR/bin" ]; then
    cp -f "$VENDOR_DIR/bin"/fuse-ufs* /usr/local/bin/ 2>/dev/null || true
    chmod 755 /usr/local/bin/fuse-ufs* 2>/dev/null || true
fi

log_msg "Binary ntfs-3g, ntfs-3g.probe, ntfsfix, e2fsck, blkid, dumpe2fs, ext4fuse, ext2fuse, fuse-ufs siap di /usr/local."

# 3. Copy config to /Library/Application Support/UniMount
mkdir -p "/Library/Application Support/UniMount"
if [ ! -f "/Library/Application Support/UniMount/config.json" ]; then
    cp "$PROJECT_ROOT/config/default-config.json" "/Library/Application Support/UniMount/config.json"
fi
chmod 666 "/Library/Application Support/UniMount/config.json"

# 4. Stop any user-mode daemon holding port 19845 before starting Root LaunchDaemon
USER_PIDS=$(/usr/sbin/lsof -t -iTCP:19845 -sTCP:LISTEN 2>/dev/null || true)
if [ -n "$USER_PIDS" ]; then
    kill -9 $USER_PIDS 2>/dev/null || true
    sleep 0.5
fi

# 5. Install & start Root LaunchDaemon (com.mosyans.unimountd)
PLIST_SRC="$PROJECT_ROOT/daemon/com.mosyans.unimountd.plist"
PLIST_DST="/Library/LaunchDaemons/com.mosyans.unimountd.plist"

/bin/launchctl bootout system "$PLIST_DST" 2>/dev/null || /bin/launchctl unload "$PLIST_DST" 2>/dev/null || true
cp "$PLIST_SRC" "$PLIST_DST"
chown root:wheel "$PLIST_DST"
chmod 644 "$PLIST_DST"

/bin/launchctl bootstrap system "$PLIST_DST" 2>/dev/null || /bin/launchctl load -w "$PLIST_DST"
log_msg "Root LaunchDaemon (com.mosyans.unimountd) telah aktif permanen!"

# Allow LaunchDaemon a moment to spawn and sync live_state.js
sleep 1
DAEMON_PID=$(/usr/bin/pgrep -f 'unimountd\.rb --daemon' | head -n 1 || true)
if [ -n "$DAEMON_PID" ]; then
    echo -e "$DAEMON_PID\nroot\n$(date +%s)" > /tmp/unimountd.pid
    chmod 666 /tmp/unimountd.pid || true
fi

/usr/bin/ruby "$PROJECT_ROOT/daemon/unimountd.rb" write-state >/dev/null 2>&1 || true

if [ -d "/Applications/UniMount.app/Contents/Resources/app/ui" ]; then
    cp -f "$PROJECT_ROOT/app/ui/live_state.js" "/Applications/UniMount.app/Contents/Resources/app/ui/live_state.js" 2>/dev/null || true
    chmod 666 "/Applications/UniMount.app/Contents/Resources/app/ui/live_state.js" 2>/dev/null || true
fi

exit 0
