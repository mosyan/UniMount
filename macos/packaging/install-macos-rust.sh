#!/bin/sh
# Privileged Root Installer for UniMount macOS Native Edition (Rust Universal2)
# Safe on Apple Silicon (arm64), Intel Mac (x86_64 / OCLP), and AMD Hackintosh (Big Sur 11 -> macOS 27).
# Cleanly upgrades from Legacy Ruby v1.0 without port 19845 conflicts or stale LaunchDaemon races.

set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: install-macos-rust.sh must be run as root (use sudo)." >&2
  exit 1
fi

APP_DIR="/Applications/UniMount.app"
SUPPORT_DIR="/Library/Application Support/UniMount"
PLIST_DST="/Library/LaunchDaemons/com.mosyans.unimountd.plist"

mkdir -p "${SUPPORT_DIR}/bin" "${SUPPORT_DIR}/helpers" "${SUPPORT_DIR}/scripts" "${SUPPORT_DIR}/vol_icons" "${SUPPORT_DIR}/vendor" "/var/run/unimount"
chmod 0755 "${SUPPORT_DIR}" "${SUPPORT_DIR}/bin" "${SUPPORT_DIR}/helpers" "${SUPPORT_DIR}/scripts" "${SUPPORT_DIR}/vol_icons" "${SUPPORT_DIR}/vendor" "/var/run/unimount"

# Locate staged Rust v2 binaries from:
# (1) Installed Rust v2 UniMount.app (explicitly checks for `unimountd` so legacy Ruby app never hijacks!)
# (2) Extracted `unimount-cli-<ver>-macos-*.tar.gz` tarball
# (3) Homebrew `pkgshare` layout
# (4) Local source repository checkout (`macos/packaging/install-macos-rust.sh`)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SBIN_SRC=""
SCRIPTS_SRC=""
VENDOR_SRC=""

if [ -f "${APP_DIR}/Contents/Resources/bin/unimountd" ]; then
  BIN_SRC="${APP_DIR}/Contents/Resources/bin"
  HELPER_SRC="${APP_DIR}/Contents/Helpers"
  PLIST_SRC="${APP_DIR}/Contents/Resources/system/com.mosyans.unimountd.plist"
  ICON_SRC="${APP_DIR}/Contents/Resources/vol_icons"
  SCRIPTS_SRC="${APP_DIR}/Contents/Resources/scripts"
  VENDOR_SRC="${APP_DIR}/Contents/Resources/vendor"
elif [ -d "${SCRIPT_DIR}/bin" ] && [ -f "${SCRIPT_DIR}/bin/unimountd" ]; then
  BIN_SRC="${SCRIPT_DIR}/bin"
  HELPER_SRC="${SCRIPT_DIR}/helpers"
  PLIST_SRC="${SCRIPT_DIR}/system/com.mosyans.unimountd.plist"
  ICON_SRC="${SCRIPT_DIR}/vol_icons"
  SCRIPTS_SRC="${SCRIPT_DIR}"
  VENDOR_SRC="${SCRIPT_DIR}/vendor"
elif [ -f "${SCRIPT_DIR}/com.mosyans.unimountd.plist" ] && [ -f "${SCRIPT_DIR}/../../sbin/unimountd" ]; then
  BIN_SRC="${SCRIPT_DIR}/../../bin"
  SBIN_SRC="${SCRIPT_DIR}/../../sbin"
  HELPER_SRC="${SCRIPT_DIR}/helpers"
  PLIST_SRC="${SCRIPT_DIR}/com.mosyans.unimountd.plist"
  ICON_SRC="${SCRIPT_DIR}/vol_icons"
  SCRIPTS_SRC="${SCRIPT_DIR}"
  VENDOR_SRC="${SCRIPT_DIR}/vendor"
else
  # Source repo checkout: SCRIPT_DIR = <repo>/macos/packaging
  BIN_SRC="${SCRIPT_DIR}/../target/universal"
  if [ ! -f "${BIN_SRC}/unimountd" ] && [ -f "${SCRIPT_DIR}/../target/release/unimountd" ]; then
    BIN_SRC="${SCRIPT_DIR}/../target/release"
  fi
  HELPER_SRC="${SCRIPT_DIR}/../target/helpers"
  PLIST_SRC="${SCRIPT_DIR}/../system/com.mosyans.unimountd.plist"
  ICON_SRC="${SCRIPT_DIR}/../../app/resources/vol_icons"
  SCRIPTS_SRC="${SCRIPT_DIR}/../../scripts"
  VENDOR_SRC="${SCRIPT_DIR}/../../vendor"
fi

# 1. Gracefully stop ANY previous LaunchDaemon (Legacy Ruby v1.0 or older Rust v2) BEFORE overwriting plist
launchctl bootout system "${PLIST_DST}" 2>/dev/null || true
launchctl bootout system/com.mosyans.unimountd 2>/dev/null || true
launchctl unload -w "${PLIST_DST}" 2>/dev/null || true
pkill -f "unimountd\.rb" 2>/dev/null || true
rm -f /tmp/unimountd.pid /tmp/unimount_live_state.js 2>/dev/null || true

# Wait up to 5 seconds for TCP 127.0.0.1:19845 to become free (avoids EADDRINUSE crash loop)
WAIT_I=0
while [ "$WAIT_I" -lt 20 ]; do
  if ! lsof -iTCP:19845 -sTCP:LISTEN >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
  WAIT_I=$((WAIT_I + 1))
done

# 2. Install Rust v2 binaries & helpers with strict root:wheel ownership
if [ -f "${BIN_SRC}/unimount" ]; then
  install -m 0755 -o root -g wheel "${BIN_SRC}/unimount" "${SUPPORT_DIR}/bin/unimount"
fi
if [ -n "${SBIN_SRC}" ] && [ -f "${SBIN_SRC}/unimountd" ]; then
  install -m 0755 -o root -g wheel "${SBIN_SRC}/unimountd" "${SUPPORT_DIR}/bin/unimountd"
elif [ -f "${BIN_SRC}/unimountd" ]; then
  install -m 0755 -o root -g wheel "${BIN_SRC}/unimountd" "${SUPPORT_DIR}/bin/unimountd"
fi

for h in unimount-da-guard unimount-vm-helper; do
  if [ -f "${HELPER_SRC}/${h}" ]; then
    install -m 0755 -o root -g wheel "${HELPER_SRC}/${h}" "${SUPPORT_DIR}/helpers/${h}"
  fi
done

# 3. Install trusted root-owned setup scripts (required by `is_trusted_root_script` on DMG installs)
install -m 0755 -o root -g wheel "$0" "${SUPPORT_DIR}/scripts/install-macos-rust.sh"
if [ -n "${SCRIPTS_SRC}" ] && [ -d "${SCRIPTS_SRC}" ]; then
  for sc in compile-fuse2fs.sh install-openzfs.sh; do
    if [ -f "${SCRIPTS_SRC}/${sc}" ]; then
      install -m 0755 -o root -g wheel "${SCRIPTS_SRC}/${sc}" "${SUPPORT_DIR}/scripts/${sc}"
    fi
  done
fi

# 4. Install volume icons & bundled filesystem drivers (`ntfs-3g`, `fuse2fs`, `fuse-ufs`, `e2fsprogs`)
if [ -d "${ICON_SRC}" ]; then
  cp -f "${ICON_SRC}"/*.icns "${SUPPORT_DIR}/vol_icons/" 2>/dev/null || true
fi
if [ -n "${VENDOR_SRC}" ] && [ -d "${VENDOR_SRC}" ]; then
  cp -R "${VENDOR_SRC}/." "${SUPPORT_DIR}/vendor/" 2>/dev/null || true
  chown -R root:wheel "${SUPPORT_DIR}/vendor" 2>/dev/null || true
  chmod -R a+rX "${SUPPORT_DIR}/vendor" 2>/dev/null || true
fi

# 5. Install CLI symlinks to architecture-appropriate prefixes
ARCH="$(uname -m)"
if [ "$ARCH" = "arm64" ] && [ -d "/opt/homebrew/bin" ]; then
  ln -sf "${SUPPORT_DIR}/bin/unimount" /opt/homebrew/bin/unimount
fi
mkdir -p /usr/local/bin
ln -sf "${SUPPORT_DIR}/bin/unimount" /usr/local/bin/unimount

# 6. Generate shell completions (Zsh, Bash, Fish) for Intel & Apple Silicon prefixes
if [ -x "${SUPPORT_DIR}/bin/unimount" ]; then
  mkdir -p /usr/local/share/zsh/site-functions /usr/local/etc/bash_completion.d
  "${SUPPORT_DIR}/bin/unimount" completions zsh > /usr/local/share/zsh/site-functions/_unimount 2>/dev/null || true
  "${SUPPORT_DIR}/bin/unimount" completions bash > /usr/local/etc/bash_completion.d/unimount 2>/dev/null || true
  if [ "$ARCH" = "arm64" ] && [ -d "/opt/homebrew/share/zsh/site-functions" ]; then
    "${SUPPORT_DIR}/bin/unimount" completions zsh > /opt/homebrew/share/zsh/site-functions/_unimount 2>/dev/null || true
  fi
fi

# 7. Install and bootstrap root LaunchDaemon
if [ -f "${PLIST_SRC}" ]; then
  install -m 0644 -o root -g wheel "${PLIST_SRC}" "${PLIST_DST}"
  launchctl bootstrap system "${PLIST_DST}" 2>/dev/null || launchctl load -w "${PLIST_DST}"
fi

echo "[UniMount] macOS Rust Universal2 daemon, drivers & CLI installed successfully."
