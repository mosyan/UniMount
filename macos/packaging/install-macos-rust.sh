#!/bin/sh
# Privileged Root Installer for UniMount macOS Native Edition (Rust Universal2)
# Safe on Apple Silicon (arm64), Intel Mac (x86_64 / OCLP), and AMD Hackintosh (Big Sur 11 -> macOS 27).

set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: install-macos-rust.sh must be run as root (use sudo)." >&2
  exit 1
fi

APP_DIR="/Applications/UniMount.app"
SUPPORT_DIR="/Library/Application Support/UniMount"
PLIST_DST="/Library/LaunchDaemons/com.mosyans.unimountd.plist"

mkdir -p "${SUPPORT_DIR}/bin" "${SUPPORT_DIR}/helpers" "${SUPPORT_DIR}/scripts" "${SUPPORT_DIR}/vol_icons" "/var/run/unimount"
chmod 0755 "${SUPPORT_DIR}" "${SUPPORT_DIR}/bin" "${SUPPORT_DIR}/helpers" "${SUPPORT_DIR}/scripts" "/var/run/unimount"

# Locate staged binaries from .app bundle, extracted CLI tarball, Homebrew pkgshare, or source checkout
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SBIN_SRC=""
if [ -d "${APP_DIR}/Contents/Resources/bin" ]; then
  BIN_SRC="${APP_DIR}/Contents/Resources/bin"
  HELPER_SRC="${APP_DIR}/Contents/Helpers"
  PLIST_SRC="${APP_DIR}/Contents/Resources/system/com.mosyans.unimountd.plist"
  ICON_SRC="${APP_DIR}/Contents/Resources/vol_icons"
elif [ -d "${SCRIPT_DIR}/bin" ] && [ -f "${SCRIPT_DIR}/bin/unimountd" ]; then
  # Extracted unimount-cli-<ver>-macos-*.tar.gz layout
  BIN_SRC="${SCRIPT_DIR}/bin"
  HELPER_SRC="${SCRIPT_DIR}/helpers"
  PLIST_SRC="${SCRIPT_DIR}/system/com.mosyans.unimountd.plist"
  ICON_SRC="${SCRIPT_DIR}/vol_icons"
elif [ -f "${SCRIPT_DIR}/com.mosyans.unimountd.plist" ] && [ -f "${SCRIPT_DIR}/../../sbin/unimountd" ]; then
  # Homebrew pkgshare layout (#{HOMEBREW_PREFIX}/share/unimount-rust)
  BIN_SRC="${SCRIPT_DIR}/../../bin"
  SBIN_SRC="${SCRIPT_DIR}/../../sbin"
  HELPER_SRC="${SCRIPT_DIR}/helpers"
  PLIST_SRC="${SCRIPT_DIR}/com.mosyans.unimountd.plist"
  ICON_SRC="${SCRIPT_DIR}/vol_icons"
else
  # Source repository checkout layout
  BIN_SRC="${SCRIPT_DIR}/../../target/universal"
  HELPER_SRC="${SCRIPT_DIR}/../../target/helpers"
  PLIST_SRC="${SCRIPT_DIR}/../system/com.mosyans.unimountd.plist"
  ICON_SRC="${SCRIPT_DIR}/../../app/resources/vol_icons"
fi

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

if [ -d "${ICON_SRC}" ]; then
  cp -f "${ICON_SRC}"/*.icns "${SUPPORT_DIR}/vol_icons/" 2>/dev/null || true
fi

# Install CLI symlink to architecture-appropriate prefix
ARCH="$(uname -m)"
if [ "$ARCH" = "arm64" ] && [ -d "/opt/homebrew/bin" ]; then
  ln -sf "${SUPPORT_DIR}/bin/unimount" /opt/homebrew/bin/unimount
fi
mkdir -p /usr/local/bin
ln -sf "${SUPPORT_DIR}/bin/unimount" /usr/local/bin/unimount

# Generate shell completions
if [ -x "${SUPPORT_DIR}/bin/unimount" ]; then
  mkdir -p /usr/local/share/zsh/site-functions
  "${SUPPORT_DIR}/bin/unimount" completions zsh > /usr/local/share/zsh/site-functions/_unimount 2>/dev/null || true
fi

# Install and bootstrap root LaunchDaemon
if [ -f "${PLIST_SRC}" ]; then
  install -m 0644 -o root -g wheel "${PLIST_SRC}" "${PLIST_DST}"
  launchctl bootout system/com.mosyans.unimountd 2>/dev/null || true
  launchctl bootstrap system "${PLIST_DST}" 2>/dev/null || launchctl load -w "${PLIST_DST}"
fi

echo "[UniMount] macOS Rust Universal2 daemon & CLI installed successfully."

