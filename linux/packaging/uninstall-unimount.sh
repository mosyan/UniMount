#!/usr/bin/env bash
# UniMount Linux Clean Uninstaller
set -euo pipefail

PREFIX="/usr/local"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) shift; PREFIX="${1:-/usr/local}" ;;
  esac
  shift
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "ERROR: Please run uninstall-unimount.sh as root (sudo)." >&2
  exit 1
fi

echo "[UNINSTALL] Safely unmounting any UniMount-managed volumes..."
if command -v unimountd >/dev/null 2>&1; then
  unimountd unmount-all --shutdown >/dev/null 2>&1 || true
fi

echo "[UNINSTALL] Stopping and disabling unimountd daemon..."
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now unimountd.service 2>/dev/null || true
fi
if command -v rc-service >/dev/null 2>&1; then
  rc-service unimountd stop 2>/dev/null || true
  rc-update del unimountd default 2>/dev/null || true
fi
if [[ -L /var/service/unimountd ]]; then
  rm -f /var/service/unimountd
fi

rm -f "${PREFIX}/bin/unimount" "${PREFIX}/bin/unimountd" "${PREFIX}/bin/unimount-gui" "${PREFIX}/bin/unimount-setup"
rm -f /usr/bin/unimount /usr/bin/unimountd /usr/bin/unimount-gui /usr/bin/unimount-setup 2>/dev/null || true
rm -f /etc/systemd/system/unimountd.service /usr/lib/systemd/system/unimountd.service
rm -f /etc/init.d/unimountd
rm -rf /etc/sv/unimountd
rm -f /usr/share/polkit-1/actions/com.mosyans.unimount.policy
rm -f /usr/share/applications/com.mosyans.UniMount.desktop
rm -f /usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
rm -f /usr/share/mime/packages/unimount-images.xml
rm -f /etc/udev/rules.d/99-unimount.rules
rm -f /usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
rm -f /usr/share/bash-completion/completions/unimount /usr/share/zsh/site-functions/_unimount /usr/share/fish/vendor_completions.d/unimount.fish
rm -rf /usr/share/unimount /run/unimount

if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true

echo "[UNINSTALL] SUKSES: UniMount has been removed (config preserved in /var/lib/unimount)."
