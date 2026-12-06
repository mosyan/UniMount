#!/bin/sh
# UniMount Linux Clean Uninstaller (Strict POSIX sh)
set -eu

PREFIX="/usr/local"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --prefix requires a directory argument." >&2
        exit 2
      fi
      shift
      PREFIX="$1"
      ;;
  esac
  shift
done

if [ "$(id -u)" -ne 0 ]; then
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
elif [ -x /etc/init.d/unimountd ]; then
  /etc/init.d/unimountd stop 2>/dev/null || true
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f unimountd remove 2>/dev/null || true
  command -v chkconfig >/dev/null 2>&1 && chkconfig --del unimountd 2>/dev/null || true
fi
if [ -L /var/service/unimountd ]; then
  rm -f /var/service/unimountd
fi

rm -f "${PREFIX}/bin/unimount" "${PREFIX}/bin/unimountd" "${PREFIX}/bin/unimount-webui" "${PREFIX}/bin/unimount-gui" "${PREFIX}/bin/unimount-setup"
rm -f /usr/bin/unimount /usr/bin/unimountd /usr/bin/unimount-webui /usr/bin/unimount-gui /usr/bin/unimount-setup 2>/dev/null || true
rm -f /etc/systemd/system/unimountd.service /usr/lib/systemd/system/unimountd.service
rm -f /etc/init.d/unimountd
rm -rf /etc/sv/unimountd
rm -f /usr/share/polkit-1/actions/com.mosyans.unimount.policy
rm -f /usr/share/applications/com.mosyans.UniMount.desktop
rm -f /usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
rm -f /usr/share/mime/packages/unimount-images.xml
rm -f /usr/lib/udev/rules.d/99-unimount.rules /etc/udev/rules.d/99-unimount.rules
rm -f /usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png /usr/share/icons/hicolor/32x32/apps/com.mosyans.UniMount.png
rm -f /usr/share/bash-completion/completions/unimount /usr/share/zsh/site-functions/_unimount /usr/share/fish/vendor_completions.d/unimount.fish
rm -rf /usr/share/unimount /run/unimount

if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi
if command -v udevadm >/dev/null 2>&1; then udevadm control --reload-rules >/dev/null 2>&1 || true; fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
command -v update-mime-database >/dev/null 2>&1 && update-mime-database /usr/share/mime >/dev/null 2>&1 || true

echo "[UNINSTALL] SUKSES: UniMount has been removed (config preserved in /var/lib/unimount)."
