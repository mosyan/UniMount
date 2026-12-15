#!/bin/sh
# UniMount Linux Universal Smart Installer (.sh — Strict POSIX sh)
# Works across Modern 64-bit (Tauri v2 GUI) AND Legacy Kernel 3.10/4.x+ / 32-bit (Embedded Web UI + Static musl).
# Usage:
#   ./install-unimount.sh [--gui | --cli | --headless] [--prefix /usr/local] [--optional] [--no-daemon] [--uninstall]
set -eu

VERSION="${UNIMOUNT_VERSION:-2.1.0}"
PREFIX="/usr/local"
MODE="auto"
INCLUDE_OPTIONAL=0
ENABLE_DAEMON=1
INSTALL_CLI=1
INSTALL_DESKTOP=1
DO_UNINSTALL=0
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --gui) MODE="gui" ;;
    --cli|--headless) MODE="cli" ;;
    --prefix)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --prefix requires a directory argument." >&2
        exit 2
      fi
      shift
      PREFIX="$1"
      ;;
    --optional) INCLUDE_OPTIONAL=1 ;;
    --no-daemon) ENABLE_DAEMON=0 ;;
    --no-cli) INSTALL_CLI=0 ;;
    --no-desktop) INSTALL_DESKTOP=0 ;;
    --uninstall) DO_UNINSTALL=1 ;;
    -h|--help)
      echo "UniMount Linux Installer v${VERSION}"
      echo "Usage: $0 [--gui | --cli] [--prefix DIR] [--optional] [--no-daemon] [--uninstall]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
  shift
done

# SECURITY: Validate PREFIX strictly (prevents su/sed command injection & protected path clobbering)
validate_prefix() {
  p="$1"
  case "$p" in
    ""|*[!A-Za-z0-9/_.-]*|*".."*|/*[!A-Za-z0-9/_.-]*)
      echo "ERROR: Invalid --prefix '${p}'. Only absolute paths with [A-Za-z0-9/_.-] and no '..' are allowed." >&2
      exit 2
      ;;
    /*) ;;
    *)
      echo "ERROR: --prefix must be an absolute path starting with '/'." >&2
      exit 2
      ;;
  esac
  case "$p" in
    /|/etc|/etc/*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*|/boot|/boot/*|/root|/root/*|/run|/run/*|/bin|/sbin|/lib|/lib64)
      echo "ERROR: Refused unsafe --prefix '${p}'." >&2
      exit 2
      ;;
  esac
}
PREFIX="$(printf '%s' "$PREFIX" | sed 's|/*$||')"
[ -n "$PREFIX" ] || PREFIX="/usr/local"
validate_prefix "$PREFIX"

can_run_native_gui() {
  bin="$1"
  [ -x "$bin" ] || return 1
  if command -v ldd >/dev/null 2>&1; then
    if ldd "$bin" 2>&1 | grep -q "not found"; then
      return 1
    fi
  fi
  return 0
}

if [ "$DO_UNINSTALL" -eq 1 ]; then
  if [ -f "${SCRIPT_DIR}/uninstall-unimount.sh" ]; then
    exec sh "${SCRIPT_DIR}/uninstall-unimount.sh" --prefix "$PREFIX"
  fi
  if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      exec sudo sh "$0" --uninstall --prefix "$PREFIX"
    elif command -v pkexec >/dev/null 2>&1; then
      exec pkexec sh "$0" --uninstall --prefix "$PREFIX"
    else
      echo "ERROR: Root privileges required to uninstall. Run as root or with sudo." >&2
      exit 1
    fi
  fi
  command -v systemctl >/dev/null 2>&1 && systemctl disable --now unimountd.service 2>/dev/null || true
  command -v rc-service >/dev/null 2>&1 && rc-service unimountd stop 2>/dev/null || true
  [ -x /etc/init.d/unimountd ] && /etc/init.d/unimountd stop 2>/dev/null || true
  rm -f "${PREFIX}/bin/unimount" "${PREFIX}/bin/unimountd" "${PREFIX}/bin/unimount-webui" "${PREFIX}/bin/unimount-gui" "${PREFIX}/bin/unimount-setup"
  rm -f /etc/systemd/system/unimountd.service /etc/init.d/unimountd /usr/share/polkit-1/actions/com.mosyans.unimount.policy
  rm -f /usr/share/applications/com.mosyans.UniMount.desktop /usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
  rm -f /usr/lib/udev/rules.d/99-unimount.rules /etc/udev/rules.d/99-unimount.rules
  rm -rf /etc/sv/unimountd /var/service/unimountd /usr/share/unimount
  echo "UniMount cleanly uninstalled."
  exit 0
fi

# Launch modern 4-step GUI Wizard ONLY if native GTK/WebKit2GTK libs are present on host!
if [ "$MODE" = "gui" ] || { [ "$MODE" = "auto" ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && [ "$(id -u)" -ne 0 ]; }; then
  if can_run_native_gui "${SCRIPT_DIR}/bin/unimount-setup"; then
    exec "${SCRIPT_DIR}/bin/unimount-setup"
  elif [ "$MODE" = "gui" ]; then
    echo "[INFO] Native WebKit2GTK runtime unavailable on this host; falling back to CLI installer + Embedded Web UI."
  fi
fi

# Elevate cleanly for CLI installation
if [ "$(id -u)" -ne 0 ]; then
  set -- --cli --prefix "$PREFIX"
  [ "$INCLUDE_OPTIONAL" -eq 1 ] && set -- "$@" --optional
  [ "$ENABLE_DAEMON" -eq 0 ] && set -- "$@" --no-daemon
  [ "$INSTALL_CLI" -eq 0 ] && set -- "$@" --no-cli
  [ "$INSTALL_DESKTOP" -eq 0 ] && set -- "$@" --no-desktop
  if command -v sudo >/dev/null 2>&1; then
    exec sudo sh "$0" "$@"
  elif command -v pkexec >/dev/null 2>&1; then
    exec pkexec sh "$0" "$@"
  elif command -v su >/dev/null 2>&1; then
    exec su root -s /bin/sh -c 'exec sh "$0" "$@"' "$0" "$@"
  else
    echo "ERROR: Root privileges required. Run as root or with sudo." >&2
    exit 1
  fi
fi

echo "=== Installing UniMount v${VERSION} (Linux Native) to ${PREFIX} ==="
mkdir -p "${PREFIX}/bin" /usr/share/unimount

BIN_SRC=""
if [ -d "${SCRIPT_DIR}/bin" ]; then
  BIN_SRC="${SCRIPT_DIR}/bin"
elif [ -d "${SCRIPT_DIR}/../../target/release" ]; then
  BIN_SRC="${SCRIPT_DIR}/../../target/release"
fi

NATIVE_GUI_READY=0
if [ -n "$BIN_SRC" ]; then
  if [ "$INSTALL_CLI" -eq 1 ] && [ -f "${BIN_SRC}/unimount" ]; then
    install -Dm755 "${BIN_SRC}/unimount" "${PREFIX}/bin/unimount"
  fi
  if [ -f "${BIN_SRC}/unimountd" ]; then
    install -Dm755 "${BIN_SRC}/unimountd" "${PREFIX}/bin/unimountd"
  fi
  if [ -f "${BIN_SRC}/unimount-webui" ]; then
    install -Dm755 "${BIN_SRC}/unimount-webui" "${PREFIX}/bin/unimount-webui"
  fi
  if [ -f "${BIN_SRC}/unimount-gui" ] && can_run_native_gui "${BIN_SRC}/unimount-gui"; then
    install -Dm755 "${BIN_SRC}/unimount-gui" "${PREFIX}/bin/unimount-gui"
    NATIVE_GUI_READY=1
  fi
  if [ -f "${BIN_SRC}/unimount-setup" ] && can_run_native_gui "${BIN_SRC}/unimount-setup"; then
    install -Dm755 "${BIN_SRC}/unimount-setup" "${PREFIX}/bin/unimount-setup"
  fi
fi

SYS_SRC=""
if [ -d "${SCRIPT_DIR}/share/unimount/system" ]; then
  SYS_SRC="${SCRIPT_DIR}/share/unimount/system"
elif [ -d "${SCRIPT_DIR}/../system" ]; then
  SYS_SRC="${SCRIPT_DIR}/../system"
fi

if [ -n "$SYS_SRC" ]; then
  if [ ! -f "${PREFIX}/bin/unimount-webui" ] && [ -f "${SYS_SRC}/bin/unimount-webui" ]; then
    install -Dm755 "${SYS_SRC}/bin/unimount-webui" "${PREFIX}/bin/unimount-webui"
  fi

  # Init scripts (systemd, OpenRC, runit, SysVinit) patched to match $PREFIX
  if [ -f "${SYS_SRC}/systemd/unimountd.service" ] && [ -d /etc/systemd/system ]; then
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/systemd/unimountd.service" > /etc/systemd/system/unimountd.service
    chmod 644 /etc/systemd/system/unimountd.service
  fi
  if command -v rc-update >/dev/null 2>&1 && [ -f "${SYS_SRC}/openrc/unimountd.initd" ]; then
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/openrc/unimountd.initd" > /etc/init.d/unimountd
    chmod 755 /etc/init.d/unimountd
  elif [ -d /etc/init.d ] && [ ! -d /run/systemd/system ] && [ -f "${SYS_SRC}/sysvinit/unimountd" ]; then
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/sysvinit/unimountd" > /etc/init.d/unimountd
    chmod 755 /etc/init.d/unimountd
  fi
  if [ -f "${SYS_SRC}/runit/unimountd/run" ] && [ -d /etc/sv ]; then
    mkdir -p /etc/sv/unimountd
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/runit/unimountd/run" > /etc/sv/unimountd/run
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/runit/unimountd/finish" > /etc/sv/unimountd/finish
    chmod 755 /etc/sv/unimountd/run /etc/sv/unimountd/finish
  fi
  if [ -f "${SYS_SRC}/polkit/com.mosyans.unimount.policy" ]; then
    mkdir -p /usr/share/polkit-1/actions
    sed "s|/usr/bin/unimount|${PREFIX}/bin/unimount|g" "${SYS_SRC}/polkit/com.mosyans.unimount.policy" > /usr/share/polkit-1/actions/com.mosyans.unimount.policy
    chmod 644 /usr/share/polkit-1/actions/com.mosyans.unimount.policy
  fi
  if [ "$INSTALL_DESKTOP" -eq 1 ]; then
    GUI_EXEC="${PREFIX}/bin/unimount-webui"
    [ "$NATIVE_GUI_READY" -eq 1 ] && GUI_EXEC="${PREFIX}/bin/unimount-gui"
    if [ -f "${SYS_SRC}/desktop/com.mosyans.UniMount.desktop" ]; then
      mkdir -p /usr/share/applications
      if [ "$NATIVE_GUI_READY" -eq 1 ]; then
        sed -e "s|^Exec=unimount-gui|Exec=${PREFIX}/bin/unimount-gui|g" \
            -e "s|^Exec=unimount |Exec=${PREFIX}/bin/unimount |g" \
            "${SYS_SRC}/desktop/com.mosyans.UniMount.desktop" > /usr/share/applications/com.mosyans.UniMount.desktop
      else
        sed -e "s|^Exec=unimount-gui.*|Exec=${PREFIX}/bin/unimount-webui|g" \
            -e "s|^Exec=unimount |Exec=${PREFIX}/bin/unimount |g" \
            "${SYS_SRC}/desktop/com.mosyans.UniMount.desktop" > /usr/share/applications/com.mosyans.UniMount.desktop
      fi
      chmod 644 /usr/share/applications/com.mosyans.UniMount.desktop
    fi
    if [ -f "${SYS_SRC}/desktop/com.mosyans.UniMount.metainfo.xml" ]; then
      install -Dm644 "${SYS_SRC}/desktop/com.mosyans.UniMount.metainfo.xml" /usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
    fi
    if [ -f "${SYS_SRC}/mime/unimount-images.xml" ]; then
      install -Dm644 "${SYS_SRC}/mime/unimount-images.xml" /usr/share/mime/packages/unimount-images.xml
      command -v update-mime-database >/dev/null 2>&1 && update-mime-database /usr/share/mime >/dev/null 2>&1 || true
    fi
    if [ -d "${SYS_SRC}/icons" ]; then
      for ic in unimount-disk-rw unimount-disk-ro unimount-disk-cow; do
        [ -f "${SYS_SRC}/icons/${ic}.svg" ] && install -Dm644 "${SYS_SRC}/icons/${ic}.svg" "/usr/share/icons/hicolor/scalable/devices/${ic}.svg"
        [ -f "${SYS_SRC}/icons/${ic}.svg" ] && install -Dm644 "${SYS_SRC}/icons/${ic}.svg" "/usr/share/icons/hicolor/scalable/places/${ic}.svg"
        [ -f "${SYS_SRC}/icons/${ic}-48.png" ] && install -Dm644 "${SYS_SRC}/icons/${ic}-48.png" "/usr/share/icons/hicolor/48x48/places/${ic}.png"
        [ -f "${SYS_SRC}/icons/${ic}-128.png" ] && install -Dm644 "${SYS_SRC}/icons/${ic}-128.png" "/usr/share/icons/hicolor/128x128/places/${ic}.png"
      done
      for em in emblem-unimount-rw emblem-unimount-ro emblem-unimount-cow; do
        [ -f "${SYS_SRC}/icons/${em}.svg" ] && install -Dm644 "${SYS_SRC}/icons/${em}.svg" "/usr/share/icons/hicolor/scalable/emblems/${em}.svg"
        [ -f "${SYS_SRC}/icons/${em}-48.png" ] && install -Dm644 "${SYS_SRC}/icons/${em}-48.png" "/usr/share/icons/hicolor/48x48/emblems/${em}.png"
      done
      command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if [ -d "${SYS_SRC}/filemanager" ]; then
      [ -f "${SYS_SRC}/filemanager/unimount-dolphin.desktop" ] && install -Dm644 "${SYS_SRC}/filemanager/unimount-dolphin.desktop" /usr/share/kio/servicemenus/unimount-dolphin.desktop
      for na in unimount-mount-ro.nemo_action unimount-mount-cow.nemo_action; do
        [ -f "${SYS_SRC}/filemanager/${na}" ] && install -Dm644 "${SYS_SRC}/filemanager/${na}" "/usr/share/nemo/actions/${na}"
      done
    fi
    if [ -f "${SYS_SRC}/udev/99-unimount.rules" ]; then
      if [ -d /usr/lib/udev/rules.d ]; then
        install -Dm644 "${SYS_SRC}/udev/99-unimount.rules" /usr/lib/udev/rules.d/99-unimount.rules
      else
        install -Dm644 "${SYS_SRC}/udev/99-unimount.rules" /etc/udev/rules.d/99-unimount.rules
      fi
    fi
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
  for sdir in "${SCRIPT_DIR}/share/unimount/scripts" "${SCRIPT_DIR}/../../scripts"; do
    if [ -d "$sdir" ]; then
      for s in build-freebsd-bridge.sh build-apfs-fuse-linux.sh build-fuse-ufs2-ng-linux.sh; do
        [ -f "${sdir}/${s}" ] && install -Dm755 "${sdir}/${s}" "/usr/share/unimount/scripts/${s}"
      done
      break
    fi
  done
fi

if [ -f "${SCRIPT_DIR}/share/icons/com.mosyans.UniMount.png" ]; then
  install -Dm644 "${SCRIPT_DIR}/share/icons/com.mosyans.UniMount.png" /usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
fi
if [ "$INSTALL_CLI" -eq 1 ] && [ -x "${PREFIX}/bin/unimount" ]; then
  mkdir -p /usr/share/bash-completion/completions /usr/share/zsh/site-functions /usr/share/fish/vendor_completions.d
  "${PREFIX}/bin/unimount" completions bash > /usr/share/bash-completion/completions/unimount 2>/dev/null || true
  "${PREFIX}/bin/unimount" completions zsh > /usr/share/zsh/site-functions/_unimount 2>/dev/null || true
  "${PREFIX}/bin/unimount" completions fish > /usr/share/fish/vendor_completions.d/unimount.fish 2>/dev/null || true
fi

if [ -f "${SCRIPT_DIR}/install-deps.sh" ]; then
  install -Dm755 "${SCRIPT_DIR}/install-deps.sh" /usr/share/unimount/install-deps.sh
  set --
  [ "$INCLUDE_OPTIONAL" -eq 1 ] && set -- "$@" --optional
  [ "$ENABLE_DAEMON" -eq 0 ] && set -- "$@" --no-daemon
  sh /usr/share/unimount/install-deps.sh "$@"
fi

echo "=== SUKSES: UniMount v${VERSION} installed to ${PREFIX} ==="
echo "  CLI    : unimount doctor"
if [ "$NATIVE_GUI_READY" -eq 1 ]; then
  echo "  GUI    : unimount-gui  (or Embedded Web UI: unimount web)"
else
  echo "  Web UI : unimount web  (Embedded Modern Control Center, zero WebKit2GTK)"
fi
