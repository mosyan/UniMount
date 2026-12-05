#!/usr/bin/env bash
# UniMount Linux Universal Smart Installer (.sh)
# Works both offline (inside extracted tarball/.run) and online (auto-detects distro & arch).
# Usage:
#   ./install-unimount.sh [--gui | --cli | --headless] [--prefix /usr/local] [--optional] [--no-daemon] [--uninstall]
set -euo pipefail

VERSION="${UNIMOUNT_VERSION:-1.0.0}"
PREFIX="/usr/local"
MODE="auto"
INCLUDE_OPTIONAL=0
ENABLE_DAEMON=1
INSTALL_CLI=1
INSTALL_DESKTOP=1
DO_UNINSTALL=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --gui) MODE="gui" ;;
    --cli|--headless) MODE="cli" ;;
    --prefix) shift; PREFIX="${1:-/usr/local}" ;;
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

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  if [[ -f "${SCRIPT_DIR}/uninstall-unimount.sh" ]]; then
    exec bash "${SCRIPT_DIR}/uninstall-unimount.sh" --prefix "$PREFIX"
  fi
  echo "Running inline uninstall for prefix ${PREFIX}..."
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then exec sudo bash "$0" --uninstall --prefix "$PREFIX"; fi
  systemctl disable --now unimountd.service 2>/dev/null || true
  rc-service unimountd stop 2>/dev/null || true
  rm -f "${PREFIX}/bin/unimount" "${PREFIX}/bin/unimountd" "${PREFIX}/bin/unimount-gui" "${PREFIX}/bin/unimount-setup"
  rm -f /etc/systemd/system/unimountd.service /etc/init.d/unimountd /usr/share/polkit-1/actions/com.mosyans.unimount.policy
  rm -f /usr/share/applications/com.mosyans.UniMount.desktop /usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
  rm -rf /etc/sv/unimountd /var/service/unimountd /usr/share/unimount
  echo "UniMount cleanly uninstalled."
  exit 0
fi

# Launch modern 4-step GUI Wizard if requested (or auto when GUI binary is alongside & display present)
if [[ "$MODE" == "gui" ]] || [[ "$MODE" == "auto" && -x "${SCRIPT_DIR}/bin/unimount-setup" && ( -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ) && "${EUID:-$(id -u)}" -ne 0 ]]; then
  if [[ -x "${SCRIPT_DIR}/bin/unimount-setup" ]]; then
    exec "${SCRIPT_DIR}/bin/unimount-setup"
  fi
fi

# Elevate if needed for CLI installation
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then
    exec sudo bash "$0" --cli --prefix "$PREFIX" $([[ "$INCLUDE_OPTIONAL" -eq 1 ]] && echo "--optional") $([[ "$ENABLE_DAEMON" -eq 0 ]] && echo "--no-daemon") $([[ "$INSTALL_CLI" -eq 0 ]] && echo "--no-cli") $([[ "$INSTALL_DESKTOP" -eq 0 ]] && echo "--no-desktop")
  elif command -v pkexec >/dev/null 2>&1; then
    exec pkexec bash "$0" --cli --prefix "$PREFIX" $([[ "$INCLUDE_OPTIONAL" -eq 1 ]] && echo "--optional") $([[ "$ENABLE_DAEMON" -eq 0 ]] && echo "--no-daemon")
  else
    echo "ERROR: Root privileges required. Run as root or with sudo." >&2
    exit 1
  fi
fi

echo "=== Installing UniMount v${VERSION} (Linux Native) to ${PREFIX} ==="
mkdir -p "${PREFIX}/bin" /usr/share/unimount

# Install binaries from local payload (`./bin/`) if present
BIN_SRC=""
if [[ -d "${SCRIPT_DIR}/bin" ]]; then
  BIN_SRC="${SCRIPT_DIR}/bin"
elif [[ -d "${SCRIPT_DIR}/../../target/release" ]]; then
  BIN_SRC="${SCRIPT_DIR}/../../target/release"
fi

if [[ -n "$BIN_SRC" ]]; then
  if [[ "$INSTALL_CLI" -eq 1 && -f "${BIN_SRC}/unimount" ]]; then
    install -Dm755 "${BIN_SRC}/unimount" "${PREFIX}/bin/unimount"
  fi
  if [[ -f "${BIN_SRC}/unimountd" ]]; then
    install -Dm755 "${BIN_SRC}/unimountd" "${PREFIX}/bin/unimountd"
  fi
  if [[ -f "${BIN_SRC}/unimount-gui" ]]; then
    install -Dm755 "${BIN_SRC}/unimount-gui" "${PREFIX}/bin/unimount-gui"
  fi
  if [[ -f "${BIN_SRC}/unimount-setup" ]]; then
    install -Dm755 "${BIN_SRC}/unimount-setup" "${PREFIX}/bin/unimount-setup"
  fi
fi

# Locate system integration assets
SYS_SRC=""
if [[ -d "${SCRIPT_DIR}/share/unimount/system" ]]; then
  SYS_SRC="${SCRIPT_DIR}/share/unimount/system"
elif [[ -d "${SCRIPT_DIR}/../system" ]]; then
  SYS_SRC="${SCRIPT_DIR}/../system"
fi

if [[ -n "$SYS_SRC" ]]; then
  # Init scripts (patch ExecStart path to match $PREFIX)
  if [[ -f "${SYS_SRC}/systemd/unimountd.service" ]]; then
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/systemd/unimountd.service" > /etc/systemd/system/unimountd.service
    chmod 644 /etc/systemd/system/unimountd.service
  fi
  if [[ -f "${SYS_SRC}/openrc/unimountd.initd" ]]; then
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/openrc/unimountd.initd" > /etc/init.d/unimountd
    chmod 755 /etc/init.d/unimountd
  fi
  if [[ -f "${SYS_SRC}/runit/unimountd/run" ]]; then
    mkdir -p /etc/sv/unimountd
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/runit/unimountd/run" > /etc/sv/unimountd/run
    sed "s|/usr/bin/unimountd|${PREFIX}/bin/unimountd|g" "${SYS_SRC}/runit/unimountd/finish" > /etc/sv/unimountd/finish
    chmod 755 /etc/sv/unimountd/run /etc/sv/unimountd/finish
  fi
  if [[ -f "${SYS_SRC}/polkit/com.mosyans.unimount.policy" ]]; then
    install -Dm644 "${SYS_SRC}/polkit/com.mosyans.unimount.policy" /usr/share/polkit-1/actions/com.mosyans.unimount.policy
  fi
  if [[ "$INSTALL_DESKTOP" -eq 1 ]]; then
    if [[ -f "${SYS_SRC}/desktop/com.mosyans.UniMount.desktop" ]]; then
      sed "s|^Exec=unimount-gui|Exec=${PREFIX}/bin/unimount-gui|g" "${SYS_SRC}/desktop/com.mosyans.UniMount.desktop" > /usr/share/applications/com.mosyans.UniMount.desktop
      chmod 644 /usr/share/applications/com.mosyans.UniMount.desktop
    fi
    if [[ -f "${SYS_SRC}/desktop/com.mosyans.UniMount.metainfo.xml" ]]; then
      install -Dm644 "${SYS_SRC}/desktop/com.mosyans.UniMount.metainfo.xml" /usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
    fi
    if [[ -f "${SYS_SRC}/mime/unimount-images.xml" ]]; then
      install -Dm644 "${SYS_SRC}/mime/unimount-images.xml" /usr/share/mime/packages/unimount-images.xml
      update-mime-database /usr/share/mime >/dev/null 2>&1 || true
    fi
    if [[ -f "${SYS_SRC}/udev/99-unimount.rules" ]]; then
      install -Dm644 "${SYS_SRC}/udev/99-unimount.rules" /etc/udev/rules.d/99-unimount.rules
    fi
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
fi

# Install icons, man page & shell completions
if [[ -f "${SCRIPT_DIR}/share/icons/com.mosyans.UniMount.png" ]]; then
  install -Dm644 "${SCRIPT_DIR}/share/icons/com.mosyans.UniMount.png" /usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
fi
if [[ "$INSTALL_CLI" -eq 1 && -x "${PREFIX}/bin/unimount" ]]; then
  mkdir -p /usr/share/bash-completion/completions /usr/share/zsh/site-functions /usr/share/fish/vendor_completions.d
  "${PREFIX}/bin/unimount" completions bash > /usr/share/bash-completion/completions/unimount 2>/dev/null || true
  "${PREFIX}/bin/unimount" completions zsh > /usr/share/zsh/site-functions/_unimount 2>/dev/null || true
  "${PREFIX}/bin/unimount" completions fish > /usr/share/fish/vendor_completions.d/unimount.fish 2>/dev/null || true
fi

# Copy dependency setup script and run it
if [[ -f "${SCRIPT_DIR}/install-deps.sh" ]]; then
  install -Dm755 "${SCRIPT_DIR}/install-deps.sh" /usr/share/unimount/install-deps.sh
  DEPS_ARGS=()
  [[ "$INCLUDE_OPTIONAL" -eq 1 ]] && DEPS_ARGS+=(--optional)
  [[ "$ENABLE_DAEMON" -eq 0 ]] && DEPS_ARGS+=(--no-daemon)
  bash /usr/share/unimount/install-deps.sh "${DEPS_ARGS[@]}"
fi

echo "=== SUKSES: UniMount v${VERSION} installed to ${PREFIX} ==="
echo "  CLI : unimount doctor"
echo "  GUI : unimount-gui"
