#!/bin/sh
# UniMount Linux Multi-Distro Dependency & Daemon Service Setup Script (Strict POSIX sh)
# Works across: Debian 9-13, Ubuntu 16.04-26.04, Kali, Mint, Pop!_OS, Devuan, antiX, MX Linux,
#               Fedora, RHEL/CentOS 7-10, Rocky, Alma, Arch, Manjaro, Alpine (BusyBox), Void, openSUSE.
# Init systems: systemd, OpenRC, runit, SysVinit.
set -eu

INCLUDE_OPTIONAL=0
ENABLE_DAEMON=1
for arg in "$@"; do
  case "$arg" in
    --optional) INCLUDE_OPTIONAL=1 ;;
    --no-daemon) ENABLE_DAEMON=0 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: install-deps.sh must be run as root (use sudo or pkexec)." >&2
  exit 1
fi

# Helper: try installing packages one-by-one (with space-separated fallback alternatives using "|")
# so a single missing package on an older/minimal distro NEVER aborts the rest!
install_pkg_list() {
  mgr="$1"
  shift
  for spec in "$@"; do
    installed=0
    OLD_IFS="$IFS"
    IFS="|"
    for pkg in $spec; do
      IFS="$OLD_IFS"
      case "$mgr" in
        apt)
          if apt-get install -y --no-install-recommends "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
        dnf)
          if dnf install -y "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
        yum)
          if yum install -y "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
        pacman)
          if pacman -S --noconfirm --needed "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
        apk)
          if apk add --no-cache "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
        xbps)
          if xbps-install -Sy "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
        zypper)
          if zypper --non-interactive install "$pkg" >/dev/null 2>&1; then
            installed=1
            break
          fi
          ;;
      esac
    done
    IFS="$OLD_IFS"
    if [ "$installed" -eq 0 ]; then
      echo "[INSTALLER] Note: optional/alternative package '${spec}' not available on this repo (skipped)."
    fi
  done
}

echo "[INSTALLER] Detecting Linux package manager..."
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq || true
  install_pkg_list apt \
    "fuse3|fuse" "ntfs-3g" "exfatprogs|exfat-fuse" "e2fsprogs" "dosfstools" \
    "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "libarchive-tools|bsdtar"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list apt \
      "btrfs-progs|btrfs-tools" "xfsprogs" "f2fs-tools" "hfsprogs" "qemu-utils" \
      "squashfs-tools" "squashfuse" "7zip|p7zip-full" "ewf-tools" "afflib-tools" \
      "bchunk" "iat" "dmg2img" "wimtools" "mame-tools" "dislocker" \
      "lvm2" "mdadm" "gddrescue" "sshfs" "nbd-client" "open-iscsi" "virtiofsd" \
      "android-sdk-libsparse-utils|img2simg"
  fi
elif command -v dnf >/dev/null 2>&1; then
  install_pkg_list dnf \
    "fuse3|fuse" "ntfs-3g" "ntfsprogs" "exfatprogs|fuse-exfat" "e2fsprogs" "dosfstools" \
    "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "bsdtar"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list dnf \
      "btrfs-progs" "xfsprogs" "f2fs-tools" "qemu-img" "squashfs-tools" \
      "squashfuse" "p7zip" "p7zip-plugins" "wimlib-utils" \
      "lvm2" "mdadm" "ddrescue" "fuse-sshfs" "nbd" "iscsi-initiator-utils" "virtiofsd"
  fi
elif command -v yum >/dev/null 2>&1; then
  install_pkg_list yum \
    "fuse" "ntfs-3g" "ntfsprogs" "exfat-utils" "fuse-exfat" "e2fsprogs" "dosfstools" \
    "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "bsdtar"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list yum "btrfs-progs" "xfsprogs" "qemu-img" "squashfs-tools" "p7zip"
  fi
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm >/dev/null 2>&1 || true
  install_pkg_list pacman \
    "fuse3|fuse2" "ntfs-3g" "exfatprogs" "e2fsprogs" "dosfstools" \
    "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "libarchive"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list pacman \
      "btrfs-progs" "xfsprogs" "f2fs-tools" "qemu-img" "squashfs-tools" \
      "squashfuse" "7zip|p7zip" "wimlib" \
      "lvm2" "mdadm" "ddrescue" "sshfs" "nbd" "open-iscsi" "virtiofsd"
  fi
elif command -v apk >/dev/null 2>&1; then
  install_pkg_list apk \
    "fuse3|fuse" "ntfs-3g" "ntfs-3g-progs" "exfatprogs|exfat-utils" "e2fsprogs" \
    "dosfstools" "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "libarchive-tools"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list apk \
      "btrfs-progs" "xfsprogs" "f2fs-tools" "qemu-img" "squashfs-tools" "7zip|p7zip" \
      "lvm2" "mdadm" "ddrescue" "sshfs" "nbd-client" "open-iscsi" "virtiofsd"
  fi
elif command -v xbps-install >/dev/null 2>&1; then
  install_pkg_list xbps \
    "fuse3|fuse" "ntfs-3g" "exfatprogs|fuse-exfat" "e2fsprogs" "dosfstools" \
    "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "bsdtar"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list xbps \
      "btrfs-progs" "xfsprogs" "f2fs-tools" "qemu" "squashfs-tools" "p7zip" \
      "lvm2" "mdadm" "ddrescue" "fuse-sshfs" "nbd" "open-iscsi" "virtiofsd"
  fi
elif command -v zypper >/dev/null 2>&1; then
  install_pkg_list zypper \
    "fuse3|fuse" "ntfs-3g" "ntfsprogs" "exfatprogs|exfat-utils" "e2fsprogs" "dosfstools" \
    "cryptsetup" "util-linux" "smartmontools" "lsof" "psmisc" "bsdtar"
  if [ "$INCLUDE_OPTIONAL" -eq 1 ]; then
    install_pkg_list zypper \
      "btrfs-progs" "xfsprogs" "f2fs-tools" "qemu-tools" "squashfs" "7zip|p7zip" \
      "lvm2" "mdadm" "ddrescue" "sshfs" "nbd" "open-iscsi" "virtiofsd"
  fi
else
  echo "[INSTALLER] Unknown package manager — skipping automatic dependency install."
fi

mkdir -p /var/lib/unimount /run/unimount /var/log
chmod 0755 /var/lib/unimount /run/unimount

if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules >/dev/null 2>&1 || true
fi

if [ "$ENABLE_DAEMON" -eq 1 ]; then
  echo "[INSTALLER] Configuring unimountd service for detected init system..."
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable --now unimountd.service || true
    echo "[INSTALLER] SUKSES: systemd unimountd.service enabled & started."
  elif command -v rc-update >/dev/null 2>&1 && [ -f /etc/init.d/unimountd ]; then
    chmod +x /etc/init.d/unimountd
    rc-update add unimountd default || true
    rc-service unimountd restart || rc-service unimountd start || true
    echo "[INSTALLER] SUKSES: OpenRC unimountd service enabled & started."
  elif [ -d /etc/sv/unimountd ] && [ -d /var/service ]; then
    chmod +x /etc/sv/unimountd/run /etc/sv/unimountd/finish 2>/dev/null || true
    ln -sf /etc/sv/unimountd /var/service/unimountd
    echo "[INSTALLER] SUKSES: runit unimountd service linked & enabled."
  elif [ -f /etc/init.d/unimountd ]; then
    chmod +x /etc/init.d/unimountd
    if command -v update-rc.d >/dev/null 2>&1; then
      update-rc.d unimountd defaults || true
    elif command -v chkconfig >/dev/null 2>&1; then
      chkconfig --add unimountd || true
      chkconfig unimountd on || true
    fi
    /etc/init.d/unimountd restart || /etc/init.d/unimountd start || true
    echo "[INSTALLER] SUKSES: SysVinit unimountd service enabled & started."
  else
    echo "[INSTALLER] No active init supervisor detected; run 'sudo unimountd --daemon' manually."
  fi
fi

echo "[INSTALLER] SUKSES: UniMount Linux dependencies & service setup finished."
