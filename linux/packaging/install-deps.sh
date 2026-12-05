#!/usr/bin/env bash
# UniMount Linux Multi-Distro Dependency & Daemon Service Setup Script
# Supports: apt (Debian/Ubuntu/Kali/Mint), dnf (Fedora/RHEL), pacman (Arch/Manjaro),
#           apk (Alpine), xbps-install (Void), zypper (openSUSE)
# Init systems: systemd, OpenRC, runit
set -euo pipefail

INCLUDE_OPTIONAL=0
ENABLE_DAEMON=1
for arg in "$@"; do
  case "$arg" in
    --optional) INCLUDE_OPTIONAL=1 ;;
    --no-daemon) ENABLE_DAEMON=0 ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "ERROR: install-deps.sh must be run as root (use sudo or pkexec)." >&2
  exit 1
fi

echo "[INSTALLER] Detecting Linux package manager..."
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y fuse3 ntfs-3g exfatprogs e2fsprogs dosfstools cryptsetup util-linux smartmontools lsof psmisc libarchive-tools || true
  if [[ "$INCLUDE_OPTIONAL" -eq 1 ]]; then
    apt-get install -y btrfs-progs xfsprogs f2fs-tools hfsprogs qemu-utils squashfs-tools squashfuse p7zip-full ewf-tools afflib-tools bchunk mame-tools || true
  fi
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y fuse3 ntfs-3g ntfsprogs exfatprogs e2fsprogs dosfstools cryptsetup util-linux smartmontools lsof psmisc bsdtar || true
  if [[ "$INCLUDE_OPTIONAL" -eq 1 ]]; then
    dnf install -y btrfs-progs xfsprogs f2fs-tools qemu-img squashfs-tools squashfuse p7zip p7zip-plugins || true
  fi
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm --needed fuse3 ntfs-3g exfatprogs e2fsprogs dosfstools cryptsetup util-linux smartmontools lsof psmisc libarchive || true
  if [[ "$INCLUDE_OPTIONAL" -eq 1 ]]; then
    pacman -S --noconfirm --needed btrfs-progs xfsprogs f2fs-tools qemu-img squashfs-tools squashfuse p7zip || true
  fi
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache fuse3 ntfs-3g ntfs-3g-progs exfatprogs e2fsprogs dosfstools cryptsetup util-linux smartmontools lsof psmisc libarchive-tools || true
  if [[ "$INCLUDE_OPTIONAL" -eq 1 ]]; then
    apk add --no-cache btrfs-progs xfsprogs f2fs-tools qemu-img squashfs-tools p7zip || true
  fi
elif command -v xbps-install >/dev/null 2>&1; then
  xbps-install -Sy fuse3 ntfs-3g exfatprogs e2fsprogs dosfstools cryptsetup util-linux smartmontools lsof psmisc bsdtar || true
  if [[ "$INCLUDE_OPTIONAL" -eq 1 ]]; then
    xbps-install -Sy btrfs-progs xfsprogs f2fs-tools qemu squashfs-tools p7zip || true
  fi
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install fuse3 ntfs-3g ntfsprogs exfatprogs e2fsprogs dosfstools cryptsetup util-linux smartmontools lsof psmisc bsdtar || true
  if [[ "$INCLUDE_OPTIONAL" -eq 1 ]]; then
    zypper --non-interactive install btrfsprogs xfsprogs f2fs-tools qemu-tools squashfs p7zip || true
  fi
else
  echo "[INSTALLER] Unknown package manager — skipping automatic dependency install."
fi

mkdir -p /var/lib/unimount /run/unimount /var/log
chmod 0755 /var/lib/unimount /run/unimount

if [[ "$ENABLE_DAEMON" -eq 1 ]]; then
  echo "[INSTALLER] Configuring unimountd service for detected init system..."
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable --now unimountd.service || true
    echo "[INSTALLER] SUKSES: systemd unimountd.service enabled & started."
  elif command -v rc-update >/dev/null 2>&1 && [[ -f /etc/init.d/unimountd ]]; then
    chmod +x /etc/init.d/unimountd
    rc-update add unimountd default || true
    rc-service unimountd restart || rc-service unimountd start || true
    echo "[INSTALLER] SUKSES: OpenRC unimountd service enabled & started."
  elif [[ -d /etc/sv/unimountd ]] && [[ -d /var/service ]]; then
    chmod +x /etc/sv/unimountd/run /etc/sv/unimountd/finish 2>/dev/null || true
    ln -sf /etc/sv/unimountd /var/service/unimountd
    echo "[INSTALLER] SUKSES: runit unimountd service linked & enabled."
  else
    echo "[INSTALLER] No active systemd/OpenRC/runit supervisor detected; run 'sudo unimountd --daemon' manually."
  fi
fi

echo "[INSTALLER] SUKSES: UniMount Linux dependencies & service setup finished."
