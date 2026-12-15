#!/usr/bin/env bash
# Build native Debian/Ubuntu/Kali/Mint/Pop!_OS/Devuan/antiX `.deb` packages:
#  1. `unimount-core_<ver>_<arch>.deb` (Static musl CLI + Daemon + Embedded Web UI — ZERO glibc/WebKit deps!
#     Works on amd64, arm64, i386 (32-bit), armhf (32-bit), Kernel 3.10/4.x+ & headless servers!)
#  2. `unimount_<ver>_<arch>.deb` (Full Desktop Edition: static musl core + Tauri v2 GUI + Setup Wizard)
#
# Usage: build-deb.sh [VERSION] [ARCH] [CORE_BIN_DIR] [GUI_BIN_DIR]
set -euo pipefail

VERSION="${1:-2.1.0}"
RAW_ARCH="${2:-$(uname -m)}"
case "$RAW_ARCH" in
  x86_64|amd64) DEB_ARCH="amd64"; MUSL_TRIPLE="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) DEB_ARCH="arm64"; MUSL_TRIPLE="aarch64-unknown-linux-musl" ;;
  i686|i386|x86) DEB_ARCH="i386"; MUSL_TRIPLE="i686-unknown-linux-musl" ;;
  armv7l|armv7|armhf) DEB_ARCH="armhf"; MUSL_TRIPLE="armv7-unknown-linux-musleabihf" ;;
  *) DEB_ARCH="$RAW_ARCH"; MUSL_TRIPLE="" ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"

# Prefer static musl core binaries when compiled; fallback to standard release dir
if [[ -n "${3:-}" ]]; then
  CORE_BIN_DIR="$3"
elif [[ -n "${MUSL_TRIPLE}" && -f "${LINUX_DIR}/target/${MUSL_TRIPLE}/release/unimount" ]]; then
  CORE_BIN_DIR="${LINUX_DIR}/target/${MUSL_TRIPLE}/release"
else
  CORE_BIN_DIR="${LINUX_DIR}/target/release"
fi

GUI_BIN_DIR="${4:-${LINUX_DIR}/target/release}"

build_deb_variant() {
  local PKG_NAME="$1"     # "unimount-core" or "unimount"
  local INCLUDE_GUI="$2"  # 0 or 1
  local WORK_DIR="${LINUX_DIR}/packaging/work/deb_${PKG_NAME}_${DEB_ARCH}"

  rm -rf "${WORK_DIR}"
  mkdir -p "${WORK_DIR}/DEBIAN" \
    "${WORK_DIR}/usr/bin" \
    "${WORK_DIR}/usr/lib/systemd/system" \
    "${WORK_DIR}/etc/init.d" \
    "${WORK_DIR}/usr/share/polkit-1/actions" \
    "${WORK_DIR}/usr/share/applications" \
    "${WORK_DIR}/usr/share/metainfo" \
    "${WORK_DIR}/usr/share/mime/packages" \
    "${WORK_DIR}/usr/share/icons/hicolor/128x128/apps" \
    "${WORK_DIR}/usr/share/icons/hicolor/128x128/devices" \
    "${WORK_DIR}/usr/share/icons/hicolor/128x128/places" \
    "${WORK_DIR}/usr/share/icons/hicolor/48x48/devices" \
    "${WORK_DIR}/usr/share/icons/hicolor/48x48/places" \
    "${WORK_DIR}/usr/share/icons/hicolor/48x48/emblems" \
    "${WORK_DIR}/usr/share/icons/hicolor/32x32/apps" \
    "${WORK_DIR}/usr/share/icons/hicolor/scalable/devices" \
    "${WORK_DIR}/usr/share/icons/hicolor/scalable/places" \
    "${WORK_DIR}/usr/share/icons/hicolor/scalable/emblems" \
    "${WORK_DIR}/usr/share/kio/servicemenus" \
    "${WORK_DIR}/usr/share/nemo/actions" \
    "${WORK_DIR}/usr/share/unimount/scripts" \
    "${WORK_DIR}/usr/share/man/man1" \
    "${WORK_DIR}/usr/share/bash-completion/completions" \
    "${WORK_DIR}/usr/share/zsh/site-functions" \
    "${WORK_DIR}/usr/share/fish/vendor_completions.d" \
    "${WORK_DIR}/usr/lib/udev/rules.d" \
    "${OUT_DIR}"

  install -m755 "${CORE_BIN_DIR}/unimount" "${WORK_DIR}/usr/bin/unimount"
  install -m755 "${CORE_BIN_DIR}/unimountd" "${WORK_DIR}/usr/bin/unimountd"
  install -m755 "${LINUX_DIR}/system/bin/unimount-webui" "${WORK_DIR}/usr/bin/unimount-webui"

  if [[ "${INCLUDE_GUI}" -eq 1 ]]; then
    install -m755 "${GUI_BIN_DIR}/unimount-gui" "${WORK_DIR}/usr/bin/unimount-gui"
    [[ -f "${GUI_BIN_DIR}/unimount-setup" ]] && install -m755 "${GUI_BIN_DIR}/unimount-setup" "${WORK_DIR}/usr/bin/unimount-setup"
    install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
  else
    # Legacy / 32-bit / Core desktop shortcut launches the Embedded Modern Web Control Center!
    sed "s|^Exec=unimount-gui.*|Exec=/usr/bin/unimount-webui|g" \
      "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" \
      > "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
    chmod 644 "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
  fi

  install -m644 "${LINUX_DIR}/system/systemd/unimountd.service" "${WORK_DIR}/usr/lib/systemd/system/unimountd.service"
  install -m755 "${LINUX_DIR}/system/sysvinit/unimountd" "${WORK_DIR}/etc/init.d/unimountd"
  install -m644 "${LINUX_DIR}/system/polkit/com.mosyans.unimount.policy" "${WORK_DIR}/usr/share/polkit-1/actions/com.mosyans.unimount.policy"
  install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.metainfo.xml" "${WORK_DIR}/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml"
  install -m644 "${LINUX_DIR}/system/mime/unimount-images.xml" "${WORK_DIR}/usr/share/mime/packages/unimount-images.xml"
  install -m644 "${LINUX_DIR}/system/udev/99-unimount.rules" "${WORK_DIR}/usr/lib/udev/rules.d/99-unimount.rules"
  install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${WORK_DIR}/usr/share/unimount/install-deps.sh"
  for s in build-freebsd-bridge.sh build-apfs-fuse-linux.sh build-fuse-ufs2-ng-linux.sh; do
    [[ -f "${REPO_ROOT}/scripts/${s}" ]] && install -m755 "${REPO_ROOT}/scripts/${s}" "${WORK_DIR}/usr/share/unimount/scripts/${s}"
  done
  for ic in unimount-disk-rw unimount-disk-ro unimount-disk-cow; do
    [[ -f "${LINUX_DIR}/system/icons/${ic}.svg" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}.svg" "${WORK_DIR}/usr/share/icons/hicolor/scalable/devices/${ic}.svg"
    [[ -f "${LINUX_DIR}/system/icons/${ic}.svg" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}.svg" "${WORK_DIR}/usr/share/icons/hicolor/scalable/places/${ic}.svg"
    [[ -f "${LINUX_DIR}/system/icons/${ic}-48.png" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}-48.png" "${WORK_DIR}/usr/share/icons/hicolor/48x48/devices/${ic}.png"
    [[ -f "${LINUX_DIR}/system/icons/${ic}-48.png" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}-48.png" "${WORK_DIR}/usr/share/icons/hicolor/48x48/places/${ic}.png"
    [[ -f "${LINUX_DIR}/system/icons/${ic}-128.png" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}-128.png" "${WORK_DIR}/usr/share/icons/hicolor/128x128/devices/${ic}.png"
    [[ -f "${LINUX_DIR}/system/icons/${ic}-128.png" ]] && install -m644 "${LINUX_DIR}/system/icons/${ic}-128.png" "${WORK_DIR}/usr/share/icons/hicolor/128x128/places/${ic}.png"
  done
  for em in emblem-unimount-rw emblem-unimount-ro emblem-unimount-cow; do
    [[ -f "${LINUX_DIR}/system/icons/${em}.svg" ]] && install -m644 "${LINUX_DIR}/system/icons/${em}.svg" "${WORK_DIR}/usr/share/icons/hicolor/scalable/emblems/${em}.svg"
    [[ -f "${LINUX_DIR}/system/icons/${em}-48.png" ]] && install -m644 "${LINUX_DIR}/system/icons/${em}-48.png" "${WORK_DIR}/usr/share/icons/hicolor/48x48/emblems/${em}.png"
  done
  [[ -f "${LINUX_DIR}/system/filemanager/unimount-dolphin.desktop" ]] && install -m644 "${LINUX_DIR}/system/filemanager/unimount-dolphin.desktop" "${WORK_DIR}/usr/share/kio/servicemenus/unimount-dolphin.desktop"
  for na in unimount-mount-ro.nemo_action unimount-mount-cow.nemo_action; do
    [[ -f "${LINUX_DIR}/system/filemanager/${na}" ]] && install -m644 "${LINUX_DIR}/system/filemanager/${na}" "${WORK_DIR}/usr/share/nemo/actions/${na}"
  done

  install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${WORK_DIR}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png"
  install -m644 "${LINUX_DIR}/crates/unimount-app/icons/32x32.png" "${WORK_DIR}/usr/share/icons/hicolor/32x32/apps/com.mosyans.UniMount.png"
  [[ -f "${REPO_ROOT}/docs/unimount.1" ]] && gzip -c "${REPO_ROOT}/docs/unimount.1" > "${WORK_DIR}/usr/share/man/man1/unimount.1.gz"

  # Generate completions using host-runnable CLI binary
  local COMP_BIN="${CORE_BIN_DIR}/unimount"
  if ! "${COMP_BIN}" completions bash > "${WORK_DIR}/usr/share/bash-completion/completions/unimount" 2>/dev/null; then
    COMP_BIN="${LINUX_DIR}/target/release/unimount"
    "${COMP_BIN}" completions bash > "${WORK_DIR}/usr/share/bash-completion/completions/unimount"
  fi
  "${COMP_BIN}" completions zsh > "${WORK_DIR}/usr/share/zsh/site-functions/_unimount"
  "${COMP_BIN}" completions fish > "${WORK_DIR}/usr/share/fish/vendor_completions.d/unimount.fish"

  local INSTALLED_KB
  INSTALLED_KB="$(du -sk "${WORK_DIR}" | awk '{print $1}')"

  local DEPENDS_LINE CONFLICTS_LINE DESC_EXTRA
  if [[ "${INCLUDE_GUI}" -eq 1 ]]; then
    DEPENDS_LINE="libc6, fuse3 | fuse, util-linux, libwebkit2gtk-4.1-0, libgtk-3-0 | libgtk-3-0t64, libayatana-appindicator3-1 | libappindicator3-1"
    CONFLICTS_LINE="Conflicts: unimount-core\nReplaces: unimount-core"
    DESC_EXTRA="Includes static musl CLI/daemon + Embedded Web UI + Tauri v2 Desktop Control Center."
  else
    DEPENDS_LINE="fuse3 | fuse, util-linux"
    CONFLICTS_LINE="Conflicts: unimount\nReplaces: unimount"
    DESC_EXTRA="Zero-glibc static musl CLI/daemon + Embedded Modern Web Control Center (32/64-bit & Kernel 3.10/4.x+)."
  fi

  cat > "${WORK_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Mochamad Syaiful Anwar <mosyans@users.noreply.github.com>
Homepage: https://github.com/mosyan/UniMount
Depends: ${DEPENDS_LINE}
$(printf "%b" "${CONFLICTS_LINE}")
Recommends: ntfs-3g, exfatprogs | exfat-fuse, e2fsprogs, cryptsetup, qemu-utils, libarchive-tools, smartmontools, lsof, polkitd | policykit-1
Suggests: btrfs-progs, xfsprogs, hfsprogs, squashfuse, 7zip | p7zip-full, ewf-tools, afflib-tools, dislocker, zfsutils-linux
Description: Universal Partition Mounter, Forensic 0-Bit Write-Blocker & Disk Image Engine
 Native Rust universal partition mounter, kernel BLKROSET 0-bit write-blocker,
 unified dm-crypt unlocker (LUKS2/BitLocker/VeraCrypt), zero-copy Loop/QEMU-NBD
 disk image & CoW overlay engine, and 60s pre-shutdown multi-boot protection daemon.
 ${DESC_EXTRA}
EOF

  cat > "${WORK_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/lib/unimount /run/unimount
chmod 0755 /var/lib/unimount /run/unimount
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules >/dev/null 2>&1 || true
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now unimountd.service || true
  systemctl try-restart unimountd.service || true
elif [ -x /etc/init.d/unimountd ]; then
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d unimountd defaults >/dev/null 2>&1 || true
  /etc/init.d/unimountd restart >/dev/null 2>&1 || /etc/init.d/unimountd start >/dev/null 2>&1 || true
fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
EOF
  chmod 755 "${WORK_DIR}/DEBIAN/postinst"

  cat > "${WORK_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now unimountd.service || true
  elif [ -x /etc/init.d/unimountd ]; then
    /etc/init.d/unimountd stop >/dev/null 2>&1 || true
    command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f unimountd remove >/dev/null 2>&1 || true
  fi
fi
EOF
  chmod 755 "${WORK_DIR}/DEBIAN/prerm"

  cat > "${WORK_DIR}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules >/dev/null 2>&1 || true
fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
EOF
  chmod 755 "${WORK_DIR}/DEBIAN/postrm"

  local OUT_DEB="${OUT_DIR}/${PKG_NAME}_${VERSION}_${DEB_ARCH}.deb"
  find "${WORK_DIR}" -type d -exec chmod 0755 {} +
  chmod 0644 "${WORK_DIR}/DEBIAN/control"
  dpkg-deb --root-owner-group --build "${WORK_DIR}" "${OUT_DEB}"
  echo "[DEB] Built ${OUT_DEB}"
}

# Always build zero-glibc static `unimount-core` (with Embedded Web UI)
build_deb_variant "unimount-core" 0

# Build full desktop `unimount` package when native 64-bit Tauri v2 GUI exists for this arch
if [[ "${DEB_ARCH}" == "amd64" || "${DEB_ARCH}" == "arm64" ]] && [[ -f "${GUI_BIN_DIR}/unimount-gui" ]]; then
  build_deb_variant "unimount" 1
fi
