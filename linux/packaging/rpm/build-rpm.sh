#!/usr/bin/env bash
# Build native Fedora/RHEL/CentOS/Rocky/Alma/openSUSE `.rpm` packages via rootless rpmbuild:
#  1. `unimount-core-<ver>-1.<arch>.rpm` (Zero-glibc static musl CLI + Daemon + Embedded Web UI)
#  2. `unimount-<ver>-1.<arch>.rpm` (Full Desktop Edition: static musl core + Tauri v2 GUI + Setup)
#
# Usage: build-rpm.sh [VERSION] [ARCH] [CORE_BIN_DIR] [GUI_BIN_DIR]
set -euo pipefail

VERSION="${1:-2.1.0}"
RAW_ARCH="${2:-$(uname -m)}"
case "$RAW_ARCH" in
  amd64|x86_64) RPM_ARCH="x86_64"; MUSL_TRIPLE="x86_64-unknown-linux-musl" ;;
  arm64|aarch64) RPM_ARCH="aarch64"; MUSL_TRIPLE="aarch64-unknown-linux-musl" ;;
  i686|i386|x86) RPM_ARCH="i686"; MUSL_TRIPLE="i686-unknown-linux-musl" ;;
  armv7l|armv7|armhf|armv7hl) RPM_ARCH="armv7hl"; MUSL_TRIPLE="armv7-unknown-linux-musleabihf" ;;
  *) RPM_ARCH="$RAW_ARCH"; MUSL_TRIPLE="" ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"

if [[ -n "${3:-}" ]]; then
  CORE_BIN_DIR="$3"
elif [[ -n "${MUSL_TRIPLE}" && -f "${LINUX_DIR}/target/${MUSL_TRIPLE}/release/unimount" ]]; then
  CORE_BIN_DIR="${LINUX_DIR}/target/${MUSL_TRIPLE}/release"
else
  CORE_BIN_DIR="${LINUX_DIR}/target/release"
fi
GUI_BIN_DIR="${4:-${LINUX_DIR}/target/release}"

# Canonicalize to absolute paths because rpmbuild executes %install inside BUILD/
if [[ -d "${CORE_BIN_DIR}" ]]; then
  CORE_BIN_DIR="$(cd "${CORE_BIN_DIR}" && pwd)"
fi
if [[ -d "${GUI_BIN_DIR}" ]]; then
  GUI_BIN_DIR="$(cd "${GUI_BIN_DIR}" && pwd)"
fi

COMP_BIN="${CORE_BIN_DIR}/unimount"
if ! "${COMP_BIN}" version >/dev/null 2>&1; then
  COMP_BIN="${LINUX_DIR}/target/release/unimount"
fi

build_rpm_variant() {
  local PKG_NAME="$1"
  local INCLUDE_GUI="$2"
  local TOP_DIR="${LINUX_DIR}/packaging/work/rpmbuild_${PKG_NAME}_${RPM_ARCH}"

  rm -rf "${TOP_DIR}"
  mkdir -p "${TOP_DIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,tmp,rpmdb} "${OUT_DIR}"

  local REQUIRES_LINE CONFLICTS_LINE GUI_INSTALL_BLOCK GUI_FILES_BLOCK DESKTOP_CMD AUTOREQ_LINE
  if [[ "${INCLUDE_GUI}" -eq 1 ]]; then
    REQUIRES_LINE="Requires:       (fuse3 or fuse), util-linux, gtk3, (webkit2gtk4.1 or libwebkit2gtk-4_1-0)"
    CONFLICTS_LINE="Conflicts:      unimount-core"
    AUTOREQ_LINE=""
    GUI_INSTALL_BLOCK="install -Dm755 ${GUI_BIN_DIR}/unimount-gui %{buildroot}/usr/bin/unimount-gui
install -Dm755 ${GUI_BIN_DIR}/unimount-setup %{buildroot}/usr/bin/unimount-setup"
    GUI_FILES_BLOCK="/usr/bin/unimount-gui
/usr/bin/unimount-setup"
    DESKTOP_CMD="install -Dm644 ${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop %{buildroot}/usr/share/applications/com.mosyans.UniMount.desktop"
  else
    REQUIRES_LINE="Requires:       util-linux"
    CONFLICTS_LINE="Conflicts:      unimount"
    AUTOREQ_LINE="AutoReqProv:    no"
    GUI_INSTALL_BLOCK=""
    GUI_FILES_BLOCK=""
    DESKTOP_CMD="mkdir -p %{buildroot}/usr/share/applications && sed 's|^Exec=unimount-gui.*|Exec=/usr/bin/unimount-webui|g' ${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop > %{buildroot}/usr/share/applications/com.mosyans.UniMount.desktop && chmod 644 %{buildroot}/usr/share/applications/com.mosyans.UniMount.desktop"
  fi

  cat > "${TOP_DIR}/SPECS/${PKG_NAME}.spec" <<EOF
Name:           ${PKG_NAME}
Version:        ${VERSION}
Release:        1%{?dist}
Summary:        Universal Partition Mounter, Forensic 0-Bit Write-Blocker & Disk Image Engine
License:        MIT
URL:            https://github.com/mosyan/UniMount
${REQUIRES_LINE}
${CONFLICTS_LINE}
${AUTOREQ_LINE}
Recommends:     fuse3, ntfs-3g, exfatprogs, e2fsprogs, cryptsetup, qemu-img, smartmontools, lsof

%define _build_id_links none
%define debug_package %{nil}
%define __strip /bin/true

%description
Native Rust universal partition mounter, kernel BLKROSET 0-bit write-blocker,
unified dm-crypt unlocker (LUKS2/BitLocker/VeraCrypt), zero-copy Loop/QEMU-NBD
disk image & CoW overlay engine, Embedded Modern Web Control Center, and 60s
pre-shutdown multi-boot protection daemon.

%install
install -Dm755 ${CORE_BIN_DIR}/unimount %{buildroot}/usr/bin/unimount
install -Dm755 ${CORE_BIN_DIR}/unimountd %{buildroot}/usr/bin/unimountd
install -Dm755 ${LINUX_DIR}/system/bin/unimount-webui %{buildroot}/usr/bin/unimount-webui
${GUI_INSTALL_BLOCK}
install -Dm644 ${LINUX_DIR}/system/systemd/unimountd.service %{buildroot}/usr/lib/systemd/system/unimountd.service
install -Dm755 ${LINUX_DIR}/system/sysvinit/unimountd %{buildroot}/etc/init.d/unimountd
install -Dm644 ${LINUX_DIR}/system/polkit/com.mosyans.unimount.policy %{buildroot}/usr/share/polkit-1/actions/com.mosyans.unimount.policy
${DESKTOP_CMD}
install -Dm644 ${LINUX_DIR}/system/desktop/com.mosyans.UniMount.metainfo.xml %{buildroot}/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
install -Dm644 ${LINUX_DIR}/system/mime/unimount-images.xml %{buildroot}/usr/share/mime/packages/unimount-images.xml
install -Dm644 ${LINUX_DIR}/system/udev/99-unimount.rules %{buildroot}/usr/lib/udev/rules.d/99-unimount.rules
install -Dm755 ${LINUX_DIR}/packaging/install-deps.sh %{buildroot}/usr/share/unimount/install-deps.sh
install -Dm755 ${REPO_ROOT}/scripts/build-freebsd-bridge.sh %{buildroot}/usr/share/unimount/scripts/build-freebsd-bridge.sh
install -Dm755 ${REPO_ROOT}/scripts/build-apfs-fuse-linux.sh %{buildroot}/usr/share/unimount/scripts/build-apfs-fuse-linux.sh
install -Dm755 ${REPO_ROOT}/scripts/build-fuse-ufs2-ng-linux.sh %{buildroot}/usr/share/unimount/scripts/build-fuse-ufs2-ng-linux.sh
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-rw.svg %{buildroot}/usr/share/icons/hicolor/scalable/devices/unimount-disk-rw.svg
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-ro.svg %{buildroot}/usr/share/icons/hicolor/scalable/devices/unimount-disk-ro.svg
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-cow.svg %{buildroot}/usr/share/icons/hicolor/scalable/devices/unimount-disk-cow.svg
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-rw.svg %{buildroot}/usr/share/icons/hicolor/scalable/places/unimount-disk-rw.svg
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-ro.svg %{buildroot}/usr/share/icons/hicolor/scalable/places/unimount-disk-ro.svg
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-cow.svg %{buildroot}/usr/share/icons/hicolor/scalable/places/unimount-disk-cow.svg
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-rw-48.png %{buildroot}/usr/share/icons/hicolor/48x48/places/unimount-disk-rw.png
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-ro-48.png %{buildroot}/usr/share/icons/hicolor/48x48/places/unimount-disk-ro.png
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-cow-48.png %{buildroot}/usr/share/icons/hicolor/48x48/places/unimount-disk-cow.png
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-rw-128.png %{buildroot}/usr/share/icons/hicolor/128x128/places/unimount-disk-rw.png
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-ro-128.png %{buildroot}/usr/share/icons/hicolor/128x128/places/unimount-disk-ro.png
install -Dm644 ${LINUX_DIR}/system/icons/unimount-disk-cow-128.png %{buildroot}/usr/share/icons/hicolor/128x128/places/unimount-disk-cow.png
install -Dm644 ${LINUX_DIR}/system/icons/emblem-unimount-rw.svg %{buildroot}/usr/share/icons/hicolor/scalable/emblems/emblem-unimount-rw.svg
install -Dm644 ${LINUX_DIR}/system/icons/emblem-unimount-ro.svg %{buildroot}/usr/share/icons/hicolor/scalable/emblems/emblem-unimount-ro.svg
install -Dm644 ${LINUX_DIR}/system/icons/emblem-unimount-cow.svg %{buildroot}/usr/share/icons/hicolor/scalable/emblems/emblem-unimount-cow.svg
install -Dm644 ${LINUX_DIR}/system/icons/emblem-unimount-rw-48.png %{buildroot}/usr/share/icons/hicolor/48x48/emblems/emblem-unimount-rw.png
install -Dm644 ${LINUX_DIR}/system/icons/emblem-unimount-ro-48.png %{buildroot}/usr/share/icons/hicolor/48x48/emblems/emblem-unimount-ro.png
install -Dm644 ${LINUX_DIR}/system/icons/emblem-unimount-cow-48.png %{buildroot}/usr/share/icons/hicolor/48x48/emblems/emblem-unimount-cow.png
install -Dm644 ${LINUX_DIR}/system/filemanager/unimount-dolphin.desktop %{buildroot}/usr/share/kio/servicemenus/unimount-dolphin.desktop
install -Dm644 ${LINUX_DIR}/system/filemanager/unimount-mount-ro.nemo_action %{buildroot}/usr/share/nemo/actions/unimount-mount-ro.nemo_action
install -Dm644 ${LINUX_DIR}/system/filemanager/unimount-mount-cow.nemo_action %{buildroot}/usr/share/nemo/actions/unimount-mount-cow.nemo_action
install -Dm644 ${LINUX_DIR}/crates/unimount-app/icons/128x128.png %{buildroot}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
install -Dm644 ${LINUX_DIR}/crates/unimount-app/icons/32x32.png %{buildroot}/usr/share/icons/hicolor/32x32/apps/com.mosyans.UniMount.png
mkdir -p %{buildroot}/usr/share/man/man1 %{buildroot}/usr/share/bash-completion/completions %{buildroot}/usr/share/zsh/site-functions %{buildroot}/usr/share/fish/vendor_completions.d
if [ -f ${REPO_ROOT}/docs/unimount.1 ]; then
  gzip -c ${REPO_ROOT}/docs/unimount.1 > %{buildroot}/usr/share/man/man1/unimount.1.gz
fi
${COMP_BIN} completions bash > %{buildroot}/usr/share/bash-completion/completions/unimount
${COMP_BIN} completions zsh > %{buildroot}/usr/share/zsh/site-functions/_unimount
${COMP_BIN} completions fish > %{buildroot}/usr/share/fish/vendor_completions.d/unimount.fish

%post
mkdir -p /var/lib/unimount /run/unimount
chmod 0755 /var/lib/unimount /run/unimount
command -v udevadm >/dev/null 2>&1 && udevadm control --reload-rules >/dev/null 2>&1 || true
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now unimountd.service >/dev/null 2>&1 || true
  systemctl try-restart unimountd.service >/dev/null 2>&1 || true
elif [ -x /etc/init.d/unimountd ]; then
  command -v chkconfig >/dev/null 2>&1 && chkconfig --add unimountd >/dev/null 2>&1 && chkconfig unimountd on >/dev/null 2>&1 || true
  /etc/init.d/unimountd restart >/dev/null 2>&1 || /etc/init.d/unimountd start >/dev/null 2>&1 || true
fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true

%preun
if [ "\$1" -eq 0 ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now unimountd.service >/dev/null 2>&1 || true
  elif [ -x /etc/init.d/unimountd ]; then
    /etc/init.d/unimountd stop >/dev/null 2>&1 || true
    command -v chkconfig >/dev/null 2>&1 && chkconfig --del unimountd >/dev/null 2>&1 || true
  fi
fi

%postun
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
command -v udevadm >/dev/null 2>&1 && udevadm control --reload-rules >/dev/null 2>&1 || true
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true

%files
/usr/bin/unimount
/usr/bin/unimountd
/usr/bin/unimount-webui
${GUI_FILES_BLOCK}
/usr/lib/systemd/system/unimountd.service
/etc/init.d/unimountd
/usr/share/polkit-1/actions/com.mosyans.unimount.policy
/usr/share/applications/com.mosyans.UniMount.desktop
/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
/usr/share/mime/packages/unimount-images.xml
/usr/lib/udev/rules.d/99-unimount.rules
/usr/share/unimount/install-deps.sh
/usr/share/unimount/scripts/build-freebsd-bridge.sh
/usr/share/unimount/scripts/build-apfs-fuse-linux.sh
/usr/share/unimount/scripts/build-fuse-ufs2-ng-linux.sh
/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
/usr/share/icons/hicolor/32x32/apps/com.mosyans.UniMount.png
/usr/share/icons/hicolor/scalable/devices/unimount-disk-rw.svg
/usr/share/icons/hicolor/scalable/devices/unimount-disk-ro.svg
/usr/share/icons/hicolor/scalable/devices/unimount-disk-cow.svg
/usr/share/icons/hicolor/scalable/places/unimount-disk-rw.svg
/usr/share/icons/hicolor/scalable/places/unimount-disk-ro.svg
/usr/share/icons/hicolor/scalable/places/unimount-disk-cow.svg
/usr/share/icons/hicolor/48x48/places/unimount-disk-rw.png
/usr/share/icons/hicolor/48x48/places/unimount-disk-ro.png
/usr/share/icons/hicolor/48x48/places/unimount-disk-cow.png
/usr/share/icons/hicolor/128x128/places/unimount-disk-rw.png
/usr/share/icons/hicolor/128x128/places/unimount-disk-ro.png
/usr/share/icons/hicolor/128x128/places/unimount-disk-cow.png
/usr/share/icons/hicolor/scalable/emblems/emblem-unimount-rw.svg
/usr/share/icons/hicolor/scalable/emblems/emblem-unimount-ro.svg
/usr/share/icons/hicolor/scalable/emblems/emblem-unimount-cow.svg
/usr/share/icons/hicolor/48x48/emblems/emblem-unimount-rw.png
/usr/share/icons/hicolor/48x48/emblems/emblem-unimount-ro.png
/usr/share/icons/hicolor/48x48/emblems/emblem-unimount-cow.png
/usr/share/kio/servicemenus/unimount-dolphin.desktop
/usr/share/nemo/actions/unimount-mount-ro.nemo_action
/usr/share/nemo/actions/unimount-mount-cow.nemo_action
/usr/share/man/man1/unimount.1.gz
/usr/share/bash-completion/completions/unimount
/usr/share/zsh/site-functions/_unimount
/usr/share/fish/vendor_completions.d/unimount.fish
EOF

  rpmbuild \
    --define "_topdir ${TOP_DIR}" \
    --define "_tmppath ${TOP_DIR}/tmp" \
    --define "_dbpath ${TOP_DIR}/rpmdb" \
    --target "${RPM_ARCH}" \
    -bb "${TOP_DIR}/SPECS/${PKG_NAME}.spec"
  cp "${TOP_DIR}/RPMS/${RPM_ARCH}"/*.rpm "${OUT_DIR}/${PKG_NAME}-${VERSION}-1.${RPM_ARCH}.rpm"
  echo "[RPM] Built ${OUT_DIR}/${PKG_NAME}-${VERSION}-1.${RPM_ARCH}.rpm"
}

build_rpm_variant "unimount-core" 0

if [[ "${RPM_ARCH}" == "x86_64" || "${RPM_ARCH}" == "aarch64" ]] && [[ -f "${GUI_BIN_DIR}/unimount-gui" ]]; then
  build_rpm_variant "unimount" 1
fi
