#!/usr/bin/env bash
# Build native Fedora/RHEL/Rocky/Alma/openSUSE `.rpm` package via rpmbuild
set -euo pipefail

VERSION="${1:-1.0.0}"
RAW_ARCH="${2:-$(uname -m)}"
case "$RAW_ARCH" in
  amd64|x86_64) RPM_ARCH="x86_64" ;;
  arm64|aarch64) RPM_ARCH="aarch64" ;;
  *) RPM_ARCH="$RAW_ARCH" ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
BIN_DIR="${LINUX_DIR}/target/release"
OUT_DIR="${LINUX_DIR}/packaging/out"
TOP_DIR="${LINUX_DIR}/packaging/work/rpmbuild_${RPM_ARCH}"

rm -rf "${TOP_DIR}"
mkdir -p "${TOP_DIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,tmp,rpmdb} "${OUT_DIR}"

cat > "${TOP_DIR}/SPECS/unimount.spec" <<EOF
Name:           unimount
Version:        ${VERSION}
Release:        1%{?dist}
Summary:        Universal Partition Mounter, Forensic 0-Bit Write-Blocker & Disk Image Engine
License:        MIT
URL:            https://github.com/mosyans/UniMount
Requires:       fuse3, util-linux
Recommends:     ntfs-3g, exfatprogs, e2fsprogs, cryptsetup, qemu-img, smartmontools, lsof

%define _build_id_links none

%description
Native Rust universal partition mounter, kernel BLKROSET 0-bit write-blocker,
unified dm-crypt unlocker (LUKS2/BitLocker/VeraCrypt), zero-copy Loop/QEMU-NBD
disk image & CoW overlay engine, and 60s pre-shutdown multi-boot protection daemon.

%install
install -Dm755 ${BIN_DIR}/unimount %{buildroot}/usr/bin/unimount
install -Dm755 ${BIN_DIR}/unimountd %{buildroot}/usr/bin/unimountd
if [ -f ${BIN_DIR}/unimount-gui ]; then
  install -Dm755 ${BIN_DIR}/unimount-gui %{buildroot}/usr/bin/unimount-gui
fi
if [ -f ${BIN_DIR}/unimount-setup ]; then
  install -Dm755 ${BIN_DIR}/unimount-setup %{buildroot}/usr/bin/unimount-setup
fi
install -Dm644 ${LINUX_DIR}/system/systemd/unimountd.service %{buildroot}/usr/lib/systemd/system/unimountd.service
install -Dm644 ${LINUX_DIR}/system/polkit/com.mosyans.unimount.policy %{buildroot}/usr/share/polkit-1/actions/com.mosyans.unimount.policy
install -Dm644 ${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop %{buildroot}/usr/share/applications/com.mosyans.UniMount.desktop
install -Dm644 ${LINUX_DIR}/system/desktop/com.mosyans.UniMount.metainfo.xml %{buildroot}/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
install -Dm644 ${LINUX_DIR}/system/mime/unimount-images.xml %{buildroot}/usr/share/mime/packages/unimount-images.xml
install -Dm644 ${LINUX_DIR}/system/udev/99-unimount.rules %{buildroot}/etc/udev/rules.d/99-unimount.rules
install -Dm755 ${LINUX_DIR}/packaging/install-deps.sh %{buildroot}/usr/share/unimount/install-deps.sh
install -Dm644 ${LINUX_DIR}/crates/unimount-app/icons/128x128.png %{buildroot}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
mkdir -p %{buildroot}/usr/share/bash-completion/completions %{buildroot}/usr/share/zsh/site-functions %{buildroot}/usr/share/fish/vendor_completions.d
${BIN_DIR}/unimount completions bash > %{buildroot}/usr/share/bash-completion/completions/unimount
${BIN_DIR}/unimount completions zsh > %{buildroot}/usr/share/zsh/site-functions/_unimount
${BIN_DIR}/unimount completions fish > %{buildroot}/usr/share/fish/vendor_completions.d/unimount.fish

%post
mkdir -p /var/lib/unimount /run/unimount
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now unimountd.service >/dev/null 2>&1 || true
fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true

%preun
if [ "\$1" -eq 0 ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now unimountd.service >/dev/null 2>&1 || true
fi

%files
/usr/bin/unimount
/usr/bin/unimountd
/usr/bin/unimount-gui
/usr/bin/unimount-setup
/usr/lib/systemd/system/unimountd.service
/usr/share/polkit-1/actions/com.mosyans.unimount.policy
/usr/share/applications/com.mosyans.UniMount.desktop
/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml
/usr/share/mime/packages/unimount-images.xml
/etc/udev/rules.d/99-unimount.rules
/usr/share/unimount/install-deps.sh
/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png
/usr/share/bash-completion/completions/unimount
/usr/share/zsh/site-functions/_unimount
/usr/share/fish/vendor_completions.d/unimount.fish
EOF

rpmbuild \
  --define "_topdir ${TOP_DIR}" \
  --define "_tmppath ${TOP_DIR}/tmp" \
  --define "_dbpath ${TOP_DIR}/rpmdb" \
  --target "${RPM_ARCH}" \
  -bb "${TOP_DIR}/SPECS/unimount.spec"
cp "${TOP_DIR}/RPMS/${RPM_ARCH}"/*.rpm "${OUT_DIR}/unimount-${VERSION}-1.${RPM_ARCH}.rpm"
echo "[RPM] Built ${OUT_DIR}/unimount-${VERSION}-1.${RPM_ARCH}.rpm"
