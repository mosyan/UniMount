#!/usr/bin/env bash
# Build native Debian/Ubuntu/Kali/Mint/Pop!_OS `.deb` package
set -euo pipefail

VERSION="${1:-1.0.0}"
RAW_ARCH="${2:-$(uname -m)}"
case "$RAW_ARCH" in
  x86_64|amd64) DEB_ARCH="amd64" ;;
  aarch64|arm64) DEB_ARCH="arm64" ;;
  *) DEB_ARCH="$RAW_ARCH" ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
BIN_DIR="${LINUX_DIR}/target/release"
OUT_DIR="${LINUX_DIR}/packaging/out"
WORK_DIR="${LINUX_DIR}/packaging/work/deb_${DEB_ARCH}"

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/DEBIAN" \
  "${WORK_DIR}/usr/bin" \
  "${WORK_DIR}/usr/lib/systemd/system" \
  "${WORK_DIR}/usr/share/polkit-1/actions" \
  "${WORK_DIR}/usr/share/applications" \
  "${WORK_DIR}/usr/share/metainfo" \
  "${WORK_DIR}/usr/share/mime/packages" \
  "${WORK_DIR}/usr/share/icons/hicolor/128x128/apps" \
  "${WORK_DIR}/usr/share/icons/hicolor/32x32/apps" \
  "${WORK_DIR}/usr/share/unimount" \
  "${WORK_DIR}/usr/share/man/man1" \
  "${WORK_DIR}/usr/share/bash-completion/completions" \
  "${WORK_DIR}/usr/share/zsh/site-functions" \
  "${WORK_DIR}/usr/share/fish/vendor_completions.d" \
  "${WORK_DIR}/etc/udev/rules.d" \
  "${OUT_DIR}"

install -m755 "${BIN_DIR}/unimount" "${WORK_DIR}/usr/bin/unimount"
install -m755 "${BIN_DIR}/unimountd" "${WORK_DIR}/usr/bin/unimountd"
[[ -f "${BIN_DIR}/unimount-gui" ]] && install -m755 "${BIN_DIR}/unimount-gui" "${WORK_DIR}/usr/bin/unimount-gui"
[[ -f "${BIN_DIR}/unimount-setup" ]] && install -m755 "${BIN_DIR}/unimount-setup" "${WORK_DIR}/usr/bin/unimount-setup"

install -m644 "${LINUX_DIR}/system/systemd/unimountd.service" "${WORK_DIR}/usr/lib/systemd/system/unimountd.service"
install -m644 "${LINUX_DIR}/system/polkit/com.mosyans.unimount.policy" "${WORK_DIR}/usr/share/polkit-1/actions/com.mosyans.unimount.policy"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.desktop" "${WORK_DIR}/usr/share/applications/com.mosyans.UniMount.desktop"
install -m644 "${LINUX_DIR}/system/desktop/com.mosyans.UniMount.metainfo.xml" "${WORK_DIR}/usr/share/metainfo/com.mosyans.UniMount.metainfo.xml"
install -m644 "${LINUX_DIR}/system/mime/unimount-images.xml" "${WORK_DIR}/usr/share/mime/packages/unimount-images.xml"
install -m644 "${LINUX_DIR}/system/udev/99-unimount.rules" "${WORK_DIR}/etc/udev/rules.d/99-unimount.rules"
install -m755 "${LINUX_DIR}/packaging/install-deps.sh" "${WORK_DIR}/usr/share/unimount/install-deps.sh"

install -m644 "${LINUX_DIR}/crates/unimount-app/icons/128x128.png" "${WORK_DIR}/usr/share/icons/hicolor/128x128/apps/com.mosyans.UniMount.png"
install -m644 "${LINUX_DIR}/crates/unimount-app/icons/32x32.png" "${WORK_DIR}/usr/share/icons/hicolor/32x32/apps/com.mosyans.UniMount.png"
[[ -f "${REPO_ROOT}/docs/unimount.1" ]] && gzip -c "${REPO_ROOT}/docs/unimount.1" > "${WORK_DIR}/usr/share/man/man1/unimount.1.gz"

"${BIN_DIR}/unimount" completions bash > "${WORK_DIR}/usr/share/bash-completion/completions/unimount"
"${BIN_DIR}/unimount" completions zsh > "${WORK_DIR}/usr/share/zsh/site-functions/_unimount"
"${BIN_DIR}/unimount" completions fish > "${WORK_DIR}/usr/share/fish/vendor_completions.d/unimount.fish"

INSTALLED_KB="$(du -sk "${WORK_DIR}" | awk '{print $1}')"

cat > "${WORK_DIR}/DEBIAN/control" <<EOF
Package: unimount
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Mochamad Syaiful Anwar <mosyans@users.noreply.github.com>
Homepage: https://github.com/mosyans/UniMount
Depends: libc6, fuse3 | fuse, util-linux, libwebkit2gtk-4.1-0, libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1
Recommends: ntfs-3g, exfatprogs, e2fsprogs, cryptsetup, qemu-utils, libarchive-tools, smartmontools, lsof, polkitd | policykit-1
Suggests: btrfs-progs, xfsprogs, hfsprogs, squashfuse, p7zip-full, ewf-tools, afflib-tools, zfsutils-linux
Description: Universal Partition Mounter, Forensic 0-Bit Write-Blocker & Disk Image Engine
 Native Rust universal partition mounter, kernel BLKROSET 0-bit write-blocker,
 unified dm-crypt unlocker (LUKS2/BitLocker/VeraCrypt), zero-copy Loop/QEMU-NBD
 disk image & CoW overlay engine, and 60s pre-shutdown multi-boot protection daemon.
EOF

cat > "${WORK_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/lib/unimount /run/unimount
chmod 0755 /var/lib/unimount /run/unimount
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now unimountd.service || true
fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
gtk-update-icon-cache -q /usr/share/icons/hicolor >/dev/null 2>&1 || true
EOF
chmod 755 "${WORK_DIR}/DEBIAN/postinst"

cat > "${WORK_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now unimountd.service || true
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
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
EOF
chmod 755 "${WORK_DIR}/DEBIAN/postrm"

OUT_DEB="${OUT_DIR}/unimount_${VERSION}_${DEB_ARCH}.deb"
chmod 0755 "${WORK_DIR}" "${WORK_DIR}/DEBIAN"
chmod 0644 "${WORK_DIR}/DEBIAN/control"
dpkg-deb --root-owner-group --build "${WORK_DIR}" "${OUT_DEB}"
echo "[DEB] Built ${OUT_DEB}"
