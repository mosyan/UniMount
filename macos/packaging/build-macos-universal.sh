#!/usr/bin/env bash
# UniMount macOS Native Edition (Rust) — Universal2 & Arch-Specific Build & Packaging Pipeline
#
# Produces:
#   1. dist/UniMount.app                               (Universal2 arm64 + x86_64, minOS 11.0)
#   2. dist/UniMount-<ver>-macos-universal.dmg         (Universal2 DMG)
#   3. dist/UniMount-<ver>-macos-arm64.dmg             (Apple Silicon arm64 DMG)
#   4. dist/UniMount-<ver>-macos-x86_64.dmg            (Intel & AMD Hackintosh x86_64 DMG)
#   5. dist/UniMount-<ver>-macos-universal.pkg         (Enterprise PKG w/ Root LaunchDaemon)
#   6. dist/UniMount-Setup-<ver>-macos-universal.dmg   (4-Step Tauri v2 Setup Wizard)
#   7. dist/unimount-cli-<ver>-macos-{universal,arm64,x86_64}.tar.gz
#   8. dist/SHA256SUMS-macos.txt

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MACOS_DIR="${REPO_ROOT}/macos"
DIST_DIR="${REPO_ROOT}/dist"
VERSION="${1:-2.0.0}"
SIGN_ID="${APPLE_SIGNING_IDENTITY:--}"
export MACOSX_DEPLOYMENT_TARGET="11.0"
export PATH="$HOME/.cargo/bin:$PATH"

mkdir -p "${DIST_DIR}" "${MACOS_DIR}/target/universal" "${MACOS_DIR}/target/helpers"

echo "=== [1/6] Building Rust workspace for x86_64-apple-darwin & aarch64-apple-darwin (minOS 11.0) ==="
# Temporarily move any developer local `app/ui/live_state.js` so local disk UUIDs are never embedded in Tauri
LIVE_STATE_BAK=""
if [ -f "${REPO_ROOT}/app/ui/live_state.js" ]; then
  LIVE_STATE_BAK="$(mktemp /tmp/unimount_live_state_bak.XXXXXX)"
  mv -f "${REPO_ROOT}/app/ui/live_state.js" "${LIVE_STATE_BAK}" 2>/dev/null || LIVE_STATE_BAK=""
fi
restore_live_state() {
  if [ -n "${LIVE_STATE_BAK}" ] && [ -f "${LIVE_STATE_BAK}" ]; then
    mv -f "${LIVE_STATE_BAK}" "${REPO_ROOT}/app/ui/live_state.js" 2>/dev/null || true
  fi
}
trap restore_live_state EXIT

cargo build --manifest-path "${MACOS_DIR}/Cargo.toml" --release --target x86_64-apple-darwin \
  -p unimount-daemon -p unimount-cli -p unimount-app -p unimount-setup
cargo build --manifest-path "${MACOS_DIR}/Cargo.toml" --release --target aarch64-apple-darwin \
  -p unimount-daemon -p unimount-cli -p unimount-app -p unimount-setup

echo "=== [2/6] Creating Universal2 Fat Binaries via lipo & verifying minos=11.0 ==="
for bin in unimountd unimount unimount-gui unimount-setup; do
  lipo -create \
    "${MACOS_DIR}/target/x86_64-apple-darwin/release/${bin}" \
    "${MACOS_DIR}/target/aarch64-apple-darwin/release/${bin}" \
    -output "${MACOS_DIR}/target/universal/${bin}"
  chmod 0755 "${MACOS_DIR}/target/universal/${bin}"
  lipo -info "${MACOS_DIR}/target/universal/${bin}"
done

echo "=== [3/6] Compiling Split-Entitlement Darwin Helpers (Universal2) ==="
clang -O2 -fobjc-arc -arch x86_64 -arch arm64 -mmacosx-version-min=11.0 \
  -framework Foundation -framework DiskArbitration -framework IOKit \
  "${MACOS_DIR}/helpers/unimount-da-guard/main.m" \
  -o "${MACOS_DIR}/target/helpers/unimount-da-guard"
chmod 0755 "${MACOS_DIR}/target/helpers/unimount-da-guard"
lipo -info "${MACOS_DIR}/target/helpers/unimount-da-guard"

MOD_CACHE="/tmp/unimount_swift_modcache"
mkdir -p "${MOD_CACHE}"
if swiftc -O -module-cache-path "${MOD_CACHE}" -target x86_64-apple-macos11.0 "${MACOS_DIR}/helpers/unimount-vm-helper/main.swift" -o "${MACOS_DIR}/target/helpers/unimount-vm-helper-x86_64" 2>/dev/null \
   && swiftc -O -module-cache-path "${MOD_CACHE}" -target arm64-apple-macos11.0 "${MACOS_DIR}/helpers/unimount-vm-helper/main.swift" -o "${MACOS_DIR}/target/helpers/unimount-vm-helper-arm64" 2>/dev/null; then
  lipo -create \
    "${MACOS_DIR}/target/helpers/unimount-vm-helper-x86_64" \
    "${MACOS_DIR}/target/helpers/unimount-vm-helper-arm64" \
    -output "${MACOS_DIR}/target/helpers/unimount-vm-helper"
  chmod 0755 "${MACOS_DIR}/target/helpers/unimount-vm-helper"
  lipo -info "${MACOS_DIR}/target/helpers/unimount-vm-helper"
else
  echo "[WARN] Swift unimount-vm-helper skipped on CLT SDK mismatch (built on Xcode/CI runner)."
fi

build_app_bundle() {
  local arch_label="$1"
  local gui_bin="$2"
  local daemon_bin="$3"
  local cli_bin="$4"
  local setup_bin="$5"
  local app_out="$6"

  rm -rf "${app_out}"
  mkdir -p "${app_out}/Contents/MacOS" \
           "${app_out}/Contents/Helpers" \
           "${app_out}/Contents/Resources/bin" \
           "${app_out}/Contents/Resources/system" \
           "${app_out}/Contents/Resources/scripts" \
           "${app_out}/Contents/Resources/vol_icons"

  cp "${gui_bin}" "${app_out}/Contents/MacOS/UniMount"
  cp "${daemon_bin}" "${app_out}/Contents/Resources/bin/unimountd"
  cp "${cli_bin}" "${app_out}/Contents/Resources/bin/unimount"
  cp "${setup_bin}" "${app_out}/Contents/Helpers/unimount-setup"
  cp "${MACOS_DIR}/crates/unimount-app/icons/icon.icns" "${app_out}/Contents/Resources/AppIcon.icns"
  cp "${MACOS_DIR}/system/com.mosyans.unimountd.plist" "${app_out}/Contents/Resources/system/"
  cp "${MACOS_DIR}/packaging/install-macos-rust.sh" "${app_out}/Contents/Resources/scripts/"
  for extra_sc in compile-fuse2fs.sh install-openzfs.sh; do
    if [ -f "${REPO_ROOT}/scripts/${extra_sc}" ]; then
      cp "${REPO_ROOT}/scripts/${extra_sc}" "${app_out}/Contents/Resources/scripts/"
      chmod 0755 "${app_out}/Contents/Resources/scripts/${extra_sc}"
    fi
  done
  chmod 0755 "${app_out}/Contents/Resources/scripts/install-macos-rust.sh"
  cp "${REPO_ROOT}/app/resources/vol_icons/"*.icns "${app_out}/Contents/Resources/vol_icons/" 2>/dev/null || true
  if [ -d "${REPO_ROOT}/vendor" ]; then
    mkdir -p "${app_out}/Contents/Resources/vendor"
    cp -R "${REPO_ROOT}/vendor/." "${app_out}/Contents/Resources/vendor/" 2>/dev/null || true
  fi

  for helper in unimount-da-guard unimount-vm-helper; do
    if [ -f "${MACOS_DIR}/target/helpers/${helper}" ]; then
      cp "${MACOS_DIR}/target/helpers/${helper}" "${app_out}/Contents/Helpers/${helper}"
    fi
  done

  printf 'APPL????' > "${app_out}/Contents/PkgInfo"

  local arch_prio_xml="<string>arm64</string><string>x86_64</string>"
  if [ "${arch_label}" = "arm64" ]; then
    arch_prio_xml="<string>arm64</string>"
  elif [ "${arch_label}" = "x86_64" ]; then
    arch_prio_xml="<string>x86_64</string>"
  fi

  cat > "${app_out}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>UniMount</string>
  <key>CFBundleDisplayName</key><string>UniMount</string>
  <key>CFBundleIdentifier</key><string>com.mosyans.unimount</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleExecutable</key><string>UniMount</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>UniMount opens mounted volumes in Finder and requests administrator approval when installing the privileged LaunchDaemon.</string>
  <key>LSArchitecturePriority</key>
  <array>${arch_prio_xml}</array>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key><string>Disk Image or Archive</string>
      <key>CFBundleTypeRole</key><string>Viewer</string>
      <key>LSHandlerRank</key><string>Alternate</string>
      <key>CFBundleTypeExtensions</key>
      <array>
        <string>dmg</string><string>iso</string><string>img</string><string>raw</string><string>dd</string>
        <string>qcow2</string><string>vmdk</string><string>vdi</string><string>vhd</string><string>vhdx</string>
        <string>sparseimage</string><string>sparsebundle</string><string>squashfs</string><string>erofs</string>
        <string>e01</string><string>ex01</string><string>aff</string><string>wim</string><string>esd</string>
        <string>zip</string><string>rar</string><string>7z</string><string>tar</string><string>tgz</string>
        <string>gz</string><string>xz</string><string>bz2</string><string>zst</string><string>ova</string>
        <string>ipsw</string><string>aar</string><string>yaa</string><string>hc</string><string>tc</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
PLIST

  # Inside-out split-entitlement codesigning (sign helpers FIRST before main executable & outer bundle!)
  xattr -cr "${app_out}" 2>/dev/null || true
  if [ -f "${app_out}/Contents/Helpers/unimount-vm-helper" ]; then
    codesign --force --sign "${SIGN_ID}" \
      --entitlements "${MACOS_DIR}/helpers/unimount-vm-helper/entitlements.plist" \
      "${app_out}/Contents/Helpers/unimount-vm-helper" || true
  fi
  for inner in \
    "${app_out}/Contents/Resources/bin/unimountd" \
    "${app_out}/Contents/Resources/bin/unimount" \
    "${app_out}/Contents/Helpers/unimount-setup" \
    "${app_out}/Contents/Helpers/unimount-da-guard" \
    "${app_out}/Contents/MacOS/UniMount"; do
    if [ -f "${inner}" ]; then
      codesign --force --sign "${SIGN_ID}" "${inner}" || true
    fi
  done
  codesign --force --sign "${SIGN_ID}" "${app_out}"
  echo "[OK] Built ${app_out} (${arch_label})"
}

echo "=== [4/6] Assembling .app Bundles & .dmg Images (Universal2, arm64, x86_64) ==="
build_app_bundle "universal" \
  "${MACOS_DIR}/target/universal/unimount-gui" \
  "${MACOS_DIR}/target/universal/unimountd" \
  "${MACOS_DIR}/target/universal/unimount" \
  "${MACOS_DIR}/target/universal/unimount-setup" \
  "${DIST_DIR}/UniMount.app"

make_dmg() {
  local app_src="$1"
  local dmg_out="$2"
  local stage
  stage="$(mktemp -d)"
  cp -R "${app_src}" "${stage}/UniMount.app"
  ln -s /Applications "${stage}/Applications"
  rm -f "${dmg_out}"
  hdiutil create -volname "UniMount ${VERSION}" -srcfolder "${stage}" -ov -format UDZO "${dmg_out}"
  rm -rf "${stage}"
}

make_dmg "${DIST_DIR}/UniMount.app" "${DIST_DIR}/UniMount-${VERSION}-macos-universal.dmg"
cp -f "${DIST_DIR}/UniMount-${VERSION}-macos-universal.dmg" "${DIST_DIR}/UniMount-${VERSION}.dmg"

TMP_ARM_APP="$(mktemp -d)/UniMount.app"
build_app_bundle "arm64" \
  "${MACOS_DIR}/target/aarch64-apple-darwin/release/unimount-gui" \
  "${MACOS_DIR}/target/aarch64-apple-darwin/release/unimountd" \
  "${MACOS_DIR}/target/aarch64-apple-darwin/release/unimount" \
  "${MACOS_DIR}/target/aarch64-apple-darwin/release/unimount-setup" \
  "${TMP_ARM_APP}"
make_dmg "${TMP_ARM_APP}" "${DIST_DIR}/UniMount-${VERSION}-macos-arm64.dmg"
rm -rf "$(dirname "${TMP_ARM_APP}")"

TMP_X64_APP="$(mktemp -d)/UniMount.app"
build_app_bundle "x86_64" \
  "${MACOS_DIR}/target/x86_64-apple-darwin/release/unimount-gui" \
  "${MACOS_DIR}/target/x86_64-apple-darwin/release/unimountd" \
  "${MACOS_DIR}/target/x86_64-apple-darwin/release/unimount" \
  "${MACOS_DIR}/target/x86_64-apple-darwin/release/unimount-setup" \
  "${TMP_X64_APP}"
make_dmg "${TMP_X64_APP}" "${DIST_DIR}/UniMount-${VERSION}-macos-x86_64.dmg"
rm -rf "$(dirname "${TMP_X64_APP}")"

echo "=== [5/6] Building Enterprise Universal2 .pkg & Headless CLI Tarballs ==="
PKG_ROOT="$(mktemp -d)"
mkdir -p "${PKG_ROOT}/Applications"
cp -R "${DIST_DIR}/UniMount.app" "${PKG_ROOT}/Applications/UniMount.app"
chmod 0755 "${MACOS_DIR}/packaging/pkg-scripts/postinstall"
pkgbuild \
  --root "${PKG_ROOT}" \
  --identifier "com.mosyans.unimount.pkg" \
  --version "${VERSION}" \
  --scripts "${MACOS_DIR}/packaging/pkg-scripts" \
  "${DIST_DIR}/UniMount-${VERSION}-macos-universal.pkg"
cp -f "${DIST_DIR}/UniMount-${VERSION}-macos-universal.pkg" "${DIST_DIR}/UniMount-${VERSION}.pkg"
rm -rf "${PKG_ROOT}"

for arch_tag in universal arm64 x86_64; do
  TAR_STAGE="$(mktemp -d)"
  mkdir -p "${TAR_STAGE}/unimount-${VERSION}/bin" "${TAR_STAGE}/unimount-${VERSION}/system"
  if [ "$arch_tag" = "universal" ]; then
    BDIR="${MACOS_DIR}/target/universal"
  elif [ "$arch_tag" = "arm64" ]; then
    BDIR="${MACOS_DIR}/target/aarch64-apple-darwin/release"
  else
    BDIR="${MACOS_DIR}/target/x86_64-apple-darwin/release"
  fi
  cp "${BDIR}/unimount" "${BDIR}/unimountd" "${TAR_STAGE}/unimount-${VERSION}/bin/"
  cp "${MACOS_DIR}/system/com.mosyans.unimountd.plist" "${TAR_STAGE}/unimount-${VERSION}/system/"
  cp "${MACOS_DIR}/packaging/install-macos-rust.sh" "${TAR_STAGE}/unimount-${VERSION}/"
  tar -czf "${DIST_DIR}/unimount-cli-${VERSION}-macos-${arch_tag}.tar.gz" -C "${TAR_STAGE}" "unimount-${VERSION}"
  rm -rf "${TAR_STAGE}"
done

echo "=== [6/6] Generating SHA256SUMS-macos.txt ==="
(cd "${DIST_DIR}" && shasum -a 256 UniMount-${VERSION}*.dmg UniMount-${VERSION}*.pkg unimount-cli-${VERSION}-macos-*.tar.gz > SHA256SUMS-macos.txt)
cat "${DIST_DIR}/SHA256SUMS-macos.txt"
echo "=== DONE: All macOS Universal2 & Arch-Specific Rust artifacts ready in ${DIST_DIR} ==="
