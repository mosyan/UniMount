#!/bin/sh
# UniMount BSD Family Builder & Packager (FreeBSD, NetBSD, OpenBSD, DragonFly BSD)
# Produces:
#   - Portable tarball: unimount-<VER>-<OS>-<ARCH>.tar.xz
#   - FreeBSD/DragonFly native package (.pkg) when `pkg` is available
#   - SHA256SUMS-bsd.txt

set -eu

VER="${1:-2.0.0}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BSD_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${BSD_DIR}/packaging/out"
WORK_DIR="${BSD_DIR}/packaging/work"

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [ "${OS_RAW}" = "linux" ]; then
    HOST_TRIPLE="$(rustc -vV 2>/dev/null | awk '/^host:/{print $2}')"
    case "${HOST_TRIPLE}" in
        *freebsd*)   OS_RAW="freebsd" ;;
        *netbsd*)    OS_RAW="netbsd" ;;
        *openbsd*)   OS_RAW="openbsd" ;;
        *dragonfly*) OS_RAW="dragonfly" ;;
    esac
fi
ARCH_RAW="$(uname -m)"

echo "[unimount-bsd] Building UniMount v${VER} for ${OS_RAW}/${ARCH_RAW}..."
mkdir -p "${OUT_DIR}" "${WORK_DIR}"

cargo build --release --manifest-path "${BSD_DIR}/Cargo.toml" --workspace

if [ -f /usr/local/include/webkitgtk-4.1/webkit2/webkit2.h ]; then
    echo "[unimount-bsd] Building Tier-1 Luxury Native WebView Window (unimount-gui via GTK3 + WebKit2GTK 4.1)..."
    cc -std=c11 -O2 -Wall -Wextra \
        "${BSD_DIR}/helpers/unimount-bsd-webview.c" \
        -I/usr/local/include/webkitgtk-4.1 -I/usr/local/include/libsoup-3.0 \
        -I/usr/local/include/gtk-3.0 -I/usr/local/include/glib-2.0 -I/usr/local/lib/glib-2.0/include \
        -I/usr/local/include/pango-1.0 -I/usr/local/include/cairo -I/usr/local/include/gdk-pixbuf-2.0 \
        -I/usr/local/include/atk-1.0 -I/usr/local/include/harfbuzz \
        -L/usr/local/lib -Wl,-rpath,/usr/local/lib -lwebkit2gtk-4.1 -lgtk-3 -lgdk-3 -lgobject-2.0 -lglib-2.0 \
        -o "${BSD_DIR}/target/release/unimount-gui"
elif command -v pkg-config >/dev/null 2>&1 && pkg-config --cflags --libs webkit2gtk-4.1 >/dev/null 2>&1; then
    echo "[unimount-bsd] Building Tier-1 Luxury Native WebView Window (unimount-gui via pkg-config)..."
    cc -std=c11 -O2 -Wall -Wextra \
        "${BSD_DIR}/helpers/unimount-bsd-webview.c" \
        $(pkg-config --cflags --libs webkit2gtk-4.1) \
        -o "${BSD_DIR}/target/release/unimount-gui"
elif command -v pkg-config >/dev/null 2>&1 && pkg-config --cflags --libs gtk+-3.0 >/dev/null 2>&1; then
    echo "[unimount-bsd] Building native GTK3 Desktop Window (unimount-gui via pkg-config)..."
    cc -std=c11 -O2 -Wall -Wextra \
        "${BSD_DIR}/helpers/unimount-bsd-gtk.c" \
        $(pkg-config --cflags --libs gtk+-3.0) \
        -o "${BSD_DIR}/target/release/unimount-gui"
elif [ -f /usr/local/include/gtk-3.0/gtk/gtk.h ]; then
    echo "[unimount-bsd] Building native GTK3 Desktop Window (unimount-gui via /usr/local)..."
    cc -std=c11 -O2 -Wall -Wextra \
        "${BSD_DIR}/helpers/unimount-bsd-gtk.c" \
        -I/usr/local/include/gtk-3.0 -I/usr/local/include/glib-2.0 -I/usr/local/lib/glib-2.0/include \
        -I/usr/local/include/pango-1.0 -I/usr/local/include/cairo -I/usr/local/include/gdk-pixbuf-2.0 \
        -I/usr/local/include/atk-1.0 -I/usr/local/include/harfbuzz \
        -L/usr/local/lib -Wl,-rpath,/usr/local/lib -lgtk-3 -lgdk-3 -lgobject-2.0 -lglib-2.0 \
        -o "${BSD_DIR}/target/release/unimount-gui"
else
    echo "[unimount-bsd] GTK3 not found — building zero-WebKit portable launcher (unimount-gui)..."
    cc -std=c11 -O2 -Wall -Wextra -Werror \
        "${BSD_DIR}/helpers/unimount-bsd-gui.c" \
        -o "${BSD_DIR}/target/release/unimount-gui"
fi

STAGE="${WORK_DIR}/stage-${OS_RAW}-${ARCH_RAW}"
rm -rf "${STAGE}"
mkdir -p "${STAGE}/usr/local/bin" \
         "${STAGE}/usr/local/sbin" \
         "${STAGE}/usr/local/share/applications" \
         "${STAGE}/usr/local/share/icons/hicolor/scalable/places" \
         "${STAGE}/usr/local/share/icons/hicolor/scalable/emblems" \
         "${STAGE}/usr/local/share/icons/hicolor/256x256/apps" \
         "${STAGE}/usr/local/etc/rc.d" \
         "${STAGE}/usr/local/etc/devd"

cp "${BSD_DIR}/target/release/unimount" "${STAGE}/usr/local/bin/unimount"
cp "${BSD_DIR}/target/release/unimount-gui" "${STAGE}/usr/local/bin/unimount-gui"
cp "${BSD_DIR}/target/release/unimountd" "${STAGE}/usr/local/sbin/unimountd"
cp "${BSD_DIR}/system/unimount.desktop" "${STAGE}/usr/local/share/applications/unimount.desktop"
cp "${BSD_DIR}/system/icons/unimount-disk-rw.svg" "${STAGE}/usr/local/share/icons/hicolor/scalable/places/unimount-disk-rw.svg"
cp "${BSD_DIR}/system/icons/unimount-disk-ro.svg" "${STAGE}/usr/local/share/icons/hicolor/scalable/places/unimount-disk-ro.svg"
cp "${BSD_DIR}/system/icons/emblem-unimount-rw.svg" "${STAGE}/usr/local/share/icons/hicolor/scalable/emblems/emblem-unimount-rw.svg"
cp "${BSD_DIR}/system/icons/emblem-unimount-ro.svg" "${STAGE}/usr/local/share/icons/hicolor/scalable/emblems/emblem-unimount-ro.svg"
cp "${BSD_DIR}/../app/ui/logo.png" "${STAGE}/usr/local/share/icons/hicolor/256x256/apps/unimount.png"
cp "${BSD_DIR}/system/freebsd/rc.d/unimountd" "${STAGE}/usr/local/etc/rc.d/unimountd"
cp "${BSD_DIR}/system/freebsd/devd/unimount.conf" "${STAGE}/usr/local/etc/devd/unimount.conf"
chmod 755 "${STAGE}/usr/local/bin/unimount" \
          "${STAGE}/usr/local/bin/unimount-gui" \
          "${STAGE}/usr/local/sbin/unimountd" \
          "${STAGE}/usr/local/etc/rc.d/unimountd"

TARBALL="${OUT_DIR}/unimount-${VER}-${OS_RAW}-${ARCH_RAW}.tar.xz"
tar -cJf "${TARBALL}" -C "${STAGE}" .
echo "[unimount-bsd] Created portable tarball: ${TARBALL}"

if [ "${OS_RAW}" = "freebsd" ] || [ "${OS_RAW}" = "dragonfly" ]; then
    if command -v pkg >/dev/null 2>&1; then
        MANIFEST="${WORK_DIR}/+MANIFEST"
        cat > "${MANIFEST}" <<EOF
name: unimount
version: "${VER}"
origin: sysutils/unimount
comment: "Universal Multi-Filesystem Disk & Image Manager for BSD Family"
maintainer: "cipooel_4321@yahoo.com"
www: "https://github.com/mosyan/UniMount"
prefix: /usr/local
desc: "UniMount provides a hardened root daemon, CLI/TUI, Embedded Web Control Center, and native desktop launcher for UFS/ZFS/NTFS/EXT4/exFAT/HFS+/APFS on BSD."
files: {
  /usr/local/bin/unimount: "-",
  /usr/local/bin/unimount-gui: "-",
  /usr/local/sbin/unimountd: "-",
  /usr/local/etc/rc.d/unimountd: "-",
  /usr/local/etc/devd/unimount.conf: "-",
  /usr/local/share/applications/unimount.desktop: "-"
}
EOF
        pkg create -m "${WORK_DIR}" -r "${STAGE}" -o "${OUT_DIR}" || true
    fi
fi

(cd "${OUT_DIR}" && sha256 * > SHA256SUMS-bsd.txt 2>/dev/null || sha256sum * > SHA256SUMS-bsd.txt 2>/dev/null || true)
echo "[unimount-bsd] Packaging complete in ${OUT_DIR}"
