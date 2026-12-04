#!/usr/bin/env bash
# =============================================================================
# UniMount WHPX Micro-Linux Image Builder (100% Legal Open-Source, 0% WSL2)
#
# Rootless & Docker-free: downloads official Alpine Linux `linux-lts` kernel
# + GPLv2/GPLv3/MIT packages over HTTPS, prunes unneeded GPU/sound/WiFi drivers,
# and packs a compact `vmlinuz` + `initramfs.cpio.gz` for:
#   `%ProgramData%\UniMount\whpx-vm\`
#
# Included Filesystems & Tools:
# - Apple HFS+ / HFSX (R/W & R/O): Linux mainline `hfsplus` + `hfs` (GPLv2)
# - Apple APFS (R/O + FileVault): `apfs-fuse` (GPLv3) if available
# - Linux EXT2/3/4, Btrfs, XFS, F2FS, FreeBSD UFS2, Haiku BFS: mainline kernel (GPLv2)
# - Linux LUKS / LUKS2: `cryptsetup` + `dm-crypt` (GPLv2)
# - Host Share Bridge: Samba `smbd` SMB2/SMB3 (GPLv3)
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/dist}"
ALPINE_VER="${ALPINE_VER:-v3.21}"
ARCH="${ARCH:-x86_64}"
MIRROR="https://dl-cdn.alpinelinux.org/alpine/${ALPINE_VER}"

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d /tmp/unimount-whpx-build.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "================================================================="
echo " UniMount WHPX Micro-Linux Builder (Alpine ${ALPINE_VER} ${ARCH})"
echo " Output: ${OUT_DIR}"
echo "================================================================="

ROOTFS="${WORK_DIR}/rootfs"
mkdir -p "$ROOTFS"

echo "[1/5] Fetching official Alpine APKINDEX & apk-tools-static..."
curl -fsSL "${MIRROR}/main/${ARCH}/APKINDEX.tar.gz" -o "${WORK_DIR}/main_index.tar.gz"
tar -xzf "${WORK_DIR}/main_index.tar.gz" -C "${WORK_DIR}" APKINDEX

APK_STATIC_VER=$(awk '
  /^P:apk-tools-static$/ { f=1; next }
  f && /^V:/ { print substr($0,3); exit }
  /^$/ { f=0 }
' "${WORK_DIR}/APKINDEX")

if [ -z "$APK_STATIC_VER" ]; then
  echo "ERROR: Could not resolve apk-tools-static version." >&2
  exit 1
fi

curl -fsSL "${MIRROR}/main/${ARCH}/apk-tools-static-${APK_STATIC_VER}.apk" -o "${WORK_DIR}/apk-static.apk"
tar -xzf "${WORK_DIR}/apk-static.apk" -C "${WORK_DIR}" sbin/apk.static
APK_BIN="${WORK_DIR}/sbin/apk.static"
chmod +x "$APK_BIN"

echo "[2/5] Installing Alpine linux-lts kernel, filesystem utilities, cryptsetup & Samba (rootless --no-scripts)..."
"$APK_BIN" \
  --arch "$ARCH" \
  -X "${MIRROR}/main" \
  -X "${MIRROR}/community" \
  -U --allow-untrusted --no-scripts \
  --root "$ROOTFS" \
  --initdb \
  add \
    alpine-baselayout \
    busybox \
    linux-firmware-none \
    linux-lts \
    kmod \
    iproute2 \
    util-linux \
    e2fsprogs \
    cryptsetup \
    fuse3 \
    samba-server \
    samba-common-tools

for opt_pkg in hfsprogs btrfs-progs xfsprogs f2fs-tools apfs-fuse; do
  "$APK_BIN" \
    --arch "$ARCH" \
    -X "${MIRROR}/main" \
    -X "${MIRROR}/community" \
    --allow-untrusted --no-scripts \
    --root "$ROOTFS" \
    add "$opt_pkg" 2>/dev/null && echo "  [+] Added optional package: $opt_pkg" || echo "  [~] Skipped optional package: $opt_pkg"
done

echo "[3/5] Extracting Linux kernel (vmlinuz) & verifying filesystem modules..."
KERNEL_SRC="$(ls "${ROOTFS}"/boot/vmlinuz-* | head -n 1)"
if [ ! -f "$KERNEL_SRC" ]; then
  echo "ERROR: vmlinuz not found in rootfs/boot" >&2
  exit 1
fi
cp "$KERNEL_SRC" "${OUT_DIR}/vmlinuz"

KVER="$(ls "${ROOTFS}/lib/modules" | head -n 1)"
MOD_BASE="${ROOTFS}/lib/modules/${KVER}/kernel"
echo "  Kernel version: ${KVER}"
for check_fs in hfsplus hfs ext4 btrfs xfs f2fs ufs befs fuse; do
  if find "${MOD_BASE}/fs" -name "*${check_fs}*.ko*" 2>/dev/null | grep -q .; then
    echo "  [OK] Kernel module present: ${check_fs}"
  else
    echo "  [--] Kernel module not in tree: ${check_fs}"
  fi
done

echo "[4/5] Pruning unneeded GPU/sound/wireless/media drivers & installing /init..."
rm -rf \
  "${ROOTFS}/boot" \
  "${ROOTFS}/lib/firmware" \
  "${ROOTFS}/usr/share/man" \
  "${ROOTFS}/usr/share/doc" \
  "${ROOTFS}/var/cache/apk" \
  "${ROOTFS}/usr/include" \
  "${MOD_BASE}/drivers/gpu" \
  "${MOD_BASE}/drivers/media" \
  "${MOD_BASE}/drivers/net/wireless" \
  "${MOD_BASE}/drivers/net/ethernet" \
  "${MOD_BASE}/drivers/infiniband" \
  "${MOD_BASE}/drivers/isdn" \
  "${MOD_BASE}/drivers/bluetooth" \
  "${MOD_BASE}/drivers/staging" \
  "${MOD_BASE}/drivers/usb" \
  "${MOD_BASE}/drivers/hid" \
  "${MOD_BASE}/drivers/input" \
  "${MOD_BASE}/drivers/hwmon" \
  "${MOD_BASE}/drivers/iio" \
  "${MOD_BASE}/drivers/nfc" \
  "${MOD_BASE}/drivers/scsi" \
  "${MOD_BASE}/sound"

cp "${SCRIPT_DIR}/init" "${ROOTFS}/init"
chmod 0755 "${ROOTFS}/init"
ln -sf /bin/busybox "${ROOTFS}/bin/sh" 2>/dev/null || true

if command -v depmod >/dev/null 2>&1; then
  depmod -b "$ROOTFS" "$KVER" 2>/dev/null || true
fi

echo "[5/5] Packing compressed initramfs.cpio.gz (root-owned uid=0/gid=0)..."
python3 - "$ROOTFS" "${OUT_DIR}/initramfs.cpio.gz" << 'PYCPIO'
import gzip, os, stat, sys

root = os.path.abspath(sys.argv[1])
out_path = sys.argv[2]

def cpio_entry(name, mode, size, data=b"", ino=1, nlink=1):
    name_b = name.encode("utf-8") + b"\x00"
    hdr = (
        "070701"
        f"{ino:08x}"
        f"{mode:08x}"
        f"{0:08x}"       # uid=0 (root)
        f"{0:08x}"       # gid=0 (root)
        f"{nlink:08x}"
        f"{0:08x}"       # mtime
        f"{size:08x}"
        f"{0:08x}{0:08x}" # dev major/minor
        f"{0:08x}{0:08x}" # rdev major/minor
        f"{len(name_b):08x}"
        f"{0:08x}"       # checksum
    ).encode("ascii")
    out = bytearray(hdr + name_b)
    while len(out) % 4 != 0:
        out.append(0)
    if data:
        out.extend(data)
        while len(out) % 4 != 0:
            out.append(0)
    return bytes(out)

ino = 1
with gzip.open(out_path, "wb", compresslevel=6) as gz:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir != ".":
            st = os.lstat(dirpath)
            mode = stat.S_IFDIR | (stat.S_IMODE(st.st_mode) | 0o755)
            gz.write(cpio_entry(rel_dir, mode, 0, ino=ino, nlink=2))
            ino += 1
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full).encode("utf-8")
                gz.write(cpio_entry(rel, stat.S_IFLNK | 0o777, len(target), target, ino=ino))
                ino += 1
            elif stat.S_ISREG(st.st_mode):
                with open(full, "rb") as f:
                    data = f.read()
                mode = stat.S_IFREG | stat.S_IMODE(st.st_mode)
                gz.write(cpio_entry(rel, mode, len(data), data, ino=ino))
                ino += 1
    gz.write(cpio_entry("TRAILER!!!", 0, 0, ino=0, nlink=1))
PYCPIO

echo "================================================================="
ls -lh "${OUT_DIR}/vmlinuz" "${OUT_DIR}/initramfs.cpio.gz"
sha256sum "${OUT_DIR}/vmlinuz" "${OUT_DIR}/initramfs.cpio.gz" > "${OUT_DIR}/SHA256SUMS.txt"
cat "${OUT_DIR}/SHA256SUMS.txt"
echo "WHPX_IMAGE_BUILT_OK"
