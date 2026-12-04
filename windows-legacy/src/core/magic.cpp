// =============================================================================
// 64KB Header + 512B Trailer Magic-Bytes Detector (C++17 — Windows XP SP3+)
// 100% parity with macOS unimountd.rb and Windows Modern Rust unimount-core.
// =============================================================================

#include "unimount_core.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

namespace unimount {

static bool match_bytes(const std::vector<uint8_t>& buf, size_t off,
                        const void* sig, size_t len) {
    return buf.size() >= off + len && std::memcmp(buf.data() + off, sig, len) == 0;
}

static std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

static bool ends_with(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() &&
           s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

MagicResult detect_image_magic(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f.is_open()) {
        return {"", "Directory / Not a file", "none"};
    }

    std::streamoff file_size = f.tellg();
    if (file_size < 0) file_size = 0;

    size_t head_len = static_cast<size_t>(std::min<std::streamoff>(file_size, 65536));
    std::vector<uint8_t> head(head_len);
    f.seekg(0, std::ios::beg);
    if (head_len > 0) {
        f.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head_len));
        head.resize(static_cast<size_t>(f.gcount()));
    }

    std::vector<uint8_t> tail;
    if (file_size >= 512) {
        tail.resize(512);
        f.seekg(file_size - 512, std::ios::beg);
        f.read(reinterpret_cast<char*>(tail.data()), 512);
        tail.resize(static_cast<size_t>(f.gcount()));
    }

    std::string low = to_lower(path);
    std::string ext;
    size_t dot = low.find_last_of('.');
    size_t slash = low.find_last_of("/\\");
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        ext = low.substr(dot + 1);
    }

    // 1. VM & Virtual Disk Images
    if (match_bytes(head, 0, "QFI\xFB", 4))
        return {"qcow2", "QEMU Copy-On-Write v2/v3 (QFI\\xfb)", "magic"};
    if (match_bytes(head, 0, "KDMV", 4) || match_bytes(head, 0, "# Disk DescriptorFile", 21))
        return {"vmdk", "VMware Virtual Disk (KDMV)", "magic"};
    if (match_bytes(head, 0, "<<< Oracle VM VirtualBox Disk Image >>>", 39) ||
        match_bytes(head, 0, "<<< Sun xVM VirtualBox Disk Image >>>", 37) ||
        match_bytes(head, 0x40, "\x7F\x10\xDA\xBE", 4))
        return {"vdi", "VirtualBox Disk Image (VDI)", "magic"};
    if (match_bytes(head, 0, "vhdxfile", 8))
        return {"vhdx", "Microsoft Hyper-V VHDX (vhdxfile)", "magic"};
    if (match_bytes(head, 0, "conectix", 8) || match_bytes(tail, 0, "conectix", 8))
        return {"vhd", "Microsoft Virtual Hard Disk (conectix)", "magic"};
    if (match_bytes(head, 0, "sprs", 4))
        return {"sparseimage", "Apple Sparse Disk Image (sprs)", "magic"};
    if (match_bytes(tail, 0, "koly", 4))
        return {"dmg", "Apple UDIF Disk Image (koly trailer)", "magic"};

    // 2. Forensic & Emulator Images
    if (match_bytes(head, 0, "EVF\x09\x0D\x0A\xFF\x00", 8))
        return {"e01", "EnCase Expert Witness E01 (EVF)", "magic"};
    if (match_bytes(head, 0, "EVF2\x0D\x0A\x81", 7))
        return {"ex01", "EnCase Ex01 (EVF2)", "magic"};
    if (match_bytes(head, 0, "AFF10", 5))
        return {"aff", "Advanced Forensic Format (AFF)", "magic"};
    if (match_bytes(head, 0, "MComprHD", 8))
        return {"chd", "MAME Compressed Hunks of Data (MComprHD)", "magic"};

    // 3. Linux Read-Only & Windows Imaging
    if (match_bytes(head, 0, "hsqs", 4) || match_bytes(head, 0, "sqsh", 4))
        return {"squashfs", "SquashFS Compressed Filesystem (hsqs/sqsh)", "magic"};
    if (match_bytes(head, 0x400, "\xE2\xE1\xF5\xE0", 4))
        return {"erofs", "Linux EROFS Filesystem", "magic"};
    if (match_bytes(head, 0, "MSWIM\x00\x00\x00", 8))
        return {"wim", "Microsoft Windows Imaging Format (MSWIM)", "magic"};

    // 4. Optical Discs
    if (match_bytes(head, 0x8001, "CD001", 5) ||
        match_bytes(head, 0x8801, "CD001", 5) ||
        match_bytes(head, 0x9001, "CD001", 5))
        return {"iso", "ISO 9660 Optical Disc Image (CD001)", "magic"};
    if (match_bytes(head, 0, "\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00", 12))
        return {"bin", "Raw Mode-2 Optical BIN Image", "magic"};

    // 5. Archives & Compound Packages
    if (match_bytes(head, 0x101, "ustar", 5))
        return {"tar", "POSIX TAR Archive (ustar)", "magic"};
    if (match_bytes(head, 0, "\x1F\x8B\x08", 3)) {
        std::string f_tag = (ends_with(low, ".tar.gz") || ends_with(low, ".tgz")) ? "tar.gz" : "gz";
        return {f_tag, "GZIP / TAR.GZ Compressed Stream", "magic"};
    }
    if (match_bytes(head, 0, "\xFD" "7zXZ\x00", 6)) {
        std::string f_tag = (ends_with(low, ".tar.xz") || ends_with(low, ".txz")) ? "tar.xz" : "xz";
        return {f_tag, "XZ / TAR.XZ Compressed Stream", "magic"};
    }
    if (match_bytes(head, 0, "\x28\xB5\x2F\xFD", 4)) {
        std::string f_tag = (ends_with(low, ".tar.zst") || ends_with(low, ".tzst")) ? "tar.zst" : "zst";
        return {f_tag, "Zstandard / TAR.ZST Stream", "magic"};
    }
    if (match_bytes(head, 0, "BZh", 3)) {
        std::string f_tag = (ends_with(low, ".tar.bz2") || ends_with(low, ".tbz2")) ? "tar.bz2" : "bz2";
        return {f_tag, "BZIP2 / TAR.BZ2 Stream", "magic"};
    }
    if (match_bytes(head, 0, "7z\xBC\xAF\x27\x1C", 6))
        return {"7z", "7-Zip Archive", "magic"};
    if (match_bytes(head, 0, "Rar!\x1A\x07", 6))
        return {"rar", "RAR Archive", "magic"};
    if (match_bytes(head, 0, "PK\x03\x04", 4) || match_bytes(head, 0, "PK\x05\x06", 4)) {
        std::string f_tag = (ext == "ipsw" || ext == "ova") ? ext : "zip";
        return {f_tag, "ZIP / Archive (PK)", "magic"};
    }

    // 6. Encrypted / Partitioned Raw / Filesystem Images
    if (match_bytes(head, 0, "LUKS\xBA\xBE", 6))
        return {"luks", "Linux LUKS/LUKS2 Encrypted Container", "magic"};
    if (match_bytes(head, 0x03, "-FVE-FS-", 8))
        return {"bitlocker", "Windows BitLocker Volume (-FVE-FS-)", "magic"};
    if (match_bytes(head, 0x200, "EFI PART", 8))
        return {"raw", "Raw GPT Partitioned Disk Image (EFI PART)", "magic"};
    if (match_bytes(head, 0x438, "\x53\xEF", 2))
        return {"raw", "Raw EXT2/3/4 Filesystem Image", "magic"};
    if (match_bytes(head, 0x03, "NTFS    ", 8))
        return {"raw", "Raw NTFS Filesystem Image", "magic"};
    if (match_bytes(head, 0x03, "EXFAT   ", 8))
        return {"raw", "Raw exFAT Filesystem Image", "magic"};
    if (match_bytes(head, 0x52, "FAT32   ", 8) ||
        match_bytes(head, 0x36, "FAT16   ", 8) ||
        match_bytes(head, 0x36, "FAT12   ", 8))
        return {"raw", "Raw FAT12/16/32 Filesystem Image", "magic"};
    if (match_bytes(head, 0x1FE, "\x55\xAA", 2))
        return {"raw", "Raw MBR Partitioned Disk Image (0x55AA)", "magic"};

    // Extension fallback (e.g., VeraCrypt high-entropy containers)
    std::string fb = ext;
    if (ends_with(low, ".tar.gz") || ends_with(low, ".tgz")) fb = "tar.gz";
    else if (ends_with(low, ".tar.xz") || ends_with(low, ".txz")) fb = "tar.xz";
    else if (ends_with(low, ".tar.zst") || ends_with(low, ".tzst")) fb = "tar.zst";
    else if (ends_with(low, ".tar.bz2") || ends_with(low, ".tbz2")) fb = "tar.bz2";
    else if (ends_with(low, ".sparseimage") || ends_with(low, ".sparsebundle")) fb = "sparseimage";

    return {fb, "Extension fallback (." + fb + ")", "extension"};
}

} // namespace unimount

