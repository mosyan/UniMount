// =============================================================================
// Legacy & Classic Strict Non-WSL Engine Detector (XP SP3 -> Windows 11)
// Detects Ext2Fsd 0.69, ImDisk, 7-Zip, VeraCrypt/TrueCrypt, WinFsp, WinBtrfs,
// OpenZFS, VirtDisk (Win7+), manage-bde (Vista+), tar.exe (Win10+), qemu-img.
// =============================================================================

#include "json_util.h"
#include "unimount_core.h"

#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace unimount {

static bool file_exists(const std::string& p) {
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(p.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
#else
    std::ifstream f(p);
    return f.good();
#endif
}

std::string find_binary(const std::vector<std::string>& names) {
    static const char* SEARCH_DIRS[] = {
        "C:\\Program Files\\UniMount\\vendor\\bin",
        "C:\\Program Files (x86)\\UniMount\\vendor\\bin",
        "C:\\Program Files\\7-Zip",
        "C:\\Program Files (x86)\\7-Zip",
        "C:\\Program Files\\VeraCrypt",
        "C:\\Program Files (x86)\\VeraCrypt",
        "C:\\Program Files\\TrueCrypt",
        "C:\\Program Files\\ImDisk",
        "C:\\Program Files\\qemu",
        "C:\\Program Files\\WinFsp\\bin",
        "C:\\Program Files (x86)\\WinFsp\\bin",
        "C:\\Program Files\\OpenZFS On Windows",
        "C:\\Windows\\System32",
        "C:\\WINNT\\System32"
    };

    for (const auto& name : names) {
        for (const char* dir : SEARCH_DIRS) {
            std::string cand = std::string(dir) + "\\" + name;
            if (file_exists(cand)) return cand;
        }
    }
    return "";
}

std::string detect_engines_json() {
    bool ext2fsd = file_exists("C:\\Windows\\System32\\drivers\\ext2fsd.sys");
    bool winbtrfs = file_exists("C:\\Windows\\System32\\drivers\\btrfs.sys");
    bool winfsp = file_exists("C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x86.dll") ||
                  file_exists("C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll") ||
                  file_exists("C:\\Program Files\\WinFsp\\bin\\winfsp-x64.dll");
    bool openzfs = file_exists("C:\\Windows\\System32\\drivers\\OpenZFS.sys") ||
                   !find_binary({"zpool.exe"}).empty();
    std::string imdisk = find_binary({"imdisk.exe"});
    std::string vc = find_binary({"VeraCrypt.exe", "TrueCrypt.exe"});
    std::string bde = find_binary({"manage-bde.exe"});
    std::string qemu = find_binary({"qemu-system-x86_64.exe", "qemu-system-i386.exe"});
    bool elevated = is_process_elevated();

    std::ostringstream o;
    o << "{"
      << "\"platform\":\"windows\","
      << "\"edition\":\"legacy_classic\","
      << "\"os_version\":" << json::quote(get_windows_version_label()) << ","
      << "\"strict_non_wsl\":true,"
      << "\"winfsp\":{\"installed\":" << json::bool_str(winfsp)
      << ",\"description\":\"WinFsp (Win7+ optional) / Native Win32 IOCTL Active on XP SP3+\"},"
      << "\"ntfs_engine\":{\"installed\":true,\"rw_capable\":true,"
      << "\"binary\":\"C:\\\\Windows\\\\System32\\\\drivers\\\\ntfs.sys\","
      << "\"description\":\"Windows Native NTFS / FAT32 / exFAT Engine (XP SP3 -> Win 11)\"},"
      << "\"ext4_engine\":{\"installed\":" << json::bool_str(ext2fsd)
      << ",\"rw_capable\":" << json::bool_str(ext2fsd)
      << ",\"binary\":" << json::quote(ext2fsd ? "C:\\Windows\\System32\\drivers\\ext2fsd.sys" : "")
      << ",\"description\":\"Ext2Fsd 0.69+ Native Kernel Driver (EXT2/3/4 R/W — supports XP SP3 x86/x64!)\"},"
      << "\"btrfs_engine\":{\"installed\":" << json::bool_str(winbtrfs)
      << ",\"rw_capable\":" << json::bool_str(winbtrfs)
      << ",\"description\":\"WinBtrfs Kernel Driver (Win7+ Btrfs R/W)\"},"
      << "\"zfs_engine\":{\"installed\":" << json::bool_str(openzfs)
      << ",\"description\":\"OpenZFS on Windows Pool Engine\"},"
      << "\"imdisk_engine\":{\"installed\":" << json::bool_str(!imdisk.empty())
      << ",\"binary\":" << json::quote(imdisk)
      << ",\"description\":\"ImDisk Virtual Disk Driver (XP SP3+ ISO/IMG/RAW mounting)\"},"
      << "\"crypto_engine\":{\"installed\":" << json::bool_str(!vc.empty() || !bde.empty())
      << ",\"veracrypt_binary\":" << json::quote(vc)
      << ",\"bitlocker_binary\":" << json::quote(bde)
      << ",\"qemu_binary\":" << json::quote(qemu)
      << ",\"description\":\"VeraCrypt/TrueCrypt (XP+) + BitLocker (Vista+) + QEMU\"},"
      << "\"system_daemon\":{\"running\":true,\"running_as_root\":" << json::bool_str(elevated) << "}"
      << "}";
    return o.str();
}

std::string detect_image_engines_json() {
    std::string imdisk = find_binary({"imdisk.exe"});
    std::string sz = find_binary({"7z.exe", "7za.exe"});
    std::string tar = find_binary({"tar.exe"});
    std::string qimg = find_binary({"qemu-img.exe"});
    bool virtdisk = file_exists("C:\\Windows\\System32\\virtdisk.dll");

    std::ostringstream o;
    o << "{"
      << "\"imdisk\":" << (imdisk.empty() ? "null" : json::quote(imdisk)) << ","
      << "\"virtdisk\":" << json::bool_str(virtdisk) << ","
      << "\"sevenzip\":" << (sz.empty() ? "null" : json::quote(sz)) << ","
      << "\"bsdtar\":" << json::bool_str(!tar.empty()) << ","
      << "\"qemu_img\":" << (qimg.empty() ? "null" : json::quote(qimg))
      << "}";
    return o.str();
}

} // namespace unimount

