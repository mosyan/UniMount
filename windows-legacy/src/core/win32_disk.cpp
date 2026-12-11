// =============================================================================
// Pure Win32 NT 5.1+ Disk, Partition & Raw Superblock Scanner (XP SP3 -> Win 11)
// Zero PowerShell, zero WMI/COM bloat, 100% compatible with 32-bit x86 & 64-bit x64.
// =============================================================================

#include "unimount_core.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace unimount {

#ifdef _WIN32
static std::string wide_to_utf8(const wchar_t* w) {
    if (!w || !w[0]) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return "";
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &out[0], needed, nullptr, nullptr);
    return out;
}

static std::string format_guid(const GUID& g) {
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  static_cast<unsigned long>(g.Data1),
                  static_cast<unsigned int>(g.Data2),
                  static_cast<unsigned int>(g.Data3),
                  g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                  g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return buf;
}

static bool read_raw_superblock_win32(uint32_t disk_num, uint64_t offset, SuperblockInfo& out) {
    wchar_t dev[64];
    std::swprintf(dev, 64, L"\\\\.\\PhysicalDrive%u", disk_num);
    HANDLE h = CreateFileW(dev, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(offset);
    uint8_t head[4096] = {0};
    DWORD read0 = 0;
    bool ok0 = SetFilePointerEx(h, li, nullptr, FILE_BEGIN) &&
               ReadFile(h, head, sizeof(head), &read0, nullptr) && read0 > 0;

    uint8_t sec8[4096] = {0};
    DWORD read8 = 0;
    li.QuadPart = static_cast<LONGLONG>(offset + 8192ULL);
    bool ok8 = SetFilePointerEx(h, li, nullptr, FILE_BEGIN) &&
               ReadFile(h, sec8, sizeof(sec8), &read8, nullptr) && read8 > 0;

    uint8_t sec64[4096] = {0};
    DWORD read64 = 0;
    li.QuadPart = static_cast<LONGLONG>(offset + 65536ULL);
    bool ok64 = SetFilePointerEx(h, li, nullptr, FILE_BEGIN) &&
                ReadFile(h, sec64, sizeof(sec64), &read64, nullptr) && read64 > 0;

    CloseHandle(h);
    if (!ok0 && !ok8 && !ok64) return false;
    return inspect_superblock_bytes(ok0 ? head : nullptr, read0,
                                    ok64 ? sec64 : nullptr, read64, out,
                                    ok8 ? sec8 : nullptr, read8);
}
#endif

bool is_process_elevated() {
#ifdef _WIN32
    // Works on Windows XP SP3 through Windows 11 (uses CheckTokenMembership!)
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_group = nullptr;
    BOOL is_admin = FALSE;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(nullptr, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin != FALSE;
#else
    return false;
#endif
}

bool is_nt5_xp() {
#ifdef _WIN32
    typedef LONG(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (hNt) {
        auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(hNt, "RtlGetVersion"));
        if (fn) {
            RTL_OSVERSIONINFOW vi{};
            vi.dwOSVersionInfoSize = sizeof(vi);
            if (fn(&vi) == 0) return vi.dwMajorVersion < 6;
        }
    }
#endif
    return false;
}

char get_host_os_drive_letter() {
#ifdef _WIN32
    char sys_dir[MAX_PATH] = {0};
    if (GetSystemDirectoryA(sys_dir, MAX_PATH) >= 2 && sys_dir[1] == ':') {
        return static_cast<char>(std::toupper(static_cast<unsigned char>(sys_dir[0])));
    }
#endif
    return 'C';
}

std::string get_windows_version_label() {
#ifdef _WIN32
    typedef LONG(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (hNt) {
        auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(hNt, "RtlGetVersion"));
        if (fn) {
            RTL_OSVERSIONINFOW vi{};
            vi.dwOSVersionInfoSize = sizeof(vi);
            if (fn(&vi) == 0) {
                const char* arch = (sizeof(void*) == 8) ? "x64" : "x86 32-bit";
                char buf[128];
                std::snprintf(buf, sizeof(buf), "Windows NT %lu.%lu (Build %lu) [%s]",
                              static_cast<unsigned long>(vi.dwMajorVersion),
                              static_cast<unsigned long>(vi.dwMinorVersion),
                              static_cast<unsigned long>(vi.dwBuildNumber),
                              arch);
                return buf;
            }
        }
    }
    return (sizeof(void*) == 8) ? "Windows Classic (x64)" : "Windows Classic (x86 32-bit)";
#else
    return "POSIX Test Host";
#endif
}

std::vector<char> get_used_drive_letters() {
    std::vector<char> used;
#ifdef _WIN32
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1U << i)) != 0) {
            used.push_back(static_cast<char>('A' + i));
        }
    }
#endif
    return used;
}

std::vector<PartitionInfo> scan_partitions(bool /*force_refresh*/) {
    std::vector<PartitionInfo> parts;
#ifdef _WIN32
    UniMountConfig cfg = load_config();
    std::vector<char> used_letters = get_used_drive_letters();

    struct VolMeta {
        std::string volume_guid;
        std::string mount_point;
        std::string fs_name;
        std::string label;
        uint64_t free_bytes = 0;
        uint64_t total_bytes = 0;
        uint64_t extent_length = 0;
        bool read_only = false;
    };
    std::map<std::pair<uint32_t, uint64_t>, VolMeta> vol_map;

    // Step 1: Enumerate all mounted/known NT volumes (works on XP SP3 -> Win 11!)
    wchar_t vol_name[512] = {0};
    HANDLE hFind = FindFirstVolumeW(vol_name, 512);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            std::wstring v_no_slash(vol_name);
            while (!v_no_slash.empty() && v_no_slash.back() == L'\\') v_no_slash.pop_back();

            HANDLE hVol = CreateFileW(v_no_slash.c_str(), 0,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      nullptr, OPEN_EXISTING, 0, nullptr);
            if (hVol != INVALID_HANDLE_VALUE) {
                std::vector<uint8_t> ext_buf(sizeof(VOLUME_DISK_EXTENTS) + 16 * sizeof(DISK_EXTENT), 0);
                DWORD ret = 0;
                BOOL ext_ok = DeviceIoControl(hVol, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                                              nullptr, 0, ext_buf.data(),
                                              static_cast<DWORD>(ext_buf.size()), &ret, nullptr);
                if (!ext_ok && GetLastError() == ERROR_MORE_DATA) {
                    ext_buf.assign(sizeof(VOLUME_DISK_EXTENTS) + 128 * sizeof(DISK_EXTENT), 0);
                    ext_ok = DeviceIoControl(hVol, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                                             nullptr, 0, ext_buf.data(),
                                             static_cast<DWORD>(ext_buf.size()), &ret, nullptr);
                }
                auto* ext = reinterpret_cast<VOLUME_DISK_EXTENTS*>(ext_buf.data());
                if (ext_ok && ext->NumberOfDiskExtents >= 1) {
                    VolMeta vm;
                    vm.volume_guid = wide_to_utf8(vol_name);

                    // Query mount paths (GetVolumePathNamesForVolumeNameW exists since XP SP0!)
                    wchar_t paths[1024] = {0};
                    DWORD plen = 0;
                    if (GetVolumePathNamesForVolumeNameW(vol_name, paths, 1024, &plen) && paths[0]) {
                        vm.mount_point = wide_to_utf8(paths);
                    }

                    wchar_t lbl[256] = {0};
                    wchar_t fsb[64] = {0};
                    DWORD flags = 0;
                    if (GetVolumeInformationW(vol_name, lbl, 256, nullptr, nullptr, &flags, fsb, 64)) {
                        vm.label = wide_to_utf8(lbl);
                        vm.fs_name = wide_to_utf8(fsb);
                        vm.read_only = (flags & FILE_READ_ONLY_VOLUME) != 0;
                    }

                    ULARGE_INTEGER avail{}, total{}, total_free{};
                    if (GetDiskFreeSpaceExW(vol_name, &avail, &total, &total_free)) {
                        vm.free_bytes = total_free.QuadPart;
                        vm.total_bytes = total.QuadPart;
                    }

                    uint32_t dnum = ext->Extents[0].DiskNumber;
                    uint64_t off = static_cast<uint64_t>(ext->Extents[0].StartingOffset.QuadPart);
                    if (ext->Extents[0].ExtentLength.QuadPart > 0) {
                        vm.extent_length = static_cast<uint64_t>(ext->Extents[0].ExtentLength.QuadPart);
                    }
                    vol_map[{dnum, off}] = vm;
                }
                CloseHandle(hVol);
            }
        } while (FindNextVolumeW(hFind, vol_name, 512));
        FindVolumeClose(hFind);
    }

    // Step 2: Scan PhysicalDrive0..15 via IOCTL_DISK_GET_DRIVE_LAYOUT_EX (8-byte aligned buffer!)
    std::vector<uint64_t> buf(4096, 0);
    for (uint32_t d = 0; d < 16; ++d) {
        wchar_t dev[64];
        std::swprintf(dev, 64, L"\\\\.\\PhysicalDrive%u", d);
        HANDLE hDisk = CreateFileW(dev, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
        if (hDisk == INVALID_HANDLE_VALUE) continue;

        DWORD ret = 0;
        BOOL ok = DeviceIoControl(hDisk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                                  nullptr, 0, buf.data(),
                                  static_cast<DWORD>(buf.size() * sizeof(uint64_t)),
                                  &ret, nullptr);
        CloseHandle(hDisk);
        if (!ok || ret < sizeof(DRIVE_LAYOUT_INFORMATION_EX)) continue;

        auto* layout = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(buf.data());
        DWORD count = std::min<DWORD>(layout->PartitionCount, 128);

        for (DWORD i = 0; i < count; ++i) {
            const PARTITION_INFORMATION_EX& pe = layout->PartitionEntry[i];
            if (pe.PartitionNumber == 0 || pe.PartitionLength.QuadPart <= 0) continue;

            uint64_t off = static_cast<uint64_t>(pe.StartingOffset.QuadPart);
            uint64_t sz = static_cast<uint64_t>(pe.PartitionLength.QuadPart);

            auto it_vol = vol_map.find({d, off});
            VolMeta vm = (it_vol != vol_map.end()) ? it_vol->second : VolMeta{};
            bool mounted = !vm.mount_point.empty();
            char os_dl_pre = get_host_os_drive_letter();
            bool is_host_os = mounted && vm.mount_point.size() >= 2 && vm.mount_point[1] == ':' &&
                              static_cast<char>(std::toupper(static_cast<unsigned char>(vm.mount_point[0]))) == os_dl_pre;

            if (sz < MIN_LISTABLE_SIZE_BYTES && !is_host_os) continue;

            PartitionInfo p;
            p.disk_number = d;
            p.partition_number = pe.PartitionNumber;
            p.offset_bytes = off;
            p.size_bytes = sz;
            p.free_bytes = vm.free_bytes;
            p.volume_guid_path = vm.volume_guid;
            p.bsd_name = "disk" + std::to_string(d) + "p" + std::to_string(pe.PartitionNumber);
            p.device_node = "\\\\.\\PhysicalDrive" + std::to_string(d);

            std::string gpt_kind = "unknown";
            int mbr_type_val = -1;
            bool gpt_ro = false;
            if (pe.PartitionStyle == PARTITION_STYLE_GPT) {
                p.gpt_uuid = format_guid(pe.Gpt.PartitionId);
                std::string type_guid = format_guid(pe.Gpt.PartitionType);
                gpt_kind = classify_gpt_type_guid(type_guid);
                if (is_ignored_gpt_type(gpt_kind)) continue;
                p.gpt_name = wide_to_utf8(pe.Gpt.Name);
                p.content_type = gpt_kind;
                gpt_ro = (pe.Gpt.Attributes & (1ULL << 60)) != 0;
            } else if (pe.PartitionStyle == PARTITION_STYLE_MBR) {
                if (is_ignored_mbr_type(pe.Mbr.PartitionType)) continue;
                mbr_type_val = static_cast<int>(pe.Mbr.PartitionType);
                char idbuf[64];
                std::snprintf(idbuf, sizeof(idbuf), "MBR-D%02u-P%02u-%08X",
                              d, pe.PartitionNumber, static_cast<unsigned>(off & 0xFFFFFFFFU));
                p.gpt_uuid = idbuf;
                char tbuf[32];
                std::snprintf(tbuf, sizeof(tbuf), "MBR_0x%02X", pe.Mbr.PartitionType);
                p.content_type = tbuf;
                p.gpt_name = "";
            } else {
                continue;
            }

            SuperblockInfo sb;
            bool has_sb = read_raw_superblock_win32(d, off, sb);

            std::string fs_win = vm.fs_name;
            std::transform(fs_win.begin(), fs_win.end(), fs_win.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });

            // Fix: Unlocked BitLocker volumes return real NTFS/exFAT/ReFS via GetVolumeInformationW even though raw superblock has "-FVE-FS-"
            if (!fs_win.empty() && fs_win != "raw" && fs_win != "unknown") {
                p.filesystem = fs_win;
                p.superblock_state = (has_sb && !sb.state.empty()) ? sb.state : "clean";
                p.encrypted = false;
                p.encryption_type = "";
            } else if (has_sb && !sb.fs.empty()) {
                p.filesystem = sb.fs;
                p.superblock_state = sb.state;
                p.encrypted = sb.encrypted;
                p.encryption_type = sb.encryption_type;
            } else if (gpt_kind == "linux_fs" || gpt_kind == "linux_root_x86" ||
                       gpt_kind == "linux_root_x86_64" || gpt_kind == "linux_home") {
                p.filesystem = "ext4";
            } else if (gpt_kind == "ufs_freebsd") {
                p.filesystem = "ufs";
            } else if (gpt_kind == "zfs" || gpt_kind == "zfs_freebsd") {
                p.filesystem = "zfs";
            } else if (p.content_type == "MBR_0x83") {
                p.filesystem = "ext4";
            } else if (p.content_type == "MBR_0x07") {
                p.filesystem = "ntfs";
            } else if (p.content_type == "MBR_0x0B" || p.content_type == "MBR_0x0C") {
                p.filesystem = "fat32";
            } else {
                p.filesystem = "unknown";
            }

            p.fs_label = (has_sb && !sb.label.empty()) ? sb.label : vm.label;

            if (should_exclude_partition(sz, is_host_os, gpt_kind, mbr_type_val,
                                         p.content_type, p.gpt_name, p.fs_label, p.filesystem)) {
                continue;
            }

            auto rit = cfg.partition_rules.find(p.gpt_uuid);
            if (rit != cfg.partition_rules.end()) {
                p.rule = rit->second;
            } else {
                p.rule.gpt_uuid = p.gpt_uuid;
                p.rule.filesystem = p.filesystem;
            }

            resolve_volume_name(p.fs_label, p.gpt_name, p.filesystem, p.bsd_name,
                                &p.rule, p.resolved_name, p.naming_source);

            p.mounted = mounted;
            p.mount_point = vm.mount_point;
            char os_dl = get_host_os_drive_letter();
            p.is_host_os_drive = mounted && vm.mount_point.size() >= 2 && vm.mount_point[1] == ':' &&
                                 static_cast<char>(std::toupper(static_cast<unsigned char>(vm.mount_point[0]))) == os_dl;
            p.read_only = mounted && !p.is_host_os_drive && (vm.read_only || gpt_ro || p.rule.write_blocker);
            p.read_write = mounted && !p.read_only;
            p.target_mount_point = mounted ? vm.mount_point
                                           : pick_available_drive_letter(used_letters, p.rule.drive_letter);
            p.is_system_partition = p.is_host_os_drive ||
                                    is_system_partition_kind(gpt_kind, p.content_type, p.gpt_name, p.fs_label);
            p.engine_label = (p.filesystem == "ntfs" || p.filesystem == "fat32" || p.filesystem == "exfat")
                                 ? "Native"
                                 : (p.filesystem == "ext4" || p.filesystem == "ext3" || p.filesystem == "ext2"
                                        ? "Ext2Fsd"
                                        : (p.filesystem == "btrfs" ? "WinBtrfs" : "Classic"));

            parts.push_back(p);
        }
    }

    // Step 3: Non-elevated portable fallback from FindFirstVolumeW + IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS
    if (parts.empty() && !vol_map.empty()) {
        std::map<uint32_t, uint32_t> part_counter;
        for (const auto& kv : vol_map) {
            uint32_t d = kv.first.first;
            uint64_t off = kv.first.second;
            const VolMeta& vm = kv.second;
            uint64_t sz = (vm.extent_length > 0) ? vm.extent_length : vm.total_bytes;
            bool mounted = !vm.mount_point.empty();
            char os_dl_fb = get_host_os_drive_letter();
            bool is_host_os_fb = mounted && vm.mount_point.size() >= 2 && vm.mount_point[1] == ':' &&
                                 static_cast<char>(std::toupper(static_cast<unsigned char>(vm.mount_point[0]))) == os_dl_fb;
            if (sz < MIN_LISTABLE_SIZE_BYTES && !is_host_os_fb) continue;

            uint32_t pnum = ++part_counter[d];
            PartitionInfo p;
            p.disk_number = d;
            p.partition_number = pnum;
            p.offset_bytes = off;
            p.size_bytes = sz;
            p.free_bytes = vm.free_bytes;
            p.volume_guid_path = vm.volume_guid;
            p.bsd_name = "disk" + std::to_string(d) + "p" + std::to_string(pnum);
            p.device_node = "\\\\.\\PhysicalDrive" + std::to_string(d);

            std::string vg = vm.volume_guid;
            size_t bpos = vg.find('{');
            size_t epos = vg.find('}');
            if (bpos != std::string::npos && epos != std::string::npos && epos > bpos + 1) {
                std::string g = vg.substr(bpos + 1, epos - bpos - 1);
                std::transform(g.begin(), g.end(), g.begin(), [](unsigned char c) {
                    return static_cast<char>(std::toupper(c));
                });
                p.gpt_uuid = g;
            } else {
                char idbuf[64];
                std::snprintf(idbuf, sizeof(idbuf), "WINVOL-D%02u-P%02u-%08X",
                              d, pnum, static_cast<unsigned>(off & 0xFFFFFFFFU));
                p.gpt_uuid = idbuf;
            }

            std::string fs_win = vm.fs_name;
            std::transform(fs_win.begin(), fs_win.end(), fs_win.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            p.filesystem = fs_win.empty() ? "unknown" : fs_win;
            p.superblock_state = "clean";
            p.fs_label = vm.label;

            auto rit = cfg.partition_rules.find(p.gpt_uuid);
            if (rit != cfg.partition_rules.end()) {
                p.rule = rit->second;
            } else {
                p.rule.gpt_uuid = p.gpt_uuid;
                p.rule.filesystem = p.filesystem;
            }

            resolve_volume_name(p.fs_label, p.gpt_name, p.filesystem, p.bsd_name,
                                &p.rule, p.resolved_name, p.naming_source);

            p.mounted = mounted;
            p.mount_point = vm.mount_point;
            char os_dl = get_host_os_drive_letter();
            p.is_host_os_drive = mounted && vm.mount_point.size() >= 2 && vm.mount_point[1] == ':' &&
                                 static_cast<char>(std::toupper(static_cast<unsigned char>(vm.mount_point[0]))) == os_dl;
            p.read_only = mounted && !p.is_host_os_drive && (vm.read_only || p.rule.write_blocker);
            p.read_write = mounted && !p.read_only;
            p.target_mount_point = mounted ? vm.mount_point
                                           : pick_available_drive_letter(used_letters, p.rule.drive_letter);
            p.is_system_partition = p.is_host_os_drive;
            p.engine_label = (p.filesystem == "ntfs" || p.filesystem == "fat32" || p.filesystem == "exfat" || p.filesystem == "refs")
                                 ? "Native"
                                 : (p.filesystem == "ext4" || p.filesystem == "ext3" || p.filesystem == "ext2"
                                        ? "Ext2Fsd"
                                        : (p.filesystem == "btrfs" ? "WinBtrfs" : "Classic"));
            parts.push_back(p);
        }
    }
#endif
    return parts;
}

bool find_partition(const std::string& query, PartitionInfo& out, bool force_refresh) {
    auto ieq = [](const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i]))) return false;
        }
        return true;
    };
    std::string q = query;
    while (!q.empty() && q.back() == '\\') q.pop_back();
    for (const auto& p : scan_partitions(force_refresh)) {
        std::string mp = p.mount_point;
        while (!mp.empty() && mp.back() == '\\') mp.pop_back();
        if (ieq(p.gpt_uuid, q) || ieq(p.bsd_name, q) ||
            ieq(p.resolved_name, q) || ieq(p.fs_label, q) || ieq(mp, q)) {
            out = p;
            return true;
        }
    }
    return false;
}

bool set_partition_readonly(const PartitionInfo& part, bool readonly) {
#ifdef _WIN32
    if (part.is_host_os_drive) return false;
    if (part.mount_point.size() < 2 || part.mount_point.size() > 3 || part.mount_point[1] != ':') return false;
    char letter = static_cast<char>(std::toupper(static_cast<unsigned char>(part.mount_point[0])));
    if (letter < 'D' || letter > 'Z' || letter == get_host_os_drive_letter()) return false;
    std::string tmp_script = get_data_dir() + "\\wb_diskpart_" +
                             std::to_string(GetCurrentProcessId()) + "_" +
                             std::to_string(GetTickCount()) + ".txt";
    {
        std::ofstream f(tmp_script, std::ios::trunc);
        f << "select volume " << letter << "\n"
          << "attributes volume " << (readonly ? "set" : "clear") << " readonly\n"
          << "exit\n";
    }
    int rc = run_process_no_shell("diskpart.exe", {"/s", tmp_script});
    std::remove(tmp_script.c_str());
    return rc == 0;
#else
    (void)part;
    (void)readonly;
    return true;
#endif
}

} // namespace unimount

