// =============================================================================
// Smart Volume Naming, GPT Type GUID Classification & Drive Letter Allocator
// =============================================================================

#include "unimount_core.h"

#include <algorithm>
#include <cctype>

namespace unimount {

static std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

static std::string to_upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });
    return s;
}

static std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

bool is_meaningful_name(const std::string& s) {
    std::string c = trim(s);
    if (c.empty()) return false;
    std::string l = to_lower(c);
    static const char* GENERIC[] = {
        "untitled", "basic data partition", "microsoft basic data",
        "linux filesystem", "linux data", "primary", "noname", "no name"
    };
    for (const char* g : GENERIC) {
        if (l == g) return false;
    }
    if (l.rfind("untitled ", 0) == 0) return false;
    return true;
}

std::string sanitize_volume_name(const std::string& s) {
    std::string t = trim(s);
    std::string out;
    bool prev_ws = false;
    for (char c : t) {
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') {
            out.push_back('_');
            prev_ws = false;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (!prev_ws) {
                out.push_back('_');
                prev_ws = true;
            }
        } else {
            out.push_back(c);
            prev_ws = false;
        }
    }
    return out.empty() ? "Volume" : out;
}

void resolve_volume_name(const std::string& fs_label,
                         const std::string& gpt_name,
                         const std::string& filesystem,
                         const std::string& bsd_name,
                         const PartitionRule* rule,
                         std::string& out_name,
                         std::string& out_source) {
    if (rule && rule->naming_mode == "custom" && is_meaningful_name(rule->custom_name)) {
        out_name = sanitize_volume_name(rule->custom_name);
        out_source = "Custom UI Override";
        return;
    }
    if (is_meaningful_name(fs_label)) {
        out_name = sanitize_volume_name(fs_label);
        out_source = "GParted / Filesystem Label";
        return;
    }
    if (is_meaningful_name(gpt_name)) {
        out_name = sanitize_volume_name(gpt_name);
        out_source = "GParted / GPT Partition Name";
        return;
    }
    std::string pfx = filesystem.empty() ? "DISK" : to_upper(filesystem);
    out_name = pfx + "_" + bsd_name;
    out_source = "Auto Unique Fallback";
}

std::string pick_available_drive_letter(const std::vector<char>& used,
                                        const std::string& preferred) {
    auto is_used = [&](char ch) {
        return std::find(used.begin(), used.end(), ch) != used.end();
    };
    if (!preferred.empty()) {
        char ch = static_cast<char>(std::toupper(static_cast<unsigned char>(preferred[0])));
        if (ch >= 'D' && ch <= 'Z' && !is_used(ch)) {
            return std::string(1, ch) + ":\\";
        }
    }
    for (char ch = 'E'; ch <= 'Z'; ++ch) {
        if (!is_used(ch)) {
            return std::string(1, ch) + ":\\";
        }
    }
    if (!is_used('D')) {
        return "D:\\";
    }
    return "";
}

std::string classify_gpt_type_guid(const std::string& guid) {
    std::string g = trim(guid);
    if (!g.empty() && g.front() == '{') g.erase(g.begin());
    if (!g.empty() && g.back() == '}') g.pop_back();
    g = to_upper(g);
    if (g == "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7") return "ms_basic_data";
    if (g == "0FC63DAF-8483-4772-8E79-3D69D8477DE4") return "linux_fs";
    if (g == "44479540-F297-41B2-9AF7-D131D5F0458A") return "linux_root_x86";
    if (g == "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709") return "linux_root_x86_64";
    if (g == "933AC7E1-2EB4-4F13-B844-0E14E2AEF915") return "linux_home";
    if (g == "6A898CC3-1DD2-11B2-99A6-080020736631") return "zfs";
    if (g == "516E7CBA-6ECF-11D6-8FF8-00022D09712B") return "zfs_freebsd";
    if (g == "42465331-3BA3-10F1-802A-4861696B7521") return "bfs_haiku";
    if (g == "516E7CB6-6ECF-11D6-8FF8-00022D09712B") return "ufs_freebsd";
    if (g == "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F") return "linux_swap";
    if (g == "516E7CB5-6ECF-11D6-8FF8-00022D09712B") return "freebsd_swap";
    if (g == "516E7FBA-6ECF-11D6-8FF8-00022D09712B") return "freebsd_boot";
    if (g == "49F48D32-B10E-11DC-B99B-0019D1879648") return "netbsd_swap";
    if (g == "6A87C46F-1DD2-11B2-99A6-080020736631") return "solaris_swap";
    if (g == "21686148-6449-6E6F-744E-656564454649") return "bios_boot";
    if (g == "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3" ||
        g == "AF9B60A0-1431-4F62-BC68-3311714A69AD") return "ms_ldm_meta";
    if (g == "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D") return "ms_storage_spaces";
    if (g == "FE3A2A5D-4F32-41A7-B725-ACCC3285A309") return "chromeos_kernel";
    if (g == "E3C9E316-0B5C-4DB8-817D-F92DF00215AE") return "ms_reserved";
    if (g == "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC") return "ms_recovery";
    if (g == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B") return "efi";
    if (g == "7C3457EF-0000-11AA-AA11-00306543ECAC") return "apfs";
    if (g == "48465300-0000-11AA-AA11-00306543ECAC") return "hfs_plus";
    return "unknown";
}

bool is_ignored_gpt_type(const std::string& kind) {
    return kind == "efi" || kind == "ms_reserved" || kind == "ms_recovery" ||
           kind == "bios_boot" || kind == "linux_swap" || kind == "freebsd_swap" ||
           kind == "freebsd_boot" || kind == "netbsd_swap" || kind == "solaris_swap" ||
           kind == "ms_ldm_meta" || kind == "ms_storage_spaces" || kind == "chromeos_kernel";
}

bool is_ignored_mbr_type(uint8_t t) {
    return t == 0x00 || t == 0x05 || t == 0x0F || t == 0x12 || t == 0x27 ||
           t == 0x42 || t == 0x82 || t == 0x84 || t == 0x85 || t == 0xA0 ||
           t == 0xB8 || t == 0xEE || t == 0xEF;
}

bool is_system_partition_kind(const std::string& kind,
                              const std::string& content_type,
                              const std::string& gpt_name,
                              const std::string& fs_label) {
    if (kind == "efi" || kind == "ms_reserved" || kind == "ms_recovery" || kind == "bios_boot") return true;
    std::string ct = to_lower(content_type);
    std::string gn = to_lower(gpt_name);
    std::string fl = to_lower(fs_label);
    if (ct.find("efi") != std::string::npos || ct.find("recovery") != std::string::npos ||
        ct.find("reserved") != std::string::npos) return true;
    if (gn.find("efi") != std::string::npos || gn.find("recovery") != std::string::npos ||
        gn.find("microsoft reserved") != std::string::npos) return true;
    return fl == "efi" || fl == "system reserved" || fl == "recovery";
}

bool should_exclude_partition(uint64_t size_bytes,
                              bool is_host_os,
                              const std::string& gpt_kind,
                              int mbr_type,
                              const std::string& content_type,
                              const std::string& gpt_name,
                              const std::string& fs_label,
                              const std::string& detected_fs) {
    if (is_host_os) return false;
    if (is_ignored_gpt_type(gpt_kind)) return true;
    if (mbr_type >= 0 && is_ignored_mbr_type(static_cast<uint8_t>(mbr_type))) return true;
    if (size_bytes < MIN_LISTABLE_SIZE_BYTES) return true;
    std::string fs_low = to_lower(detected_fs);
    if (fs_low.find("swap") != std::string::npos) return true;
    if (is_system_partition_kind(gpt_kind, content_type, gpt_name, fs_label)) return true;
    std::string ct = to_lower(content_type);
    std::string gn = to_lower(gpt_name);
    std::string fl = to_lower(fs_label);
    auto has_swap_kw = [](const std::string& s) {
        return s.find("swap") != std::string::npos || s.find("bios boot") != std::string::npos;
    };
    return has_swap_kw(ct) || has_swap_kw(gn) || has_swap_kw(fl);
}

} // namespace unimount

