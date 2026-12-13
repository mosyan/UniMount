#include "bsd_legacy_core.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>

namespace unimount_bsd_legacy {

static uint16_t rd_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static uint32_t rd_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static uint32_t rd_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

static uint64_t rd_le64(const uint8_t* p) {
    return static_cast<uint64_t>(rd_le32(p)) |
           (static_cast<uint64_t>(rd_le32(p + 4)) << 32);
}

static uint64_t rd_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(rd_be32(p)) << 32) |
           static_cast<uint64_t>(rd_be32(p + 4));
}

static std::string cstr_trim(const uint8_t* p, size_t max_len) {
    size_t n = 0;
    while (n < max_len && p[n] != 0) n++;
    std::string s(reinterpret_cast<const char*>(p), n);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) start++;
    return s.substr(start);
}

SuperblockResult inspect_superblock_buffers(
    const uint8_t* sec0, size_t sec0_len,
    const uint8_t* sec8, size_t sec8_len,
    const uint8_t* sec64, size_t sec64_len,
    const uint8_t* sec128, size_t sec128_len
) {
    SuperblockResult r;

    if (sec0 && sec0_len >= 11) {
        if (std::memcmp(sec0 + 3, "-FVE-FS-", 8) == 0) {
            r.detected = true; r.fs = "bitlocker"; r.encrypted = true; return r;
        }
        if (sec0_len >= 8 && std::memcmp(sec0, "LUKS\xba\xbe", 6) == 0) {
            uint16_t ver = (static_cast<uint16_t>(sec0[6]) << 8) | sec0[7];
            r.detected = true; r.fs = (ver >= 2) ? "luks2" : "luks"; r.encrypted = true;
            if (ver >= 2 && sec0_len >= 72) r.label = cstr_trim(sec0 + 24, 48);
            return r;
        }
        if (sec0_len >= 9 && std::memcmp(sec0, "GEOM::ELI", 9) == 0) {
            r.detected = true; r.fs = "geli"; r.encrypted = true; return r;
        }
        if (sec0_len >= 8 && std::memcmp(sec0, "HAMMER2\0", 8) == 0) {
            r.detected = true; r.fs = "hammer2"; return r;
        }
        if (sec0_len >= 120 && std::memcmp(sec0, "XFSB", 4) == 0) {
            r.detected = true; r.fs = "xfs"; r.label = cstr_trim(sec0 + 108, 12); return r;
        }
        if (std::memcmp(sec0 + 3, "NTFS    ", 8) == 0) {
            r.detected = true; r.fs = "ntfs"; return r;
        }
        if (std::memcmp(sec0 + 3, "EXFAT   ", 8) == 0) {
            r.detected = true; r.fs = "exfat"; return r;
        }
        if (sec0_len >= 1200 && rd_le16(sec0 + 1080) == 0xEF53) {
            uint32_t compat = rd_le32(sec0 + 1116);
            uint32_t incompat = rd_le32(sec0 + 1120);
            bool has_journal = (compat & 0x0004U) != 0;
            bool is_ext4 = (incompat & 0x0040U) != 0 || (incompat & 0x0080U) != 0;
            r.detected = true;
            r.fs = is_ext4 ? "ext4" : (has_journal ? "ext3" : "ext2");
            r.label = cstr_trim(sec0 + 1144, 16);
            return r;
        }
        if (sec0_len >= 90 && std::memcmp(sec0 + 82, "FAT32   ", 8) == 0) {
            r.detected = true; r.fs = "fat32"; r.label = cstr_trim(sec0 + 71, 11); return r;
        }
        if (sec0_len >= 62 && (std::memcmp(sec0 + 54, "FAT16   ", 8) == 0 || std::memcmp(sec0 + 54, "FAT12   ", 8) == 0)) {
            r.detected = true;
            r.fs = (std::memcmp(sec0 + 54, "FAT16   ", 8) == 0) ? "fat16" : "fat12";
            r.label = cstr_trim(sec0 + 43, 11);
            return r;
        }
    }

    // BSD UFS1 / FFS at 8 KB + 1372
    if (sec8 && sec8_len >= 1376) {
        uint32_t le = rd_le32(sec8 + 1372);
        uint32_t be = rd_be32(sec8 + 1372);
        if (le == 0x00011954U || be == 0x00011954U) {
            r.detected = true; r.fs = "ufs1"; return r;
        }
    }

    // Btrfs (65600) & UFS2 (65536 + 1372)
    if (sec64 && sec64_len >= 556 && std::memcmp(sec64 + 64, "_BHRfS_M", 8) == 0) {
        r.detected = true; r.fs = "btrfs"; r.label = cstr_trim(sec64 + 299, 256); return r;
    }
    if (sec64 && sec64_len >= 1376) {
        uint32_t le = rd_le32(sec64 + 1372);
        uint32_t be = rd_be32(sec64 + 1372);
        if (le == 0x19540119U || be == 0x19540119U) {
            r.detected = true; r.fs = "ufs2"; return r;
        }
    }

    // OpenZFS uberblock at 128 KB
    if (sec128 && sec128_len >= 8) {
        uint64_t le = rd_le64(sec128);
        uint64_t be = rd_be64(sec128);
        if (le == 0x0000000000bab10cULL || be == 0x0000000000bab10cULL) {
            r.detected = true; r.fs = "zfs"; return r;
        }
    }

    return r;
}

SuperblockResult inspect_superblock_file(const std::string& path) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f.is_open()) return SuperblockResult();

    std::vector<uint8_t> sec0(4096, 0), sec8(4096, 0), sec64(4096, 0), sec128(64, 0);
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(sec0.data()), static_cast<std::streamsize>(sec0.size()));
    size_t n0 = static_cast<size_t>(f.gcount());

    f.clear();
    f.seekg(8192, std::ios::beg);
    f.read(reinterpret_cast<char*>(sec8.data()), static_cast<std::streamsize>(sec8.size()));
    size_t n8 = static_cast<size_t>(f.gcount());

    f.clear();
    f.seekg(65536, std::ios::beg);
    f.read(reinterpret_cast<char*>(sec64.data()), static_cast<std::streamsize>(sec64.size()));
    size_t n64 = static_cast<size_t>(f.gcount());

    f.clear();
    f.seekg(131072, std::ios::beg);
    f.read(reinterpret_cast<char*>(sec128.data()), static_cast<std::streamsize>(sec128.size()));
    size_t n128 = static_cast<size_t>(f.gcount());

    return inspect_superblock_buffers(
        sec0.data(), n0,
        sec8.data(), n8,
        sec64.data(), n64,
        sec128.data(), n128
    );
}

std::vector<MountRecord> parse_bsd_mounts(const std::string& raw) {
    std::vector<MountRecord> out;
    std::istringstream iss(raw);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        size_t on_pos = line.find(" on ");
        size_t type_pos = line.find(" type ");
        if (on_pos != std::string::npos && type_pos != std::string::npos && type_pos > on_pos) {
            MountRecord m;
            m.device = line.substr(0, on_pos);
            m.mount_point = line.substr(on_pos + 4, type_pos - (on_pos + 4));
            std::string rest = line.substr(type_pos + 6);
            size_t lp = rest.find(" (");
            if (lp != std::string::npos) {
                m.fs_type = rest.substr(0, lp);
                std::string opts = rest.substr(lp + 2);
                m.read_only = (opts.find("read-only") != std::string::npos || opts.find("ro") != std::string::npos);
            } else {
                m.fs_type = rest;
            }
            out.push_back(m);
        } else {
            std::istringstream ls(line);
            MountRecord m;
            std::string opts;
            if (ls >> m.device >> m.mount_point >> m.fs_type >> opts) {
                m.read_only = (opts == "ro" || opts.find(",ro") != std::string::npos || opts.find("ro,") != std::string::npos);
                out.push_back(m);
            }
        }
    }
    return out;
}

std::vector<LockRecord> parse_bsd_fstat(const std::string& raw) {
    std::vector<LockRecord> out;
    std::istringstream iss(raw);
    std::string line;
    bool first = true;
    while (std::getline(iss, line)) {
        if (first) { first = false; continue; }
        std::istringstream ls(line);
        LockRecord rec;
        std::string fd_col;
        if (ls >> rec.user >> rec.command >> rec.pid >> fd_col >> rec.mount_point) {
            out.push_back(rec);
        }
    }
    return out;
}

bool is_protected_bsd_process(uint32_t pid, const std::string& cmd) {
    if (pid <= 1) return true;
    static const char* kProtected[] = {
        "init", "kernel", "devd", "hotplugd", "unimountd", "sshd", "syslogd", "Xorg", NULL
    };
    for (int i = 0; kProtected[i] != NULL; i++) {
        if (cmd == kProtected[i]) return true;
    }
    return false;
}

bool is_valid_bsd_mount_point(const std::string& mp) {
    if (mp.empty() || mp[0] != '/') return false;
    if (mp.find("..") != std::string::npos) return false;
    static const char* kSystem[] = {
        "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/libexec", "/rescue", "/root", "/sbin", "/usr", "/var", NULL
    };
    for (int i = 0; kSystem[i] != NULL; i++) {
        if (mp == kSystem[i]) return false;
    }
    return true;
}

} // namespace unimount_bsd_legacy
