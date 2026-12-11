// =============================================================================
// Raw Superblock Inspector (C++17 — Windows XP SP3+)
// =============================================================================

#include "unimount_core.h"

#include <cstring>

namespace unimount {

static uint16_t rd_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static uint16_t rd_be16(const uint8_t* p) {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

static uint32_t rd_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static std::string read_cstr(const uint8_t* p, size_t max_len) {
    size_t len = 0;
    while (len < max_len && p[len] != 0) ++len;
    std::string s(reinterpret_cast<const char*>(p), len);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    return s;
}

bool inspect_superblock_bytes(const uint8_t* head, size_t head_len,
                              const uint8_t* sec64, size_t sec64_len,
                              SuperblockInfo& out,
                              const uint8_t* sec8, size_t sec8_len) {
    out = SuperblockInfo{};

    if (head && head_len >= 64) {
        // 1. BitLocker ("-FVE-FS-" at offset 3)
        if (std::memcmp(head + 3, "-FVE-FS-", 8) == 0) {
            out = {"bitlocker", "", "encrypted", "crypto", true, "bitlocker"};
            return true;
        }
        // 2. Linux LUKS / LUKS2 ("LUKS\xBA\xBE" at offset 0)
        if (head_len >= 256 && std::memcmp(head, "LUKS\xBA\xBE", 6) == 0) {
            uint16_t ver = rd_be16(head + 6);
            std::string lbl = (ver == 2) ? read_cstr(head + 24, 48)
                                         : ((ver == 1) ? read_cstr(head + 168, 32) : "");
            std::string tag = (ver == 2) ? "luks2" : "luks";
            out = {tag, lbl, "encrypted", "crypto", true, tag};
            return true;
        }
        // 3. XFS ("XFSB")
        if (head_len >= 120 && std::memcmp(head, "XFSB", 4) == 0) {
            out = {"xfs", read_cstr(head + 108, 12), "clean", "legacy_bridge", false, ""};
            return true;
        }
        // 4. NTFS
        if (std::memcmp(head + 3, "NTFS    ", 8) == 0) {
            out = {"ntfs", "", "clean", "native_windows", false, ""};
            return true;
        }
        // 5. exFAT
        if (std::memcmp(head + 3, "EXFAT   ", 8) == 0) {
            out = {"exfat", "", "clean", "native_windows", false, ""};
            return true;
        }
        // 6. Apple APFS ("NXSB" at offset 32)
        if (std::memcmp(head + 32, "NXSB", 4) == 0) {
            out = {"apfs", "", "clean", "apfs_driver", false, ""};
            return true;
        }
        // 7. Haiku BFS ("BFS1" at offset 544)
        if (head_len >= 600) {
            uint32_t bfs = rd_le32(head + 544);
            if (bfs == 0x42465331U || bfs == 0x31534642U) {
                out = {"bfs", read_cstr(head + 512, 32), "clean", "legacy_bridge", false, ""};
                return true;
            }
        }
        // 8. EXT2 / EXT3 / EXT4 (0xEF53 at offset 1080)
        if (head_len >= 1200 && rd_le16(head + 1080) == 0xEF53) {
            uint16_t st_flag = rd_le16(head + 1082);
            uint32_t compat = rd_le32(head + 1116);
            uint32_t incompat = rd_le32(head + 1120);
            std::string lbl = read_cstr(head + 1144, 16);
            bool has_journal = (compat & 0x0004U) != 0;
            bool is_ext4 = (incompat & 0x0040U) != 0 || (incompat & 0x0080U) != 0;
            bool needs_rec = (incompat & 0x0004U) != 0;
            std::string fs = is_ext4 ? "ext4" : (has_journal ? "ext3" : "ext2");
            std::string state = (st_flag == 1 && !needs_rec)
                                    ? "clean"
                                    : (needs_rec ? "needs_journal_replay" : "dirty");
            out = {fs, lbl, state, "ext2fsd", false, ""};
            return true;
        }
        // 9. Apple HFS+ / HFSX
        if (head_len >= 1030 && (std::memcmp(head + 1024, "H+", 2) == 0 ||
                                 std::memcmp(head + 1024, "HX", 2) == 0)) {
            out = {"hfs+", "", "clean", "hfs_driver", false, ""};
            return true;
        }
        // 10. F2FS
        if (head_len >= 2048 && rd_le32(head + 1024) == 0xF2F52010U) {
            out = {"f2fs", "", "clean", "legacy_bridge", false, ""};
            return true;
        }
        // 10b. Linux Swap / Swap2 / Hibernate signatures at offset 4086..4096
        if (head_len >= 4096) {
            if (std::memcmp(head + 4086, "SWAPSPACE2", 10) == 0 ||
                std::memcmp(head + 4086, "SWAP-SPACE", 10) == 0 ||
                std::memcmp(head + 4086, "S1SUSPEND\0", 10) == 0 ||
                std::memcmp(head + 4086, "S2SUSPEND\0", 10) == 0) {
                out = {"linux_swap", "", "clean", "swap", false, ""};
                return true;
            }
        }
        // 11. FAT32 & FAT16/12
        if (head_len >= 90 && std::memcmp(head + 82, "FAT32   ", 8) == 0) {
            out = {"fat32", read_cstr(head + 71, 11), "clean", "native_windows", false, ""};
            return true;
        }
        if (head_len >= 62 && (std::memcmp(head + 54, "FAT16   ", 8) == 0 ||
                               std::memcmp(head + 54, "FAT12   ", 8) == 0)) {
            std::string fs_tag = (std::memcmp(head + 54, "FAT16   ", 8) == 0) ? "fat16" : "fat12";
            out = {fs_tag, read_cstr(head + 43, 11), "clean", "native_windows", false, ""};
            return true;
        }
        // 12. ReFS ("ReFS\0" at offset 3)
        if (std::memcmp(head + 3, "ReFS\0", 5) == 0) {
            out = {"refs", "", "clean", "native_windows", false, ""};
            return true;
        }
    }

    // 12b. FreeBSD UFS1 (offset 8192 + 1372, magic 0x00011954 LE/BE)
    if (sec8 && sec8_len >= 1376) {
        uint32_t ufs1_le = rd_le32(sec8 + 1372);
        uint32_t ufs1_be = (static_cast<uint32_t>(sec8[1372]) << 24) |
                           (static_cast<uint32_t>(sec8[1373]) << 16) |
                           (static_cast<uint32_t>(sec8[1374]) << 8) |
                           static_cast<uint32_t>(sec8[1375]);
        if (ufs1_le == 0x00011954U || ufs1_be == 0x00011954U) {
            out = {"ufs", "", "clean", "ufs_driver", false, ""};
            return true;
        }
    }

    // 13. Btrfs ("_BHRfS_M" at 65536 + 64) & 14. FreeBSD UFS2 (0x19540119 at 65536 + 1372)
    if (sec64 && sec64_len >= 556 && std::memcmp(sec64 + 64, "_BHRfS_M", 8) == 0) {
        out = {"btrfs", read_cstr(sec64 + 299, 256), "clean", "winbtrfs", false, ""};
        return true;
    }
    if (sec64 && sec64_len >= 1376) {
        uint32_t ufs_m = rd_le32(sec64 + 1372);
        uint32_t ufs_m_be = (static_cast<uint32_t>(sec64[1372]) << 24) |
                            (static_cast<uint32_t>(sec64[1373]) << 16) |
                            (static_cast<uint32_t>(sec64[1374]) << 8) |
                            static_cast<uint32_t>(sec64[1375]);
        if (ufs_m == 0x19540119U || ufs_m_be == 0x19540119U) {
            out = {"ufs", "", "clean", "ufs_driver", false, ""};
            return true;
        }
    }

    return false;
}

} // namespace unimount

