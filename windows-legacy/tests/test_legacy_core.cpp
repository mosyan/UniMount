// =============================================================================
// UniMount Legacy C++17 Core Automated Unit Test Suite
// Tests: 16 Magic-Bytes formats, Raw Superblocks (EXT4, BitLocker, LUKS2,
//        Btrfs, UFS2), Smart Naming, Drive Letter Allocator, Config & Logs.
// =============================================================================

#include "../src/core/json_util.h"
#include "../src/core/unimount_core.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif

using namespace unimount;

static void write_bin(const std::string& p, const std::vector<uint8_t>& data) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

static void test_magic_bytes(const std::string& dir) {
    auto mk = [](const char* s, size_t n) {
        return std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(s),
                                    reinterpret_cast<const uint8_t*>(s) + n);
    };

    std::vector<uint8_t> iso(0x8001 + 5 + 128, 0);
    std::memcpy(iso.data() + 0x8001, "CD001", 5);

    std::vector<uint8_t> dmg(1024, 0);
    std::memcpy(dmg.data() + 512, "koly", 4);

    std::vector<uint8_t> gpt(0x200 + 64, 0);
    std::memcpy(gpt.data() + 0x200, "EFI PART", 8);

    std::vector<uint8_t> ext4(0x438 + 64, 0);
    std::memcpy(ext4.data() + 0x438, "\x53\xEF", 2);

    std::vector<uint8_t> vhdx(128, 0);
    std::memcpy(vhdx.data(), "vhdxfile", 8);

    std::vector<uint8_t> vhd(600, 0);
    std::memcpy(vhd.data(), "conectix", 8);

    struct Case { const char* name; std::vector<uint8_t> data; const char* expected; };
    std::vector<Case> cases = {
        {"r_qcow2.bin",    mk("QFI\xFB\x00\x00\x00\x03", 8), "qcow2"},
        {"r_vmdk.img",     mk("KDMV\x01\x00\x00\x00", 8), "vmdk"},
        {"r_vdi.bin",      mk("<<< Oracle VM VirtualBox Disk Image >>>", 39), "vdi"},
        {"r_vhdx.bin",     vhdx, "vhdx"},
        {"r_vhd.bin",      vhd, "vhd"},
        {"r_sparse.bin",   mk("sprs\x00\x00\x00\x00", 8), "sparseimage"},
        {"r_dmg.bin",      dmg, "dmg"},
        {"r_e01.bin",      mk("EVF\x09\x0D\x0A\xFF\x00", 8), "e01"},
        {"r_squashfs.bin", mk("hsqs\x00\x00\x00\x00", 8), "squashfs"},
        {"r_iso.bin",      iso, "iso"},
        {"r_gpt.bin",      gpt, "raw"},
        {"r_ext4.bin",     ext4, "raw"},
        {"r_zst.unk",      mk("\x28\xB5\x2F\xFD\x00\x00", 6), "zst"},
        {"r_zip.dat",      mk("PK\x03\x04\x14\x00", 6), "zip"},
        {"r_wim.bin",      mk("MSWIM\x00\x00\x00\x01", 9), "wim"},
        {"r_luks.bin",     mk("LUKS\xBA\xBE\x00\x02", 8), "luks"},
    };

    for (const auto& c : cases) {
        std::string fp = dir + "/" + c.name;
        write_bin(fp, c.data);
        MagicResult res = detect_image_magic(fp);
        if (res.format != c.expected || res.source != "magic") {
            std::cerr << "FAIL magic " << c.name << ": got '" << res.format << "' expected '" << c.expected << "'\n";
            std::exit(1);
        }
        std::cout << "PASS magic: " << c.name << " -> " << res.format << "\n";
        std::remove(fp.c_str());
    }
}

static void test_superblocks() {
    // EXT4
    std::vector<uint8_t> ext(4096, 0);
    ext[1080] = 0x53; ext[1081] = 0xEF;
    ext[1082] = 0x01; // clean
    ext[1116] = 0x04; // journal
    ext[1120] = 0x40; // extents
    std::memcpy(ext.data() + 1144, "KALI_LINUX", 10);
    SuperblockInfo sb;
    assert(inspect_superblock_bytes(ext.data(), ext.size(), nullptr, 0, sb));
    assert(sb.fs == "ext4" && sb.label == "KALI_LINUX" && sb.state == "clean");
    std::cout << "PASS superblock: EXT4 + label\n";

    // BitLocker
    std::vector<uint8_t> bl(4096, 0);
    std::memcpy(bl.data() + 3, "-FVE-FS-", 8);
    assert(inspect_superblock_bytes(bl.data(), bl.size(), nullptr, 0, sb));
    assert(sb.encrypted && sb.fs == "bitlocker");
    std::cout << "PASS superblock: BitLocker\n";

    // LUKS2
    std::vector<uint8_t> luks(4096, 0);
    std::memcpy(luks.data(), "LUKS\xBA\xBE", 6);
    luks[7] = 2;
    assert(inspect_superblock_bytes(luks.data(), luks.size(), nullptr, 0, sb));
    assert(sb.encrypted && sb.fs == "luks2");
    std::cout << "PASS superblock: LUKS2\n";

    // Btrfs + UFS2
    std::vector<uint8_t> btrfs(2048, 0);
    std::memcpy(btrfs.data() + 64, "_BHRfS_M", 8);
    std::memcpy(btrfs.data() + 299, "ARCH_BTRFS", 10);
    assert(inspect_superblock_bytes(nullptr, 0, btrfs.data(), btrfs.size(), sb));
    assert(sb.fs == "btrfs" && sb.label == "ARCH_BTRFS");
    std::cout << "PASS superblock: Btrfs + label\n";

    std::vector<uint8_t> ufs(2048, 0);
    ufs[1372] = 0x19; ufs[1373] = 0x01; ufs[1374] = 0x54; ufs[1375] = 0x19;
    assert(inspect_superblock_bytes(nullptr, 0, ufs.data(), ufs.size(), sb));
    assert(sb.fs == "ufs");
    std::vector<uint8_t> ufs1(2048, 0);
    ufs1[1372] = 0x54; ufs1[1373] = 0x19; ufs1[1374] = 0x01; ufs1[1375] = 0x00;
    assert(inspect_superblock_bytes(nullptr, 0, nullptr, 0, sb, ufs1.data(), ufs1.size()));
    assert(sb.fs == "ufs");
    std::cout << "PASS superblock: FreeBSD UFS1 & UFS2\n";

    // ReFS & FAT16
    std::vector<uint8_t> refs(512, 0);
    std::memcpy(refs.data() + 3, "ReFS\0", 5);
    assert(inspect_superblock_bytes(refs.data(), refs.size(), nullptr, 0, sb));
    assert(sb.fs == "refs");
    std::vector<uint8_t> fat16(512, 0);
    std::memcpy(fat16.data() + 43, "LEGACY_FAT ", 11);
    std::memcpy(fat16.data() + 54, "FAT16   ", 8);
    assert(inspect_superblock_bytes(fat16.data(), fat16.size(), nullptr, 0, sb));
    assert(sb.fs == "fat16" && sb.label == "LEGACY_FAT");

    std::vector<uint8_t> swap2(4096, 0);
    std::memcpy(swap2.data() + 4086, "SWAPSPACE2", 10);
    assert(inspect_superblock_bytes(swap2.data(), swap2.size(), nullptr, 0, sb));
    assert(sb.fs == "linux_swap");
    std::cout << "PASS superblock: ReFS, FAT16 & Linux SWAPSPACE2\n";

    uint64_t two_gb = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    assert(should_exclude_partition(two_gb - 1, false, "ms_basic_data", 0x07, "Basic", "D", "D", "ntfs"));
    assert(should_exclude_partition(4 * two_gb, false, "efi", -1, "EFI", "EFI", "EFI", "fat32"));
    assert(should_exclude_partition(4 * two_gb, false, "ms_reserved", -1, "Microsoft Reserved", "", "", ""));
    assert(should_exclude_partition(4 * two_gb, false, "linux_swap", 0x82, "Swap", "", "", "swap2"));
    assert(should_exclude_partition(4 * two_gb, false, "unknown", 0xEE, "MBR", "", "", ""));
    assert(!should_exclude_partition(two_gb, false, "linux_fs", 0x83, "Linux", "Kali", "KALI", "ext4"));
    std::cout << "PASS partition index filters: 2GB min + Swap/Swap2/EFI/MBR/MSR exclusion\n";
}

static void test_naming_and_config() {
    std::string name, src;
    PartitionRule r;
    r.naming_mode = "custom";
    r.custom_name = "Win XP Data";
    resolve_volume_name("FS_LBL", "GPT_NM", "ntfs", "disk0p2", &r, name, src);
    assert(name == "Win_XP_Data");
    assert(pick_available_drive_letter({'C', 'D', 'E'}, "") == "F:\\");
    assert(pick_available_drive_letter({'C', 'D', 'E'}, "M:") == "M:\\");
    std::cout << "PASS naming & drive letter allocator\n";

    UniMountConfig cfg = load_config();
    cfg.global_settings.mount_profile = "forensic";
    RecentImage tr{"C:\\foo\\img[1].iso", "img[1].iso", "ISO", true, "now"};
    cfg.recent_images.push_back(tr);
    PartitionRule pr;
    pr.gpt_uuid = "11111111-2222-3333-4444-555555555555";
    pr.filesystem = "ext4";
    pr.custom_name = "data{v2}";
    pr.write_blocker = true;
    cfg.partition_rules[pr.gpt_uuid] = pr;
    assert(save_config(cfg));
    UniMountConfig loaded = load_config();
    assert(loaded.global_settings.mount_profile == "forensic");
    assert(!loaded.recent_images.empty() && loaded.recent_images.back().file_name == "img[1].iso");
    assert(loaded.partition_rules.count(pr.gpt_uuid) == 1 && loaded.partition_rules[pr.gpt_uuid].custom_name == "data{v2}");
    log_msg("INFO", "Unit test log entry");
    auto logs = read_recent_logs(10);
    assert(!logs.empty());
    std::cout << "PASS atomic config & quote-aware JSON parser (brackets/braces in strings)\n";

    // Security primitives: 256-bit API token, constant-time compare & Origin whitelist
    std::string tok = generate_and_store_api_token();
    assert(tok.size() == 64);
    assert(read_api_token() == tok);
    assert(constant_time_eq(tok, read_api_token()));
    assert(!constant_time_eq(tok, std::string(64, '0')));
    assert(!constant_time_eq("abc", "abcd"));
    assert(is_allowed_origin(""));
    assert(is_allowed_origin("http://127.0.0.1:19845"));
    assert(is_allowed_origin("http://tauri.localhost"));
    assert(!is_allowed_origin("https://evil.example.com"));
    assert(!is_allowed_origin("http://127.0.0.1:19845.evil.com"));
    std::cout << "PASS security primitives (256-bit API token, constant-time eq, Origin CSRF guard)\n";
}

int main() {
    std::string tmp_dir =
#ifdef _WIN32
        "C:\\Windows\\Temp\\unimount_legacy_test";
#else
        "/tmp/unimount_legacy_test";
#endif
#ifdef _WIN32
    _mkdir(tmp_dir.c_str());
    _putenv_s("UNIMOUNT_DATA_DIR", tmp_dir.c_str());
#else
    mkdir(tmp_dir.c_str(), 0755);
    setenv("UNIMOUNT_DATA_DIR", tmp_dir.c_str(), 1);
#endif

    test_magic_bytes(tmp_dir);
    test_superblocks();
    test_naming_and_config();

    std::cout << "\nALL LEGACY CORE UNIT TESTS PASSED!\n";
    return 0;
}

