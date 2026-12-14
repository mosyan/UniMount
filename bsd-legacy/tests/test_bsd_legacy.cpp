#include "../src/bsd_legacy_core.h"

#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

using namespace unimount_bsd_legacy;

int main() {
    // 1. UFS1 at 8 KB offset
    std::vector<uint8_t> sec8(4096, 0);
    sec8[1372] = 0x54; sec8[1373] = 0x19; sec8[1374] = 0x01; sec8[1375] = 0x00;
    auto r1 = inspect_superblock_buffers(nullptr, 0, sec8.data(), sec8.size(), nullptr, 0, nullptr, 0);
    assert(r1.detected && r1.fs == "ufs1");

    // 2. UFS2 at 64 KB offset
    std::vector<uint8_t> sec64(4096, 0);
    sec64[1372] = 0x19; sec64[1373] = 0x01; sec64[1374] = 0x54; sec64[1375] = 0x19;
    auto r2 = inspect_superblock_buffers(nullptr, 0, nullptr, 0, sec64.data(), sec64.size(), nullptr, 0);
    assert(r2.detected && r2.fs == "ufs2");

    // 3. EXT4 + Label
    std::vector<uint8_t> ext4(4096, 0);
    ext4[1080] = 0x53; ext4[1081] = 0xEF;
    ext4[1116] = 0x04;
    ext4[1120] = 0x40;
    std::memcpy(&ext4[1144], "LEGACY_BSD", 10);
    auto r3 = inspect_superblock_buffers(ext4.data(), ext4.size(), nullptr, 0, nullptr, 0, nullptr, 0);
    assert(r3.detected && r3.fs == "ext4" && r3.label == "LEGACY_BSD");

    // 4. OpenZFS uberblock at 128 KB
    std::vector<uint8_t> sec128(64, 0);
    sec128[0] = 0x0c; sec128[1] = 0xb1; sec128[2] = 0xba; sec128[3] = 0x00;
    auto r4 = inspect_superblock_buffers(nullptr, 0, nullptr, 0, nullptr, 0, sec128.data(), sec128.size());
    assert(r4.detected && r4.fs == "zfs");

    // 5. Dual BSD mount parser (FreeBSD + OpenBSD)
    auto m = parse_bsd_mounts("/dev/ada0p2\t/\tufs\trw\t1\t1\n/dev/sd1i on /mnt/ext type ext2fs (local, read-only)\n");
    assert(m.size() == 2);
    assert(m[0].fs_type == "ufs" && !m[0].read_only);
    assert(m[1].fs_type == "ext2fs" && m[1].read_only);

    // 6. fstat lock parser + protected guard + mount point guard
    auto locks = parse_bsd_fstat("USER CMD PID FD MOUNT\nroot devd 42 3 /media/USB\nmosyans sh 999 wd /media/USB\n");
    assert(locks.size() == 2);
    assert(is_protected_bsd_process(locks[0].pid, locks[0].command));
    assert(!is_protected_bsd_process(locks[1].pid, locks[1].command));
    assert(is_valid_bsd_mount_point("/media/USB"));
    assert(!is_valid_bsd_mount_point("/boot"));

    std::cout << "ALL BSD-LEGACY C++11 UNIT TESTS PASSED!\n";
    return 0;
}
