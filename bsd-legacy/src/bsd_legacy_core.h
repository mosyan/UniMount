#ifndef UNIMOUNT_BSD_LEGACY_CORE_H
#define UNIMOUNT_BSD_LEGACY_CORE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace unimount_bsd_legacy {

struct SuperblockResult {
    bool detected = false;
    std::string fs;
    std::string label;
    bool encrypted = false;
};

struct MountRecord {
    std::string device;
    std::string mount_point;
    std::string fs_type;
    bool read_only = false;
};

struct LockRecord {
    uint32_t pid = 0;
    std::string user;
    std::string command;
    std::string mount_point;
};

SuperblockResult inspect_superblock_buffers(
    const uint8_t* sec0, size_t sec0_len,
    const uint8_t* sec8, size_t sec8_len,
    const uint8_t* sec64, size_t sec64_len,
    const uint8_t* sec128, size_t sec128_len
);

SuperblockResult inspect_superblock_file(const std::string& path);

std::vector<MountRecord> parse_bsd_mounts(const std::string& raw);
std::vector<LockRecord> parse_bsd_fstat(const std::string& raw);
bool is_protected_bsd_process(uint32_t pid, const std::string& cmd);
bool is_valid_bsd_mount_point(const std::string& mp);

} // namespace unimount_bsd_legacy

#endif
