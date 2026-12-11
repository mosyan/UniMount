#pragma once
// =============================================================================
// UniMount Windows Legacy / Classic Edition - Core Header (NT 5.1 XP SP3+)
// Zero runtime dependencies. Compiles cleanly on Win32 x86/x64 & POSIX (tests).
// =============================================================================

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace unimount {

constexpr const char* VERSION = "1.0.0";
constexpr int API_PORT = 19845;
constexpr const char* SERVICE_NAME = "UniMountService";
constexpr uint64_t MIN_LISTABLE_SIZE_BYTES = 2ULL * 1024ULL * 1024ULL * 1024ULL; // 2 GB minimum

struct MagicResult {
    std::string format;
    std::string description;
    std::string source; // "magic" | "extension" | "none"
};

struct SuperblockInfo {
    std::string fs;
    std::string label;
    std::string state;           // "clean" | "dirty" | "needs_journal_replay" | "encrypted"
    std::string family;
    bool encrypted = false;
    std::string encryption_type;
};

struct PartitionRule {
    std::string gpt_uuid;
    std::string filesystem;
    bool enabled = true;
    bool auto_mount_boot = true;
    std::string mount_mode = "rw";
    std::string auto_mount_policy;
    std::string naming_mode = "auto_gparted";
    std::string custom_name;
    std::string drive_letter;
    bool safe_ro_fallback = true;
    bool anti_junk = true;
    bool run_fsck_premount = false;
    std::string custom_icon = "auto";
    bool ignored = false;
    bool write_blocker = false;
    std::string symlink_path;
};

struct RecentImage {
    std::string file_path;
    std::string file_name;
    std::string format;
    bool pinned = false;
    std::string last_mounted_at;
};

struct MountedImage {
    std::string id;
    std::string file_path;
    std::string file_name;
    std::string format;
    std::string engine;
    std::string mount_point;
    std::string dev_node;
    std::string staging_dir;
    std::string mode = "ro";
    bool overlay = false;
    std::string overlay_path;
    std::string mounted_at;
};

struct PartitionInfo {
    std::string bsd_name;          // disk0p4
    std::string device_node;       // \\.\PhysicalDrive0
    uint32_t disk_number = 0;
    uint32_t partition_number = 0;
    uint64_t offset_bytes = 0;
    std::string volume_guid_path;  // e.g. "\\?\Volume{...}\"
    std::string gpt_uuid;
    std::string filesystem;
    std::string fs_label;
    std::string gpt_name;
    std::string content_type;
    uint64_t size_bytes = 0;
    uint64_t free_bytes = 0;
    bool internal = true;
    bool mounted = false;
    std::string mount_point;       // e.g. "E:\"
    bool read_write = false;
    bool read_only = false;
    std::string driver;
    std::string engine_label;
    bool is_system_partition = false;
    bool is_host_os_drive = false;
    std::string superblock_state = "clean";
    bool encrypted = false;
    std::string encryption_type;
    std::string resolved_name;
    std::string target_mount_point;
    std::string naming_source;
    PartitionRule rule;
};

struct LockInfo {
    uint32_t pid = 0;
    std::string command;
    std::string user;
    std::string path;
};

struct GlobalSettings {
    bool auto_mount_on_boot = true;
    bool safe_unmount_on_shutdown = true;
    bool anti_junk = true;
    std::string mount_profile = "normal"; // normal | forensic | minimalist
};

struct UniMountConfig {
    GlobalSettings global_settings;
    std::map<std::string, PartitionRule> partition_rules;
    std::vector<RecentImage> recent_images;
};

// Core Magic-Bytes & Superblock APIs (platform-independent)
MagicResult detect_image_magic(const std::string& path);
bool inspect_superblock_bytes(const uint8_t* head, size_t head_len,
                              const uint8_t* sec64, size_t sec64_len,
                              SuperblockInfo& out,
                              const uint8_t* sec8 = nullptr, size_t sec8_len = 0);

// Smart Naming & Classification
bool is_meaningful_name(const std::string& s);
std::string sanitize_volume_name(const std::string& s);
void resolve_volume_name(const std::string& fs_label,
                         const std::string& gpt_name,
                         const std::string& filesystem,
                         const std::string& bsd_name,
                         const PartitionRule* rule,
                         std::string& out_name,
                         std::string& out_source);
std::string pick_available_drive_letter(const std::vector<char>& used,
                                        const std::string& preferred);
std::string classify_gpt_type_guid(const std::string& guid);
bool is_ignored_gpt_type(const std::string& kind);
bool is_ignored_mbr_type(uint8_t mbr_type);
bool is_system_partition_kind(const std::string& kind,
                              const std::string& content_type,
                              const std::string& gpt_name,
                              const std::string& fs_label);
bool should_exclude_partition(uint64_t size_bytes,
                              bool is_host_os,
                              const std::string& gpt_kind,
                              int mbr_type,
                              const std::string& content_type,
                              const std::string& gpt_name,
                              const std::string& fs_label,
                              const std::string& detected_fs);

// Config, Logging & Storage
std::string get_data_dir();
std::string get_log_path();
void log_msg(const std::string& level, const std::string& msg);
std::vector<std::string> read_recent_logs(size_t limit);
UniMountConfig load_config();
bool save_config(const UniMountConfig& cfg);
void record_recent_image(const std::string& file_path, const std::string& fmt);
std::vector<MountedImage> load_mounted_images();
void save_mounted_images(const std::vector<MountedImage>& items);

// Win32 / OS Disk, Engines & Unified API Dispatcher
bool is_process_elevated();
bool is_nt5_xp();
char get_host_os_drive_letter();
std::string get_windows_version_label();
std::vector<char> get_used_drive_letters();
std::vector<PartitionInfo> scan_partitions(bool force_refresh = false);
bool find_partition(const std::string& query, PartitionInfo& out, bool force_refresh = false);
bool set_partition_readonly(const PartitionInfo& part, bool readonly);
std::string detect_engines_json();
std::string detect_image_engines_json();
std::string find_binary(const std::vector<std::string>& names);

// Security & Process Helpers (No-Shell CreateProcess + 256-bit API Token)
std::string generate_and_store_api_token();
std::string read_api_token();
void delete_api_token();
bool constant_time_eq(const std::string& a, const std::string& b);
bool is_allowed_origin(const std::string& origin);
int run_process_no_shell(const std::string& exe, const std::vector<std::string>& args);

// Unified JSON Action Dispatcher
std::string handle_action_json(const std::string& action, const std::string& payload_json);
void unmount_all_on_shutdown();
void mount_all_on_boot();

} // namespace unimount
