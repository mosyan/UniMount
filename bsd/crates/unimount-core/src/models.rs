//! Shared JSON Data Models for UniMount BSD Family Edition
//!
//! Maintains 100% JSON schema parity with Linux, macOS, and Windows UniMount
//! so the shared `app/ui/` Control Center and `unimount` CLI work seamlessly.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniMountConfig {
    #[serde(default = "default_app_name")]
    pub app_name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub global_settings: GlobalSettings,
    #[serde(default)]
    pub partition_rules: BTreeMap<String, PartitionRule>,
    #[serde(default)]
    pub recent_images: Vec<RecentImage>,
}

fn default_app_name() -> String {
    "UniMount by Mosyans".to_string()
}

fn default_version() -> String {
    crate::VERSION.to_string()
}

impl Default for UniMountConfig {
    fn default() -> Self {
        Self {
            app_name: default_app_name(),
            version: default_version(),
            global_settings: GlobalSettings::default(),
            partition_rules: BTreeMap::new(),
            recent_images: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettings {
    #[serde(default = "default_true")]
    pub auto_mount_on_boot: bool,
    #[serde(default = "default_true")]
    pub safe_unmount_on_shutdown: bool,
    #[serde(default)]
    pub unmount_on_sleep: bool,
    #[serde(default = "default_naming_mode")]
    pub default_naming_mode: String,
    #[serde(default = "default_rw")]
    pub default_mount_mode: String,
    #[serde(default = "default_true")]
    pub safe_ro_fallback_on_dirty: bool,
    #[serde(default = "default_true")]
    pub anti_macos_junk: bool,
    #[serde(default = "default_true")]
    pub disable_spotlight_indexing: bool,
    #[serde(default = "default_true")]
    pub anti_windows_junk: bool,
    #[serde(default = "default_true")]
    pub anti_linux_indexer: bool,
    #[serde(default = "default_true")]
    pub warn_fast_startup: bool,
    #[serde(default = "default_uid")]
    pub default_linux_uid: u32,
    #[serde(default = "default_uid")]
    pub default_linux_gid: u32,
    #[serde(default = "default_true")]
    pub auto_import_zfs_pools: bool,
    #[serde(default = "default_profile")]
    pub mount_profile: String,
}

fn default_true() -> bool {
    true
}
fn default_naming_mode() -> String {
    "auto_gparted".to_string()
}
fn default_rw() -> String {
    "rw".to_string()
}
fn default_uid() -> u32 {
    0
}
fn default_profile() -> String {
    "normal".to_string()
}

impl Default for GlobalSettings {
    fn default() -> Self {
        Self {
            auto_mount_on_boot: true,
            safe_unmount_on_shutdown: true,
            unmount_on_sleep: false,
            default_naming_mode: default_naming_mode(),
            default_mount_mode: default_rw(),
            safe_ro_fallback_on_dirty: true,
            anti_macos_junk: true,
            disable_spotlight_indexing: true,
            anti_windows_junk: true,
            anti_linux_indexer: true,
            warn_fast_startup: true,
            default_linux_uid: 0,
            default_linux_gid: 0,
            auto_import_zfs_pools: true,
            mount_profile: default_profile(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionRule {
    #[serde(default)]
    pub gpt_uuid: String,
    #[serde(default)]
    pub filesystem: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_mount_boot: bool,
    #[serde(default = "default_rw")]
    pub mount_mode: String,
    #[serde(default)]
    pub auto_mount_policy: Option<String>,
    #[serde(default = "default_naming_mode")]
    pub naming_mode: String,
    #[serde(default)]
    pub custom_name: String,
    #[serde(default)]
    pub drive_letter: Option<String>,
    #[serde(default = "default_true")]
    pub safe_ro_fallback: bool,
    #[serde(default = "default_true")]
    pub anti_macos_junk: bool,
    #[serde(default = "default_true")]
    pub disable_spotlight: bool,
    #[serde(default)]
    pub run_fsck_premount: bool,
    #[serde(default)]
    pub linux_uid: u32,
    #[serde(default)]
    pub linux_gid: u32,
    #[serde(default)]
    pub idmap_current_user: bool,
    #[serde(default)]
    pub selinux_container_context: bool,
    #[serde(default)]
    pub steam_ntfs_guard: bool,
    #[serde(default = "default_icon")]
    pub custom_icon: String,
    #[serde(default)]
    pub ignored: bool,
    #[serde(default)]
    pub write_blocker: bool,
    #[serde(default)]
    pub symlink_path: String,
    #[serde(default)]
    pub notes: String,
}

fn default_icon() -> String {
    "auto".to_string()
}

impl Default for PartitionRule {
    fn default() -> Self {
        Self::default_for("", "")
    }
}

impl PartitionRule {
    pub fn default_for(gpt_uuid: &str, filesystem: &str) -> Self {
        let is_ext = matches!(filesystem, "ext4" | "ext3" | "ext2");
        let auto_boot = matches!(
            filesystem,
            "ntfs"
                | "ext4"
                | "ext3"
                | "ext2"
                | "btrfs"
                | "xfs"
                | "f2fs"
                | "zfs"
                | "ufs"
                | "ffs"
                | "hammer"
                | "hammer2"
                | "exfat"
                | "fat32"
                | "hfs+"
        );
        Self {
            gpt_uuid: gpt_uuid.to_string(),
            filesystem: filesystem.to_string(),
            enabled: true,
            auto_mount_boot: auto_boot,
            mount_mode: "rw".to_string(),
            auto_mount_policy: None,
            naming_mode: "auto_gparted".to_string(),
            custom_name: String::new(),
            drive_letter: None,
            safe_ro_fallback: true,
            anti_macos_junk: true,
            disable_spotlight: true,
            run_fsck_premount: is_ext,
            linux_uid: 0,
            linux_gid: 0,
            idmap_current_user: false,
            selinux_container_context: false,
            steam_ntfs_guard: false,
            custom_icon: "auto".to_string(),
            ignored: false,
            write_blocker: false,
            symlink_path: String::new(),
            notes: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionInfo {
    /// BSD kernel partition name (e.g., `ada0p4`, `nvd0p2`, `dk0`, `sd0a`)
    pub bsd_name: String,
    /// Full BSD device node (e.g., `/dev/ada0p4`, `/dev/dk0`, `/dev/sd0a`)
    pub device_node: String,
    /// Parent disk name (e.g., `ada0`, `nvd0`, `wd0`, `sd0`)
    #[serde(default)]
    pub parent_disk: String,
    pub disk_number: u32,
    pub partition_number: u32,
    /// Stable device alias (`/dev/gptid/...`, `/dev/serno/...`, or DUID)
    #[serde(default)]
    pub volume_guid_path: String,
    /// Stable partition identifier (GPT UUID, OpenBSD DUID.part, or NetBSD wedge UUID)
    pub gpt_uuid: String,
    pub volume_uuid: String,
    pub filesystem: String,
    pub fs_label: String,
    pub gpt_name: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub internal: bool,
    pub mounted: bool,
    pub mount_point: String,
    pub read_write: bool,
    pub read_only: bool,
    pub driver: Option<String>,
    pub engine_label: String,
    pub smart_temp_c: Option<i32>,
    pub smart_health: Option<String>,
    #[serde(default)]
    pub usb_speed_mbps: Option<u32>,
    #[serde(default)]
    pub usb_bottleneck: bool,
    /// BSD-specific metadata (OpenBSD DUID, NetBSD wedge, FreeBSD GEOM class)
    #[serde(default)]
    pub duid: Option<String>,
    #[serde(default)]
    pub geom_class: Option<String>,
    #[serde(default)]
    pub wedge_name: Option<String>,
    pub is_system_partition: bool,
    #[serde(default)]
    pub is_host_os_drive: bool,
    #[serde(default)]
    pub sibling_os_root: Option<String>,
    pub apple_ro_trap: bool,
    pub superblock_state: String,
    pub encrypted: bool,
    pub encryption_type: Option<String>,
    pub resolved_name: String,
    pub target_mount_point: String,
    pub naming_source: String,
    pub rule: PartitionRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentImage {
    pub file_path: String,
    pub file_name: String,
    pub format: String,
    pub pinned: bool,
    pub last_mounted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountedImage {
    pub id: String,
    pub file_path: String,
    pub file_name: String,
    pub format: String,
    pub engine: String,
    pub mount_point: String,
    #[serde(default)]
    pub dev_node: Option<String>,
    #[serde(default)]
    pub staging_dir: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    pub mode: String,
    #[serde(default)]
    pub overlay: bool,
    #[serde(default)]
    pub overlay_path: Option<String>,
    #[serde(default)]
    pub sub_mounts: Vec<String>,
    pub mounted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockInfo {
    pub pid: u32,
    pub command: String,
    pub user: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResult {
    pub healthy: bool,
    #[serde(default)]
    pub clean: bool,
    #[serde(default)]
    pub hibernated: bool,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub requires_root: bool,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub success: bool,
    pub bsd_name: String,
    pub mount_point: String,
    pub seq_write_mbps: Option<f64>,
    pub seq_read_mbps: Option<f64>,
    pub read_only_test: bool,
    pub message: String,
}
