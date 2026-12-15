//! Shared JSON Data Models for UniMount Linux Native
//!
//! Maintains 100% JSON schema parity with macOS & Windows UniMount so the
//! shared `app/ui/` Control Center and `unimount` CLI work seamlessly across OSes.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// Tolerate `null` values in legacy `config.json` files by deserializing to `T::default()`
/// instead of failing deserialization and resetting user rules.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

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
    0 // 0 = Auto-resolve active desktop user UID/GID at mount time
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub gpt_uuid: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub linux_uid: u32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub symlink_path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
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
    /// Linux block kernel name (e.g., `nvme0n1p4`, `sda2`, `mapper/luks-data`)
    pub bsd_name: String,
    /// Full Linux block device node (e.g., `/dev/nvme0n1p4`, `/dev/sda2`)
    pub device_node: String,
    /// Parent disk name (e.g., `nvme0n1`, `sda`)
    #[serde(default)]
    pub parent_disk: String,
    /// Numeric disk index (best-effort)
    pub disk_number: u32,
    /// 1-based partition number on disk
    pub partition_number: u32,
    /// Optional device UUID path (`/dev/disk/by-partuuid/...`)
    #[serde(default)]
    pub volume_guid_path: String,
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
    /// Negotiated USB link speed in Mbps when backed by a USB enclosure (e.g. 480, 5000, 10000).
    #[serde(default)]
    pub usb_speed_mbps: Option<u32>,
    /// True when an SSD/NVMe/high-capacity external drive is throttled to USB 2.0 (480 Mbps).
    #[serde(default)]
    pub usb_bottleneck: bool,
    /// Detected LUKS2 hardware tokens enrolled via `systemd-cryptenroll` (e.g. `systemd-tpm2`, `systemd-fido2`).
    #[serde(default)]
    pub luks_tokens: Vec<String>,
    pub is_system_partition: bool,
    /// True when this partition (or its backing slave device via LVM/dm-crypt/MD/Btrfs/ZFS)
    /// serves the live running Linux OS (`/`, `/boot`, `/boot/efi`, `/usr`, `/var`, `/home`, swap).
    #[serde(default)]
    pub is_host_os_drive: bool,
    /// Detected sibling operating system root when mounted (e.g. `"FreeBSD"`, `"Windows"`, `"macOS"`, `"Linux"`).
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
