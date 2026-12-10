//! Shared JSON Data Models for UniMount macOS Native Edition (Rust)
//!
//! 100% JSON schema parity with shared `app/ui/`, macOS Ruby v1.0, Linux Rust,
//! and Windows Rust, plus macOS Next-Gen models (PlatformCapabilities, APFS
//! Snapshots, Time Machine Sparsebundle Doctor, Boot Switcher, FSEvents Audit,
//! Chain-of-Custody Forensic Hash).

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// Deserialize explicit JSON `null` as `T::default()` (prevents legacy Ruby `config.json`
/// or UI payloads sending `"symlink_path": null` from failing deserialization).
pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn default_prefer_kextless() -> bool {
    cfg!(target_arch = "aarch64")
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
    pub strip_quarantine_xattr: bool,
    #[serde(default = "default_true")]
    pub strip_appledouble: bool,
    #[serde(default = "default_true")]
    pub unicode_nfc_bridge: bool,
    #[serde(default = "default_true")]
    pub pre_mount_interception: bool,
    #[serde(default = "default_true")]
    pub warn_fast_startup: bool,
    #[serde(default)]
    pub default_linux_uid: u32,
    #[serde(default)]
    pub default_linux_gid: u32,
    #[serde(default = "default_true")]
    pub auto_import_zfs_pools: bool,
    #[serde(default = "default_profile")]
    pub mount_profile: String,
    #[serde(default)]
    pub fsevents_audit_enabled: bool,
    #[serde(default = "default_prefer_kextless")]
    pub prefer_kextless_fuse: bool,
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
            strip_quarantine_xattr: true,
            strip_appledouble: true,
            unicode_nfc_bridge: true,
            pre_mount_interception: true,
            warn_fast_startup: true,
            default_linux_uid: 0,
            default_linux_gid: 0,
            auto_import_zfs_pools: true,
            mount_profile: default_profile(),
            fsevents_audit_enabled: false,
            prefer_kextless_fuse: cfg!(target_arch = "aarch64"),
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
    #[serde(default = "default_rw", deserialize_with = "deserialize_null_default")]
    pub mount_mode: String,
    #[serde(default)]
    pub auto_mount_policy: Option<String>,
    #[serde(default = "default_naming_mode", deserialize_with = "deserialize_null_default")]
    pub naming_mode: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub custom_name: String,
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
    #[serde(default = "default_icon", deserialize_with = "deserialize_null_default")]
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
                | "ufs"
                | "zfs"
                | "btrfs"
                | "xfs"
                | "f2fs"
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
            safe_ro_fallback: true,
            anti_macos_junk: true,
            disable_spotlight: true,
            run_fsck_premount: is_ext,
            linux_uid: 0,
            linux_gid: 0,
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
    /// Darwin BSD slice identifier (e.g. `disk0s5`, `disk2s1`)
    pub bsd_name: String,
    /// Full Darwin block device node (e.g. `/dev/disk0s5`)
    pub device_node: String,
    /// Raw character device node for F_NOCACHE probing (e.g. `/dev/rdisk0s5`)
    #[serde(default)]
    pub raw_device_node: String,
    /// Parent whole disk (e.g. `disk0`, `disk2`)
    #[serde(default)]
    pub parent_disk: String,
    pub disk_number: u32,
    pub partition_number: u32,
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
    pub is_system_partition: bool,
    /// Protected active macOS / Apple Silicon ISC / Asahi stub / OpenCore EFI partition
    #[serde(default)]
    pub is_host_os_drive: bool,
    /// Detected sibling operating system root when mounted (e.g. `"FreeBSD"`, `"Windows"`, `"Linux"`).
    #[serde(default)]
    pub sibling_os_root: Option<String>,
    #[serde(default)]
    pub protection_reason: Option<String>,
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub file_path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub file_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub format: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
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
    pub ram_overlay: bool,
    #[serde(default)]
    pub ram_dev: Option<String>,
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
    #[serde(default)]
    pub source: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os_name: String,
    pub os_version: String,
    pub os_major: u32,
    pub os_minor: u32,
    pub os_codename: String,
    pub arch: String,
    pub cpu_brand: String,
    pub cpu_vendor: String,
    /// `apple_silicon` | `intel_mac` | `amd_hackintosh`
    pub hardware_class: String,
    pub is_apple_silicon: bool,
    pub is_amd_hackintosh: bool,
    pub is_opencore: bool,
    pub is_oclp: bool,
    pub oclp_version: Option<String>,
    pub hv_support: bool,
    pub recommended_fuse_backend: String,
    pub recommended_vm_backend: String,
    pub fskit_supported: bool,
    pub sm_app_service_supported: bool,
    pub virtualization_framework_supported: bool,
    pub liquid_glass_ui: bool,
    pub touch_friendly_ui: bool,
    pub afp_deprecated: bool,
    /// `metal` | `legacy` (disables CSS blur on OCLP non-Metal Macs)
    pub gpu_tier: String,
    pub metal_device_name: Option<String>,
    pub sip_enabled: Option<bool>,
    pub preferred_homebrew_prefix: String,
    pub dual_homebrew_detected: bool,
    pub fda_settings_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApfsSnapshotInfo {
    pub volume_path: String,
    pub name: String,
    pub xid: Option<String>,
    pub uuid: Option<String>,
    pub date: Option<String>,
    pub purgeable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicHashReport {
    pub target: String,
    pub bytes_hashed: u64,
    pub sha256: String,
    pub blake3: String,
    pub elapsed_ms: u64,
    pub throughput_mbps: f64,
    pub nocache_direct: bool,
    pub write_blocker_verified: bool,
    pub timestamp_utc: String,
    pub report_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FseventsMutationEntry {
    pub timestamp: String,
    pub mount_point: String,
    pub path: String,
    pub event_kind: String,
}

