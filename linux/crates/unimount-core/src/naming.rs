//! Smart Volume Naming, GPT GUID classification, and Linux Engine Badge Resolver

use crate::models::PartitionRule;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub const MIN_LISTABLE_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB minimum (parity with macOS/Windows)

const GENERIC_GPT_NAMES: &[&str] = &[
    "",
    "untitled",
    "basic data partition",
    "microsoft basic data",
    "linux filesystem",
    "linux data",
    "primary",
    "noname",
    "no name",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GptPartitionKind {
    MsBasicData,
    LinuxFs,
    LinuxRootX86,
    LinuxRootX8664,
    LinuxHome,
    Zfs,
    ZfsFreeBsd,
    BfsHaiku,
    UfsFreeBsd,
    LinuxSwap,
    FreeBsdSwap,
    FreeBsdBoot,
    NetBsdSwap,
    SolarisSwap,
    BiosBoot,
    WindowsLdmMeta,
    WindowsStorageSpaces,
    ChromeOsKernel,
    MsReserved,
    MsRecovery,
    Efi,
    Apfs,
    HfsPlus,
    Unknown,
}

pub fn classify_gpt_type_guid(guid: &str) -> GptPartitionKind {
    let clean = guid
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_uppercase();
    match clean.as_str() {
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => GptPartitionKind::MsBasicData,
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => GptPartitionKind::LinuxFs,
        "44479540-F297-41B2-9AF7-D131D5F0458A" => GptPartitionKind::LinuxRootX86,
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709" => GptPartitionKind::LinuxRootX8664,
        "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" => GptPartitionKind::LinuxHome,
        "6A898CC3-1DD2-11B2-99A6-080020736631" => GptPartitionKind::Zfs,
        "516E7CBA-6ECF-11D6-8FF8-00022D09712B" => GptPartitionKind::ZfsFreeBsd,
        "42465331-3BA3-10F1-802A-4861696B7521" => GptPartitionKind::BfsHaiku,
        "516E7CB6-6ECF-11D6-8FF8-00022D09712B" => GptPartitionKind::UfsFreeBsd,
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => GptPartitionKind::LinuxSwap,
        "516E7CB5-6ECF-11D6-8FF8-00022D09712B" => GptPartitionKind::FreeBsdSwap,
        "516E7FBA-6ECF-11D6-8FF8-00022D09712B" => GptPartitionKind::FreeBsdBoot,
        "49F48D32-B10E-11DC-B99B-0019D1879648" => GptPartitionKind::NetBsdSwap,
        "6A87C46F-1DD2-11B2-99A6-080020736631" => GptPartitionKind::SolarisSwap,
        "21686148-6449-6E6F-744E-656564454649" => GptPartitionKind::BiosBoot,
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3"
        | "AF9B60A0-1431-4F62-BC68-3311714A69AD" => GptPartitionKind::WindowsLdmMeta,
        "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D" => GptPartitionKind::WindowsStorageSpaces,
        "FE3A2A5D-4F32-41A7-B725-ACCC3285A309" => GptPartitionKind::ChromeOsKernel,
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => GptPartitionKind::MsReserved,
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => GptPartitionKind::MsRecovery,
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => GptPartitionKind::Efi,
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => GptPartitionKind::Apfs,
        "48465300-0000-11AA-AA11-00306543ECAC" => GptPartitionKind::HfsPlus,
        _ => GptPartitionKind::Unknown,
    }
}

pub fn is_ignored_gpt_kind(kind: GptPartitionKind) -> bool {
    matches!(
        kind,
        GptPartitionKind::Efi
            | GptPartitionKind::MsReserved
            | GptPartitionKind::MsRecovery
            | GptPartitionKind::BiosBoot
            | GptPartitionKind::LinuxSwap
            | GptPartitionKind::FreeBsdSwap
            | GptPartitionKind::FreeBsdBoot
            | GptPartitionKind::NetBsdSwap
            | GptPartitionKind::SolarisSwap
            | GptPartitionKind::WindowsLdmMeta
            | GptPartitionKind::WindowsStorageSpaces
            | GptPartitionKind::ChromeOsKernel
    )
}

pub fn is_ignored_mbr_type(mbr_type: u8) -> bool {
    matches!(
        mbr_type,
        0x00 | 0x05 | 0x0F | 0x12 | 0x27 | 0x42 | 0x82 | 0x84 | 0x85 | 0xA0 | 0xB8 | 0xEE | 0xEF
    )
}

fn contains_word_ascii(haystack_lower: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack_lower[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack_lower[..abs]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric())
                .unwrap_or(false);
        let after_idx = abs + needle.len();
        let after_ok = after_idx >= haystack_lower.len()
            || !haystack_lower[after_idx..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric())
                .unwrap_or(false);
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

/// Unified UniMount Indexing Filter (parity with macOS & Windows):
/// Excludes Swap, EFI, MSR, Recovery, BIOS Boot, and unmounted partitions < 2 GB,
/// while never hiding the active Host OS drive.
#[allow(clippy::too_many_arguments)]
pub fn should_exclude_partition_from_index(
    size_bytes: u64,
    is_host_os: bool,
    gpt_kind: GptPartitionKind,
    mbr_type: Option<u8>,
    content_type: &str,
    gpt_name: &str,
    fs_label: &str,
    detected_fs: &str,
) -> bool {
    if is_ignored_gpt_kind(gpt_kind) {
        return true;
    }
    if let Some(mt) = mbr_type {
        if is_ignored_mbr_type(mt) {
            return true;
        }
    }
    let fs_low = detected_fs.trim().to_lowercase();
    if matches!(
        fs_low.as_str(),
        "swap" | "swap2" | "linux_swap" | "linux-swap" | "freebsd_swap" | "netbsd_swap" | "solaris_swap"
    ) || fs_low.contains("swap")
    {
        return true;
    }
    if is_host_os {
        return false;
    }
    if size_bytes < MIN_LISTABLE_SIZE_BYTES {
        return true;
    }
    if is_system_partition(gpt_kind, content_type, gpt_name, fs_label) {
        return true;
    }
    let ct = content_type.to_lowercase();
    let gn = gpt_name.to_lowercase();
    let fl = fs_label.to_lowercase();
    for txt in [&ct, &gn, &fl] {
        if contains_word_ascii(txt, "swap")
            || contains_word_ascii(txt, "swap2")
            || txt.contains("bios boot")
            || txt.contains("microsoft reserved")
            || txt.contains("system reserved")
        {
            return true;
        }
    }
    false
}

pub fn is_system_partition(
    kind: GptPartitionKind,
    content_type: &str,
    gpt_name: &str,
    fs_label: &str,
) -> bool {
    if matches!(
        kind,
        GptPartitionKind::Efi | GptPartitionKind::MsReserved | GptPartitionKind::MsRecovery
    ) {
        return true;
    }
    let ct = content_type.to_lowercase();
    let gn = gpt_name.to_lowercase();
    let fl = fs_label.to_lowercase();
    if ct.contains("efi")
        || ct.contains("recovery")
        || ct.contains("reserved")
        || ct.contains("apple_boot")
    {
        return true;
    }
    if gn.contains("efi") || gn.contains("microsoft reserved") || gn.contains("recovery") {
        return true;
    }
    matches!(fl.as_str(), "efi" | "system reserved" | "recovery")
}

pub fn meaningful_name(s: &str) -> bool {
    let cleaned = s.trim();
    if cleaned.is_empty() {
        return false;
    }
    let lower = cleaned.to_lowercase();
    if GENERIC_GPT_NAMES.contains(&lower.as_str()) {
        return false;
    }
    if lower == "untitled" || lower.starts_with("untitled ") {
        return false;
    }
    true
}

pub fn sanitize_volume_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(64));
    let mut prev_space = false;
    for ch in s.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            if out.len() < 64 {
                out.push('_');
            }
            prev_space = false;
        } else if ch.is_whitespace() {
            if !prev_space && out.len() < 64 {
                out.push('_');
                prev_space = true;
            }
        } else if out.len() < 64 {
            out.push(ch);
            prev_space = false;
        }
    }
    let trimmed = out.trim_matches(|c: char| c == '.' || c == ' ').replace("..", "_");
    if trimmed.is_empty() {
        return "Volume".to_string();
    }
    trimmed
}

pub struct ResolvedName {
    pub resolved_name: String,
    pub source: String,
}

pub fn resolve_volume_name(
    fs_label: &str,
    gpt_name: &str,
    filesystem: &str,
    bsd_name: &str,
    rule: Option<&PartitionRule>,
) -> ResolvedName {
    if let Some(r) = rule {
        if r.naming_mode == "custom" && meaningful_name(&r.custom_name) {
            return ResolvedName {
                resolved_name: sanitize_volume_name(&r.custom_name),
                source: "Custom UI Override".to_string(),
            };
        }
    }

    if meaningful_name(fs_label) {
        return ResolvedName {
            resolved_name: sanitize_volume_name(fs_label),
            source: "GParted / Filesystem Label".to_string(),
        };
    }

    if meaningful_name(gpt_name) {
        return ResolvedName {
            resolved_name: sanitize_volume_name(gpt_name),
            source: "GParted / GPT Partition Name".to_string(),
        };
    }

    let prefix = if filesystem.is_empty() {
        "DISK".to_string()
    } else {
        filesystem.to_uppercase()
    };
    let clean_dev = sanitize_volume_name(bsd_name);
    ResolvedName {
        resolved_name: format!("{}_{}", prefix, clean_dev),
        source: "Auto Unique Fallback".to_string(),
    }
}

/// Collision-safe Linux mount point generator (handles ChromeOS duplicate `ROOT-A`/`ROOT-B` labels).
pub fn resolve_collision_safe_mount_point(
    mount_base: &Path,
    resolved_name: &str,
    bsd_name: &str,
    occupied_mounts: &HashSet<String>,
) -> PathBuf {
    let base_name = sanitize_volume_name(resolved_name);
    let candidate = mount_base.join(&base_name);
    let cand_str = candidate.to_string_lossy().to_string();
    if !occupied_mounts.contains(&cand_str) {
        return candidate;
    }
    let clean_dev = sanitize_volume_name(bsd_name);
    mount_base.join(format!("{}_{}", base_name, clean_dev))
}

/// Resolve human-readable Linux engine badge displayed on partition cards.
pub fn resolve_engine_badge(fs: &str, driver_used: Option<&str>) -> String {
    match driver_used {
        Some("ntfs3") => return "Kernel NTFS3".to_string(),
        Some("ntfs-3g") | Some("fuseblk") => return "FUSE NTFS-3G".to_string(),
        Some("fuse-ufs") => return "FUSE-UFS".to_string(),
        Some("apfs-fuse") | Some("fuse.apfs-fuse") => return "APFS-FUSE".to_string(),
        Some("fsapfsmount") | Some("fuse.fsapfsmount") => return "libfsapfs (R/O)".to_string(),
        Some("nfs") | Some("nfs4") | Some("freebsd-bridge") => {
            return "Micro-FreeBSD Bridge".to_string()
        }
        Some("bindfs") | Some("fuse.bindfs") => return "bindfs UID-Map".to_string(),
        Some("zfs") => return "OpenZFS".to_string(),
        Some("cryptsetup") => return "dm-crypt".to_string(),
        Some("dislocker") => return "Dislocker".to_string(),
        _ => {}
    }

    match fs {
        "ext4" | "ext3" | "ext2" | "btrfs" | "xfs" | "f2fs" | "exfat" | "fat32" | "fat16" => {
            "Kernel Native".to_string()
        }
        "ntfs" => "Kernel NTFS3".to_string(),
        "zfs" => "OpenZFS".to_string(),
        "apfs" => "APFS-FUSE".to_string(),
        "hfs+" | "hfs" | "hfsx" => "Kernel HFS+".to_string(),
        "ufs" => "Kernel UFS".to_string(),
        "bfs" => "Kernel BeFS".to_string(),
        "luks" | "luks2" => "LUKS2 / dm-crypt".to_string(),
        "bitlocker" => "BitLocker".to_string(),
        "filevault" => "FileVault".to_string(),
        _ => "Linux Native".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_naming_priority_and_collision_guard() {
        let mut r = PartitionRule::default_for("uuid-1", "ext4");
        r.naming_mode = "custom".to_string();
        r.custom_name = "My Windows 11".to_string();
        let res = resolve_volume_name("WIN", "Basic data partition", "ntfs", "nvme0n1p3", Some(&r));
        assert_eq!(res.resolved_name, "My_Windows_11");
        assert_eq!(res.source, "Custom UI Override");

        let res2 = resolve_volume_name("KALI_DATA", "Linux filesystem", "ext4", "sda4", None);
        assert_eq!(res2.resolved_name, "KALI_DATA");

        let res3 = resolve_volume_name("", "Basic data partition", "ntfs", "nvme0n1p4", None);
        assert_eq!(res3.resolved_name, "NTFS_nvme0n1p4");

        let mut occupied = HashSet::new();
        occupied.insert("/mnt/unimount/ROOT-A".to_string());
        let mp = resolve_collision_safe_mount_point(
            Path::new("/mnt/unimount"),
            "ROOT-A",
            "loop0p3",
            &occupied,
        );
        assert_eq!(mp, PathBuf::from("/mnt/unimount/ROOT-A_loop0p3"));
    }

    #[test]
    fn test_partition_index_filters() {
        let two_gb = 2u64 * 1024 * 1024 * 1024;
        assert!(should_exclude_partition_from_index(
            two_gb - 1,
            false,
            GptPartitionKind::MsBasicData,
            Some(0x07),
            "Basic data partition",
            "Data",
            "Data",
            "ntfs"
        ));
        assert!(should_exclude_partition_from_index(
            4 * two_gb,
            false,
            GptPartitionKind::LinuxSwap,
            Some(0x82),
            "Linux Swap",
            "swap",
            "",
            "linux_swap"
        ));
        assert!(should_exclude_partition_from_index(
            4 * two_gb,
            false,
            GptPartitionKind::Efi,
            None,
            "EFI System Partition",
            "EFI",
            "EFI",
            "fat32"
        ));
        // Host OS drive is never excluded even if < 2GB
        assert!(!should_exclude_partition_from_index(
            512 * 1024 * 1024,
            true,
            GptPartitionKind::LinuxRootX8664,
            None,
            "Linux Root",
            "root",
            "KALI",
            "ext4"
        ));
    }
}
