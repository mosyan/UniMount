//! Smart Volume Naming, GPT GUID / BSD Disklabel Classification & Engine Badge Resolver

use crate::models::PartitionRule;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub const MIN_LISTABLE_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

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
    NetBsdFfs,
    DragonFlyHammer,
    DragonFlyHammer2,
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
        "49F48D5A-B10E-11DC-B99B-0019D1879648" => GptPartitionKind::NetBsdFfs,
        "61DC63AC-6E38-11DC-8513-01301BB8A9F5" => GptPartitionKind::DragonFlyHammer,
        "5CBB9AD1-862D-11DC-A94D-01301BB8A9F5" => GptPartitionKind::DragonFlyHammer2,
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
            | GptPartitionKind::ChromeOsKernel
    )
}

pub fn sanitize_volume_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if matches!(ch, '/' | '\\' | ':' | '\0' | '\r' | '\n') {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.').to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "UniMount_Volume".to_string()
    } else {
        trimmed
    }
}

pub fn resolve_volume_name(
    fs_label: &str,
    gpt_name: &str,
    filesystem: &str,
    bsd_name: &str,
    rule: Option<&PartitionRule>,
) -> (String, String) {
    let naming_mode = rule
        .map(|r| r.naming_mode.as_str())
        .unwrap_or("auto_gparted");
    let custom_name = rule.map(|r| r.custom_name.trim()).unwrap_or("");

    if naming_mode == "custom" && !custom_name.is_empty() {
        return (sanitize_volume_name(custom_name), "Custom Name".to_string());
    }

    let g_clean = gpt_name.trim();
    let f_clean = fs_label.trim();
    let g_is_generic = GENERIC_GPT_NAMES.contains(&g_clean.to_lowercase().as_str());

    if naming_mode == "fs_label" {
        if !f_clean.is_empty() {
            return (sanitize_volume_name(f_clean), "FS Label".to_string());
        }
        if !g_clean.is_empty() && !g_is_generic {
            return (sanitize_volume_name(g_clean), "GPT Name".to_string());
        }
    } else {
        if !g_clean.is_empty() && !g_is_generic {
            return (sanitize_volume_name(g_clean), "GPT Name".to_string());
        }
        if !f_clean.is_empty() {
            return (sanitize_volume_name(f_clean), "FS Label".to_string());
        }
    }

    let tag = if filesystem.trim().is_empty() || filesystem == "unknown" {
        "Volume".to_string()
    } else {
        filesystem.to_uppercase()
    };
    (
        sanitize_volume_name(&format!("{}_{}", tag, bsd_name)),
        "Auto Fallback".to_string(),
    )
}

pub fn mount_root_base() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_MOUNT_ROOT") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    PathBuf::from("/media")
}

pub fn allocate_mount_point(
    resolved_name: &str,
    bsd_name: &str,
    used_points: &mut HashSet<String>,
) -> String {
    let base = mount_root_base();
    let candidate = base.join(sanitize_volume_name(resolved_name));
    let cand_str = candidate.to_string_lossy().to_string();
    if !used_points.contains(&cand_str) && !Path::new(&cand_str).exists() {
        used_points.insert(cand_str.clone());
        return cand_str;
    }
    let with_dev = base.join(format!(
        "{}_{}",
        sanitize_volume_name(resolved_name),
        sanitize_volume_name(bsd_name)
    ));
    let with_dev_str = with_dev.to_string_lossy().to_string();
    used_points.insert(with_dev_str.clone());
    with_dev_str
}

pub fn engine_badge_for(filesystem: &str, driver: Option<&str>) -> String {
    if let Some(d) = driver {
        return match d {
            "bsd_ufs" | "ufs" => "BSD Native UFS".to_string(),
            "bsd_ffs" | "ffs" => "BSD Native FFS".to_string(),
            "bsd_zfs" | "zfs" => "Native OpenZFS".to_string(),
            "bsd_hammer2" | "hammer2" => "DragonFly HAMMER2".to_string(),
            "bsd_msdosfs" | "msdosfs" => "BSD Native msdosfs".to_string(),
            "bsd_ext2fs" | "ext2fs" => "BSD Native ext2fs".to_string(),
            "fuse_ntfs3g" | "ntfs-3g" => "FUSE ntfs-3g".to_string(),
            "fuse_ext2" | "fuse-ext2" => "FUSE ext2/3/4".to_string(),
            "fuse_exfat" | "mount.exfat-fuse" => "FUSE exFAT".to_string(),
            "fuse_hfs" | "hfsfuse" => "FUSE hfsfuse".to_string(),
            "fuse_apfs" | "apfs-fuse" => "FUSE apfs-fuse".to_string(),
            "fuse_fsapfs" | "fsapfsmount" => "FUSE fsapfsmount (R/O)".to_string(),
            "bhyve" => "bhyve Micro-VM".to_string(),
            "nvmm" => "NetBSD NVMM Micro-VM".to_string(),
            "vmm" => "OpenBSD vmm(4) Micro-VM".to_string(),
            "qemu" => "QEMU Micro-VM".to_string(),
            other => other.to_string(),
        };
    }
    match filesystem {
        "ufs" | "ffs" => "BSD Native UFS/FFS".to_string(),
        "zfs" => "Native OpenZFS".to_string(),
        "hammer" | "hammer2" => "DragonFly HAMMER2".to_string(),
        "fat32" | "fat16" | "fat12" => "BSD Native msdosfs".to_string(),
        "ntfs" => "FUSE ntfs-3g".to_string(),
        "ext2" | "ext3" | "ext4" => "ext2fs / FUSE ext2".to_string(),
        "exfat" => "FUSE exFAT".to_string(),
        "hfs+" => "FUSE hfsfuse".to_string(),
        "apfs" => "FUSE apfs-fuse".to_string(),
        "btrfs" | "xfs" | "f2fs" => "BSD Micro-VM Bridge".to_string(),
        _ => "BSD Native".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bsd_gpt_guids_and_naming() {
        assert_eq!(
            classify_gpt_type_guid("516E7CB6-6ECF-11D6-8FF8-00022D09712B"),
            GptPartitionKind::UfsFreeBsd
        );
        assert_eq!(
            classify_gpt_type_guid("49F48D5A-B10E-11DC-B99B-0019D1879648"),
            GptPartitionKind::NetBsdFfs
        );
        assert!(is_ignored_gpt_kind(GptPartitionKind::FreeBsdSwap));
        assert!(is_ignored_gpt_kind(GptPartitionKind::NetBsdSwap));
        let (name, src) = resolve_volume_name("DATA_UFS", "Basic data partition", "ufs", "ada0p3", None);
        assert_eq!(name, "DATA_UFS");
        assert_eq!(src, "FS Label");
    }
}
