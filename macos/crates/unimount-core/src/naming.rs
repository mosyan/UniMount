//! Smart Volume Naming, GPT GUID Classifier (incl. Apple Silicon ISC / Asahi / Boot Camp),
//! Unicode NFD <-> NFC & Case-Collision Aliasing, and macOS Engine Badge Resolver.

use crate::models::PartitionRule;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const MIN_LISTABLE_SIZE_BYTES: u64 = 16 * 1024 * 1024; // 16 MB minimum (shows USB sticks & SD cards)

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
    "apple_apfs",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GptPartitionKind {
    MsBasicData,
    LinuxFs,
    LinuxRootX86,
    LinuxRootX8664,
    LinuxRootArm64,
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
    ApfsIsc,
    ApfsRecovery,
    AppleBoot,
    AppleCoreStorage,
    AppleRaid,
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
        "B921B045-1DF0-41C3-AF44-4C6F280D3FAE" => GptPartitionKind::LinuxRootArm64,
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
        "69646961-6700-11AA-AA11-00306543ECAC" => GptPartitionKind::ApfsIsc,
        "52637672-7900-11AA-AA11-00306543ECAC" => GptPartitionKind::ApfsRecovery,
        "426F6F74-0000-11AA-AA11-00306543ECAC" => GptPartitionKind::AppleBoot,
        "53746F72-6167-11AA-AA11-00306543ECAC" => GptPartitionKind::AppleCoreStorage,
        "52414944-0000-11AA-AA11-00306543ECAC"
        | "52414944-5F4F-11AA-AA11-00306543ECAC" => GptPartitionKind::AppleRaid,
        "48465300-0000-11AA-AA11-00306543ECAC" => GptPartitionKind::HfsPlus,
        _ => GptPartitionKind::Unknown,
    }
}

/// Returns a protection reason if this partition is critical to Apple Silicon / Asahi Linux /
/// OpenCore Hackintosh boot integrity and must NEVER be written to or formatted.
pub fn apple_boot_protection_reason(
    kind: GptPartitionKind,
    content_type: &str,
    gpt_name: &str,
    fs_label: &str,
) -> Option<&'static str> {
    if matches!(
        kind,
        GptPartitionKind::ApfsIsc | GptPartitionKind::ApfsRecovery | GptPartitionKind::AppleBoot
    ) {
        return Some("Apple Silicon iBootSystemContainer / Recovery Anti-Brick Guard");
    }
    let ct = content_type.to_lowercase();
    let gn = gpt_name.to_lowercase();
    let fl = fs_label.to_lowercase();
    if ct.contains("apple_apfs_isc")
        || ct.contains("apple_apfs_recovery")
        || ct.contains("apple_boot")
        || gn.contains("iscpreboot")
        || gn.contains("xart")
        || fl.contains("iscpreboot")
    {
        return Some("Apple Silicon System Container / Preboot Anti-Brick Guard");
    }
    if gn.contains("asahi") && (gn.contains("stub") || fl.contains("stub") || ct.contains("apfs")) {
        return Some("Asahi Linux macOS Stub Partition Anti-Brick Guard");
    }
    if kind == GptPartitionKind::Efi || ct == "efi" || fl == "efi" {
        return Some("EFI / OpenCore Bootloader Partition Guard");
    }
    None
}

pub fn is_ignored_gpt_kind(kind: GptPartitionKind) -> bool {
    matches!(
        kind,
        GptPartitionKind::Efi
            | GptPartitionKind::ApfsIsc
            | GptPartitionKind::ApfsRecovery
            | GptPartitionKind::AppleBoot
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

#[allow(clippy::too_many_arguments)]
pub fn should_exclude_partition_from_index(
    size_bytes: u64,
    is_mounted: bool,
    is_host_os: bool,
    gpt_kind: GptPartitionKind,
    content_type: &str,
    gpt_name: &str,
    fs_label: &str,
    detected_fs: &str,
) -> bool {
    if is_ignored_gpt_kind(gpt_kind) {
        return true;
    }
    if apple_boot_protection_reason(gpt_kind, content_type, gpt_name, fs_label).is_some() {
        return true;
    }
    let fs_low = detected_fs.trim().to_lowercase();
    if matches!(
        fs_low.as_str(),
        "swap" | "swap2" | "linux_swap" | "linux-swap" | "freebsd_swap" | "netbsd_swap" | "solaris_swap" | "apfs"
    ) || fs_low.contains("swap")
    {
        return true;
    }
    let ct = content_type.to_lowercase();
    if ct.contains("apple_apfs") || ct.contains("apple_boot") || ct.contains("efi") {
        return true;
    }
    if is_host_os {
        return true;
    }
    if !is_mounted && size_bytes < MIN_LISTABLE_SIZE_BYTES {
        return true;
    }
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
    if apple_boot_protection_reason(kind, content_type, gpt_name, fs_label).is_some() {
        return true;
    }
    if matches!(
        kind,
        GptPartitionKind::Efi | GptPartitionKind::MsReserved | GptPartitionKind::MsRecovery
    ) {
        return true;
    }
    let ct = content_type.to_lowercase();
    let gn = gpt_name.to_lowercase();
    let fl = fs_label.to_lowercase();
    ct.contains("efi")
        || ct.contains("recovery")
        || ct.contains("reserved")
        || ct.contains("apple_boot")
        || gn.contains("efi")
        || gn.contains("microsoft reserved")
        || gn.contains("recovery")
        || matches!(fl.as_str(), "efi" | "system reserved" | "recovery")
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
    let trimmed = out
        .trim_matches(|c: char| c == '.' || c == ' ')
        .replace("..", "_");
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

/// Resolve Case-Collision Aliases for case-sensitive Linux/FreeBSD directories opened on
/// case-insensitive macOS Finder (`Config.go` + `config.go` -> `Config.go` + `config~case1.go`).
pub fn resolve_case_collision_aliases(names: &[String]) -> Vec<(String, String)> {
    let mut seen_lower: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::with_capacity(names.len());
    for orig in names {
        let key = orig.to_lowercase();
        let count = seen_lower.entry(key).or_insert(0);
        if *count == 0 {
            out.push((orig.clone(), orig.clone()));
        } else {
            let alias = match orig.rfind('.') {
                Some(dot) if dot > 0 => format!("{}~case{}{}", &orig[..dot], *count, &orig[dot..]),
                _ => format!("{}~case{}", orig, *count),
            };
            out.push((orig.clone(), alias));
        }
        *count += 1;
    }
    out
}

pub fn resolve_engine_badge(fs: &str, driver_used: Option<&str>) -> String {
    match driver_used {
        Some("fskit") => return "Apple FSKit".to_string(),
        Some("fuse-t") => return "FUSE-T (Kext-less)".to_string(),
        Some("ntfs-3g") => return "NTFS-3G (FUSE)".to_string(),
        Some("fuse2fs") | Some("fuse-ext2") => return "fuse2fs (FUSE)".to_string(),
        Some("ext4fuse") => return "ext4fuse (RO)".to_string(),
        Some("fuse-ufs") => return "fuse-ufs (FUSE)".to_string(),
        Some("zfs") => return "OpenZFS".to_string(),
        Some("virtiofs") | Some("virtualization_framework") => return "VirtioFS VM".to_string(),
        Some("qemu_hvf") => return "HVF Micro-VM".to_string(),
        Some("qemu_tcg") => return "AMD TCG Bridge".to_string(),
        Some("dislocker") => return "Dislocker".to_string(),
        Some("veracrypt") => return "VeraCrypt".to_string(),
        Some("lifs") => return "Apple LIFS (RO Trap)".to_string(),
        _ => {}
    }

    match fs {
        "ntfs" => "NTFS-3G / FUSE".to_string(),
        "ext4" | "ext3" | "ext2" => "fuse2fs / FUSE".to_string(),
        "ufs" => "fuse-ufs".to_string(),
        "zfs" => "OpenZFS".to_string(),
        "btrfs" | "xfs" | "f2fs" | "bfs" => "VirtioFS / Micro-VM".to_string(),
        "luks" | "luks2" => "LUKS2 / Micro-VM".to_string(),
        "bitlocker" => "BitLocker / Dislocker".to_string(),
        "exfat" | "fat32" | "fat16" | "hfs+" | "hfs" | "apfs" => "macOS Native".to_string(),
        _ => "macOS Native".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apple_silicon_and_asahi_anti_brick_guard() {
        assert!(apple_boot_protection_reason(
            GptPartitionKind::ApfsIsc,
            "Apple_APFS_ISC",
            "iSCPreboot",
            "iSCPreboot"
        )
        .is_some());
        assert!(apple_boot_protection_reason(
            GptPartitionKind::Apfs,
            "Apple_APFS",
            "Asahi Linux Stub",
            "Fedora Asahi Stub"
        )
        .is_some());
        assert!(apple_boot_protection_reason(
            GptPartitionKind::Efi,
            "EFI",
            "EFI System Partition",
            "EFI"
        )
        .is_some());
        assert!(apple_boot_protection_reason(
            GptPartitionKind::LinuxFs,
            "Linux Filesystem",
            "KaliRoot",
            "KALI"
        )
        .is_none());
    }

    #[test]
    fn test_case_collision_aliasing() {
        let names = vec![
            "Config.go".to_string(),
            "config.go".to_string(),
            "CONFIG.GO".to_string(),
            "README".to_string(),
            "readme".to_string(),
        ];
        let aliased = resolve_case_collision_aliases(&names);
        assert_eq!(aliased[0].1, "Config.go");
        assert_eq!(aliased[1].1, "config~case1.go");
        assert_eq!(aliased[2].1, "CONFIG~case2.GO");
        assert_eq!(aliased[3].1, "README");
        assert_eq!(aliased[4].1, "readme~case1");
    }

    #[test]
    fn test_naming_priority() {
        let mut r = PartitionRule::default_for("u1", "ext4");
        r.naming_mode = "custom".to_string();
        r.custom_name = "My Kali SSD".to_string();
        let res = resolve_volume_name("KALI", "Linux", "ext4", "disk0s5", Some(&r));
        assert_eq!(res.resolved_name, "My_Kali_SSD");

        let res2 = resolve_volume_name("", "Basic data partition", "ntfs", "disk2s1", None);
        assert_eq!(res2.resolved_name, "NTFS_disk2s1");
    }
}
