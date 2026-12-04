//! Smart Volume Naming, GPT GUID classification, and Engine Badge Resolver

use crate::models::PartitionRule;

pub const MIN_LISTABLE_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB minimum (parity with macOS UniMount)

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

/// MBR Partition Type IDs that must NEVER be indexed in UniMount
/// (Empty, Extended, OEM/Recovery, LDM, Swap, Hibernation, GPT Protective, EFI System).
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

/// Unified UniMount Indexing Filter (parity with macOS):
/// Excludes Swap (Linux/FreeBSD/Swap2/etc.), EFI / MBR system / Microsoft Reserved / Recovery,
/// and partitions smaller than `MIN_LISTABLE_SIZE_BYTES` (2 GB), while never hiding the host OS drive.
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
    if is_host_os {
        return false;
    }
    if is_ignored_gpt_kind(gpt_kind) {
        return true;
    }
    if let Some(mt) = mbr_type {
        if is_ignored_mbr_type(mt) {
            return true;
        }
    }
    if size_bytes < MIN_LISTABLE_SIZE_BYTES {
        return true;
    }
    let fs_low = detected_fs.trim().to_lowercase();
    if matches!(
        fs_low.as_str(),
        "swap" | "swap2" | "linux_swap" | "linux-swap" | "freebsd_swap" | "netbsd_swap" | "solaris_swap"
    ) || fs_low.contains("swap")
    {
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

pub fn is_system_partition(kind: GptPartitionKind, content_type: &str, gpt_name: &str, fs_label: &str) -> bool {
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
    let upper = trimmed.to_ascii_uppercase();
    let base_token = upper.split('.').next().unwrap_or("");
    let is_reserved_dos = matches!(
        base_token,
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );
    if is_reserved_dos {
        format!("_{}", trimmed)
    } else {
        trimmed
    }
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
    ResolvedName {
        resolved_name: format!("{}_{}", prefix, bsd_name),
        source: "Auto Unique Fallback (Belum di-rename di GParted)".to_string(),
    }
}

pub fn resolve_engine_badge(fs: &str, driver_used: Option<&str>, whpx_active: bool) -> String {
    if matches!(fs, "ntfs" | "exfat" | "fat32" | "fat16" | "refs")
        || matches!(driver_used, Some("native") | Some("NTFS") | Some("exFAT") | Some("FAT32"))
    {
        return "Native".to_string();
    }
    if fs == "zfs" || driver_used == Some("zfs") {
        return "ZFS".to_string();
    }
    if fs == "btrfs" || driver_used == Some("winbtrfs") {
        return "WinBtrfs".to_string();
    }
    if fs == "apfs" || driver_used == Some("apfs") {
        return "Apple APFS".to_string();
    }
    if matches!(fs, "hfs+" | "hfs" | "hfsx") || driver_used == Some("hfs+") {
        return "Apple HFS+".to_string();
    }
    if matches!(fs, "bitlocker" | "filevault") {
        return if fs == "filevault" { "FileVault" } else { "BitLocker" }.to_string();
    }
    if matches!(fs, "xfs" | "f2fs" | "bfs" | "luks" | "luks2")
        || driver_used == Some("whpx_bridge")
        || (whpx_active && matches!(fs, "luks" | "luks2"))
    {
        return "WHPX-VM".to_string();
    }
    "WinFsp".to_string()
}

/// Find the first available Windows drive letter from E:..Z: (trying D: if E..Z are all busy)
pub fn pick_available_drive_letter(used_letters: &[char], preferred: Option<&str>) -> String {
    if let Some(pref) = preferred {
        if let Some(ch) = pref.trim().chars().next().map(|c| c.to_ascii_uppercase()) {
            if ('D'..='Z').contains(&ch) && !used_letters.contains(&ch) {
                return format!("{}:\\", ch);
            }
        }
    }
    for letter in ('E'..='Z').chain(std::iter::once('D')) {
        if !used_letters.contains(&letter) {
            return format!("{}:\\", letter);
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_naming_priority() {
        let mut r = PartitionRule::default_for("uuid-1", "ext4");
        r.naming_mode = "custom".to_string();
        r.custom_name = "My Kali OS".to_string();
        let res = resolve_volume_name("KALI", "Linux", "ext4", "disk0p5", Some(&r));
        assert_eq!(res.resolved_name, "My_Kali_OS");
        assert_eq!(res.source, "Custom UI Override");

        let res2 = resolve_volume_name("KALI_LINUX", "Basic data partition", "ext4", "disk0p5", None);
        assert_eq!(res2.resolved_name, "KALI_LINUX");

        let res3 = resolve_volume_name("", "FreeBSD_Root", "ufs", "disk0p9", None);
        assert_eq!(res3.resolved_name, "FreeBSD_Root");

        let res4 = resolve_volume_name("", "Basic data partition", "ntfs", "disk0p3", None);
        assert_eq!(res4.resolved_name, "NTFS_disk0p3");
    }

    #[test]
    fn test_drive_letter_allocator() {
        let used = vec!['C', 'D', 'E', 'F'];
        assert_eq!(pick_available_drive_letter(&used, None), "G:\\");
        assert_eq!(pick_available_drive_letter(&used, Some("M:")), "M:\\");
        assert_eq!(pick_available_drive_letter(&used, Some("E:")), "G:\\");
    }

    #[test]
    fn test_partition_index_filters_swap_efi_msr_and_under_2gb() {
        let two_gb = 2u64 * 1024 * 1024 * 1024;
        // 1. Partitions < 2 GB excluded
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
        // 2. EFI / MSR / Recovery / MBR Swap / Swap2 excluded even when >= 2 GB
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
        assert!(should_exclude_partition_from_index(
            4 * two_gb,
            false,
            GptPartitionKind::MsReserved,
            None,
            "Microsoft Reserved",
            "Microsoft reserved partition",
            "",
            ""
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
            GptPartitionKind::FreeBsdSwap,
            Some(0xB8),
            "FreeBSD Swap",
            "",
            "",
            "swap2"
        ));
        assert!(should_exclude_partition_from_index(
            4 * two_gb,
            false,
            GptPartitionKind::Unknown,
            Some(0xEE),
            "MBR Protective",
            "",
            "",
            ""
        ));
        // 3. Normal >= 2 GB Linux / NTFS partition IS indexed
        assert!(!should_exclude_partition_from_index(
            two_gb,
            false,
            GptPartitionKind::LinuxFs,
            Some(0x83),
            "Linux Filesystem",
            "Ubuntu_Root",
            "UBUNTU",
            "ext4"
        ));
    }
}

