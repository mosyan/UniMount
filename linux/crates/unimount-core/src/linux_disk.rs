//! Native Linux Block Device, Mount Table, Host-OS Backing Slave & S.M.A.R.T. Discovery
//!
//! Reads `/proc/self/mountinfo`, `/sys/block`, `lsblk --json`, raw superblocks,
//! and `/sys/class/hwmon` / `smartctl` with short-TTL caching (5s partitions, 60s SMART)
//! and immediate cache invalidation after any mutating operation.

use crate::config::load_config;
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::{
    classify_gpt_type_guid, is_system_partition, resolve_collision_safe_mount_point,
    resolve_engine_badge, resolve_volume_name, should_exclude_partition_from_index,
};
use crate::security::resolve_desktop_user;
use crate::superblock::inspect_block_device;
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PARTITION_CACHE_TTL: Duration = Duration::from_secs(5);
const SMART_CACHE_TTL: Duration = Duration::from_secs(60);

struct CacheEntry<T> {
    fetched_at: Instant,
    data: T,
}

static PARTITIONS_CACHE: Lazy<Mutex<Option<CacheEntry<Vec<PartitionInfo>>>>> =
    Lazy::new(|| Mutex::new(None));
static SMART_CACHE: Lazy<Mutex<HashMap<String, CacheEntry<(Option<i32>, Option<String>)>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

pub fn invalidate_partition_cache() {
    if let Ok(mut guard) = PARTITIONS_CACHE.lock() {
        *guard = None;
    }
}

/// Base mount directory for UniMount-managed Linux volumes.
/// Prefers `/run/media/<desktop_user>` when available (matches GNOME/KDE/Dolphin/Nautilus),
/// falling back to `/mnt/unimount`.
pub fn default_mount_base() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_MOUNT_BASE") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    let (uid, _, user, _) = resolve_desktop_user();
    if uid >= 1000 && !user.is_empty() && Path::new("/run").is_dir() {
        return PathBuf::from("/run/media").join(user);
    }
    PathBuf::from("/mnt/unimount")
}

#[derive(Debug, Clone)]
pub struct ActiveMount {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub read_write: bool,
    pub options: String,
}

/// Unescape octal escapes (`\040` -> space, `\011` -> tab, `\012` -> newline, `\134` -> `\`)
/// used by Linux `/proc/self/mountinfo`.
pub fn unescape_mountinfo(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d1 = bytes[i + 1];
            let d2 = bytes[i + 2];
            let d3 = bytes[i + 3];
            if (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
                && (b'0'..=b'7').contains(&d3)
            {
                let val = ((d1 - b'0') << 6) | ((d2 - b'0') << 3) | (d3 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse `/proc/self/mountinfo` directly in Rust (zero subprocess calls).
pub fn read_active_mounts() -> Vec<ActiveMount> {
    let Ok(raw) = fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    parse_mountinfo_text(&raw)
}

pub fn parse_mountinfo_text(raw: &str) -> Vec<ActiveMount> {
    let mut mounts = Vec::new();
    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lparts: Vec<&str> = left.split_whitespace().collect();
        let rparts: Vec<&str> = right.split_whitespace().collect();
        if lparts.len() < 6 || rparts.len() < 3 {
            continue;
        }
        let mount_point = unescape_mountinfo(lparts[4]);
        let mount_opts = lparts[5];
        let fs_type = rparts[0].to_string();
        let source = unescape_mountinfo(rparts[1]);
        let super_opts = rparts[2];

        let opts_combined = format!("{},{}", mount_opts, super_opts);
        let is_ro = mount_opts.split(',').any(|o| o == "ro")
            || super_opts.split(',').any(|o| o == "ro");
        mounts.push(ActiveMount {
            source,
            mount_point,
            fs_type,
            read_write: !is_ro,
            options: opts_combined,
        });
    }
    mounts
}

/// Query filesystem total & available space via POSIX `statvfs`.
pub fn statvfs_space(mount_point: &str) -> (u64, u64) {
    let Ok(cpath) = CString::new(mount_point) else {
        return (0, 0);
    };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) == 0 {
            let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
            let total = (st.f_blocks as u64).saturating_mul(frsize);
            let avail = (st.f_bavail as u64).saturating_mul(frsize);
            return (total, avail);
        }
    }
    (0, 0)
}

/// Recursively resolve all underlying physical block device names backing a virtual/mapped
/// device (LVM, dm-crypt/LUKS, MDRAID) via `/sys/class/block/<kname>/slaves/`.
fn collect_backing_slaves(kname: &str, out: &mut HashSet<String>) {
    if !out.insert(kname.to_string()) {
        return;
    }
    let slaves_dir = PathBuf::from("/sys/class/block").join(kname).join("slaves");
    if let Ok(entries) = fs::read_dir(&slaves_dir) {
        for entry in entries.flatten() {
            if let Some(slave_name) = entry.file_name().to_str() {
                collect_backing_slaves(slave_name, out);
            }
        }
    }
}

/// Determine all block device kernel names (`sda2`, `nvme0n1p2`, `dm-0`, etc.)
/// that host critical active Linux OS mount points (`/`, `/boot`, `/boot/efi`, `/usr`, `/var`, `/home`, swap).
pub fn detect_host_os_devices(mounts: &[ActiveMount]) -> HashSet<String> {
    const CRITICAL_MOUNTS: &[&str] = &[
        "/",
        "/boot",
        "/boot/efi",
        "/efi",
        "/usr",
        "/var",
        "/home",
        "/opt",
        "/nix",
    ];
    let mut protected = HashSet::new();
    for m in mounts {
        if CRITICAL_MOUNTS.contains(&m.mount_point.as_str()) {
            if let Some(kname) = resolve_dev_kname(&m.source) {
                collect_backing_slaves(&kname, &mut protected);
            }
        }
    }
    // Also protect active swap devices from `/proc/swaps`
    if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
        for line in swaps.lines().skip(1) {
            if let Some(dev) = line.split_whitespace().next() {
                if let Some(kname) = resolve_dev_kname(dev) {
                    collect_backing_slaves(&kname, &mut protected);
                }
            }
        }
    }
    protected
}

fn resolve_dev_kname(source: &str) -> Option<String> {
    if !source.starts_with("/dev/") {
        return None;
    }
    let resolved = fs::canonicalize(source).unwrap_or_else(|_| PathBuf::from(source));
    resolved
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_string())
}

#[derive(Debug, Deserialize)]
struct LsblkOutput {
    blockdevices: Vec<LsblkDevice>,
}

#[derive(Debug, Deserialize, Default)]
struct LsblkDevice {
    #[serde(default)]
    name: String,
    #[serde(default)]
    kname: String,
    #[serde(default)]
    path: String,
    #[serde(default, rename = "type")]
    dev_type: String,
    #[serde(default)]
    fstype: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    partlabel: Option<String>,
    #[serde(default)]
    parttype: Option<String>,
    #[serde(default)]
    partuuid: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    mountpoint: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    rm: Option<bool>,
    #[serde(default)]
    ro: Option<bool>,
    #[serde(default)]
    tran: Option<String>,
    #[serde(default)]
    pkname: Option<String>,
    #[serde(default)]
    children: Vec<LsblkDevice>,
}

/// Normalize Linux `blkid`/`lsblk` filesystem identifiers into UniMount canonical names.
pub fn normalize_fs_name(raw: &str) -> String {
    let low = raw.trim().to_lowercase();
    match low.as_str() {
        "ntfs3" | "ntfs-3g" | "fuseblk" | "ntfs" => "ntfs".to_string(),
        "vfat" | "fat32" | "msdos" => "fat32".to_string(),
        "fat16" => "fat16".to_string(),
        "exfat" => "exfat".to_string(),
        "ext4" => "ext4".to_string(),
        "ext3" => "ext3".to_string(),
        "ext2" => "ext2".to_string(),
        "btrfs" => "btrfs".to_string(),
        "xfs" => "xfs".to_string(),
        "f2fs" => "f2fs".to_string(),
        "zfs_member" | "zfs" => "zfs".to_string(),
        "hfsplus" | "hfs+" | "hfsx" => "hfs+".to_string(),
        "hfs" => "hfs".to_string(),
        "apfs" => "apfs".to_string(),
        "ufs" | "ufs2" => "ufs".to_string(),
        "befs" | "bfs" => "bfs".to_string(),
        "crypto_luks" | "luks" => "luks2".to_string(),
        "bitlocker" => "bitlocker".to_string(),
        "swap" => "linux_swap".to_string(),
        other => other.to_string(),
    }
}

fn parse_mbr_parttype(parttype: &str) -> Option<u8> {
    let clean = parttype.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() <= 2 {
        u8::from_str_radix(clean, 16).ok()
    } else {
        None
    }
}

fn query_smart_for_disk(parent_disk: &str) -> (Option<i32>, Option<String>) {
    if parent_disk.is_empty() {
        return (None, None);
    }
    if let Ok(cache) = SMART_CACHE.lock() {
        if let Some(entry) = cache.get(parent_disk) {
            if entry.fetched_at.elapsed() < SMART_CACHE_TTL {
                return entry.data.clone();
            }
        }
    }

    let mut temp_c: Option<i32> = None;
    let mut health: Option<String> = None;

    // 1. Fast zero-subprocess Linux hwmon thermal read for NVMe / SATA drives
    let hwmon_base = PathBuf::from("/sys/block")
        .join(parent_disk)
        .join("device/hwmon");
    if let Ok(entries) = fs::read_dir(&hwmon_base) {
        for entry in entries.flatten() {
            let tpath = entry.path().join("temp1_input");
            if let Ok(val) = fs::read_to_string(&tpath) {
                if let Ok(millideg) = val.trim().parse::<i32>() {
                    if millideg > 0 && millideg < 150_000 {
                        temp_c = Some(millideg / 1000);
                        break;
                    }
                }
            }
        }
    }

    // 2. Optional `smartctl -j -A -H /dev/<disk>` (only if root and smartctl available)
    if crate::security::is_root() {
        let dev_path = format!("/dev/{}", parent_disk);
        if let Ok(out) = Command::new("smartctl")
            .args(["-j", "-A", "-H", &dev_path])
            .output()
        {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if temp_c.is_none() {
                    if let Some(t) = val["temperature"]["current"].as_i64() {
                        temp_c = Some(t as i32);
                    }
                }
                if let Some(passed) = val["smart_status"]["passed"].as_bool() {
                    health = Some(if passed { "PASSED" } else { "FAILED" }.to_string());
                }
            }
        }
    }

    let result = (temp_c, health);
    if let Ok(mut cache) = SMART_CACHE.lock() {
        cache.insert(
            parent_disk.to_string(),
            CacheEntry {
                fetched_at: Instant::now(),
                data: result.clone(),
            },
        );
    }
    result
}

/// Enumerate all eligible partitions on Linux with 5-second cache.
pub fn list_partitions(force_refresh: bool) -> Vec<PartitionInfo> {
    if !force_refresh {
        if let Ok(guard) = PARTITIONS_CACHE.lock() {
            if let Some(entry) = guard.as_ref() {
                if entry.fetched_at.elapsed() < PARTITION_CACHE_TTL {
                    return entry.data.clone();
                }
            }
        }
    }

    let parts = scan_partitions_live();
    if let Ok(mut guard) = PARTITIONS_CACHE.lock() {
        *guard = Some(CacheEntry {
            fetched_at: Instant::now(),
            data: parts.clone(),
        });
    }
    parts
}

fn flatten_lsblk(
    dev: &LsblkDevice,
    disk_idx: u32,
    parent_disk: &str,
    parent_rm: bool,
    out: &mut Vec<(LsblkDevice, u32, String, bool)>,
) {
    let is_rm = dev.rm.unwrap_or(parent_rm);
    let cur_parent = if dev.dev_type == "disk" {
        dev.kname.clone()
    } else {
        parent_disk.to_string()
    };

    // Skip loop, zram, sr/rom, and UniMount-managed ram/nbd devices in the main partition list
    if matches!(dev.dev_type.as_str(), "loop" | "rom")
        || dev.kname.starts_with("loop")
        || dev.kname.starts_with("zram")
        || dev.kname.starts_with("nbd")
    {
        return;
    }

    if matches!(dev.dev_type.as_str(), "part" | "crypt" | "lvm" | "md")
        || (dev.dev_type == "disk" && dev.children.is_empty() && dev.fstype.is_some())
    {
        out.push((
            LsblkDevice {
                name: dev.name.clone(),
                kname: dev.kname.clone(),
                path: dev.path.clone(),
                dev_type: dev.dev_type.clone(),
                fstype: dev.fstype.clone(),
                label: dev.label.clone(),
                partlabel: dev.partlabel.clone(),
                parttype: dev.parttype.clone(),
                partuuid: dev.partuuid.clone(),
                uuid: dev.uuid.clone(),
                mountpoint: dev.mountpoint.clone(),
                size: dev.size,
                rm: Some(is_rm),
                ro: dev.ro,
                tran: dev.tran.clone(),
                pkname: dev.pkname.clone(),
                children: Vec::new(),
            },
            disk_idx,
            cur_parent.clone(),
            is_rm,
        ));
    }

    for child in &dev.children {
        flatten_lsblk(child, disk_idx, &cur_parent, is_rm, out);
    }
}

fn scan_partitions_live() -> Vec<PartitionInfo> {
    let cfg = load_config();
    let mounts = read_active_mounts();
    let host_os_devs = detect_host_os_devices(&mounts);
    let mount_base = default_mount_base();

    let mut mount_by_kname: HashMap<String, ActiveMount> = HashMap::new();
    let mut occupied_mounts: HashSet<String> = HashSet::new();
    for m in &mounts {
        occupied_mounts.insert(m.mount_point.clone());
        if let Some(kname) = resolve_dev_kname(&m.source) {
            mount_by_kname.entry(kname).or_insert_with(|| m.clone());
        }
    }

    let output = Command::new("lsblk")
        .args([
            "-b",
            "-J",
            "-o",
            "NAME,KNAME,PATH,TYPE,FSTYPE,LABEL,PARTLABEL,PARTTYPE,PARTUUID,UUID,MOUNTPOINT,SIZE,RM,RO,TRAN,PKNAME",
        ])
        .output();

    let parsed: LsblkOutput = match output {
        Ok(out) if out.status.success() => serde_json::from_slice(&out.stdout)
            .unwrap_or(LsblkOutput { blockdevices: Vec::new() }),
        _ => LsblkOutput { blockdevices: Vec::new() },
    };

    let mut flat = Vec::new();
    for (idx, disk) in parsed.blockdevices.iter().enumerate() {
        flatten_lsblk(disk, idx as u32, &disk.kname, disk.rm.unwrap_or(false), &mut flat);
    }

    let mut results = Vec::new();
    let mut part_counter: HashMap<u32, u32> = HashMap::new();

    for (dev, disk_idx, parent_disk, is_rm) in flat {
        let kname = if !dev.kname.is_empty() {
            dev.kname.clone()
        } else {
            dev.name.clone()
        };
        let device_node = if !dev.path.is_empty() {
            dev.path.clone()
        } else {
            format!("/dev/{}", kname)
        };
        let size_bytes = dev.size.unwrap_or(0);
        let is_host_os = host_os_devs.contains(&kname);

        let parttype_str = dev.parttype.clone().unwrap_or_default();
        let gpt_kind = classify_gpt_type_guid(&parttype_str);
        let mbr_type = parse_mbr_parttype(&parttype_str);

        let active_mount = mount_by_kname.get(&kname);
        let mounted = active_mount.is_some() || dev.mountpoint.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        let mount_point = active_mount
            .map(|m| m.mount_point.clone())
            .or_else(|| dev.mountpoint.clone())
            .unwrap_or_default();

        // Read raw superblock when accessible (root or readable device)
        let raw_sb = inspect_block_device(Path::new(&device_node));

        // OS-reported filesystem takes precedence over raw superblock encryption when unlocked/mounted
        let os_fs = dev
            .fstype
            .as_deref()
            .map(normalize_fs_name)
            .filter(|s| !s.is_empty());
        let mount_fs = active_mount
            .map(|m| normalize_fs_name(&m.fs_type))
            .filter(|s| !s.is_empty());

        let mut filesystem = os_fs
            .clone()
            .or(mount_fs)
            .or_else(|| raw_sb.as_ref().map(|s| s.fs.clone()))
            .unwrap_or_default();

        let mut encrypted = raw_sb.as_ref().map(|s| s.encrypted).unwrap_or(false)
            || matches!(filesystem.as_str(), "luks" | "luks2" | "bitlocker");
        let mut encryption_type = raw_sb
            .as_ref()
            .and_then(|s| s.encryption_type.clone())
            .or_else(|| {
                if encrypted {
                    Some(filesystem.clone())
                } else {
                    None
                }
            });

        // Unlocked BitLocker / dm-crypt edge case: if mounted with a real FS, not locked anymore
        if mounted
            && !matches!(
                filesystem.as_str(),
                "" | "luks" | "luks2" | "bitlocker" | "crypto_luks"
            )
        {
            encrypted = false;
            encryption_type = None;
        }

        if filesystem.is_empty() && encrypted {
            filesystem = encryption_type.clone().unwrap_or_else(|| "encrypted".to_string());
        }

        let fs_label = dev
            .label
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| raw_sb.as_ref().and_then(|s| s.label.clone()))
            .unwrap_or_default();
        let gpt_name = dev.partlabel.clone().unwrap_or_default();
        let content_type = parttype_str.clone();

        // Unified indexing filter (parity with macOS & Windows: exclude Swap, EFI, MSR, <2GB)
        if should_exclude_partition_from_index(
            size_bytes,
            is_host_os,
            gpt_kind,
            mbr_type,
            &content_type,
            &gpt_name,
            &fs_label,
            &filesystem,
        ) {
            continue;
        }

        let part_num = {
            let c = part_counter.entry(disk_idx).or_insert(0);
            *c += 1;
            *c
        };

        let gpt_uuid = dev
            .partuuid
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| dev.uuid.clone().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| format!("LINUX-{}", kname.to_uppercase()))
            .to_uppercase();
        let volume_uuid = dev.uuid.clone().unwrap_or_default();

        let rule = cfg
            .partition_rules
            .get(&gpt_uuid)
            .cloned()
            .unwrap_or_else(|| PartitionRule::default_for(&gpt_uuid, &filesystem));

        let resolved = resolve_volume_name(&fs_label, &gpt_name, &filesystem, &kname, Some(&rule));
        let target_mp = if mounted && !mount_point.is_empty() {
            PathBuf::from(&mount_point)
        } else {
            resolve_collision_safe_mount_point(&mount_base, &resolved.resolved_name, &kname, &occupied_mounts)
        };
        occupied_mounts.insert(target_mp.to_string_lossy().to_string());

        let (total_space, free_bytes) = if mounted && !mount_point.is_empty() {
            statvfs_space(&mount_point)
        } else {
            (size_bytes, 0)
        };

        let read_write = active_mount.map(|m| m.read_write).unwrap_or(false);
        let read_only = if mounted {
            !read_write
        } else {
            dev.ro.unwrap_or(false) || rule.write_blocker
        };
        let driver = active_mount.map(|m| m.fs_type.clone());
        let engine_label = resolve_engine_badge(&filesystem, driver.as_deref());
        let superblock_state = raw_sb
            .as_ref()
            .map(|s| s.state.clone())
            .unwrap_or_else(|| if encrypted { "encrypted" } else { "clean" }.to_string());

        let is_sys = is_host_os || is_system_partition(gpt_kind, &content_type, &gpt_name, &fs_label);
        let (smart_temp_c, smart_health) = query_smart_for_disk(&parent_disk);

        let vol_guid_path = if dev.partuuid.is_some() {
            format!("/dev/disk/by-partuuid/{}", dev.partuuid.as_deref().unwrap_or(""))
        } else {
            String::new()
        };

        results.push(PartitionInfo {
            bsd_name: kname,
            device_node,
            parent_disk,
            disk_number: disk_idx,
            partition_number: part_num,
            volume_guid_path: vol_guid_path,
            gpt_uuid,
            volume_uuid,
            filesystem,
            fs_label,
            gpt_name,
            content_type,
            size_bytes: if size_bytes > 0 { size_bytes } else { total_space },
            free_bytes,
            internal: !is_rm,
            mounted,
            mount_point,
            read_write,
            read_only,
            driver,
            engine_label,
            smart_temp_c,
            smart_health,
            is_system_partition: is_sys,
            is_host_os_drive: is_host_os,
            apple_ro_trap: false,
            superblock_state,
            encrypted,
            encryption_type,
            resolved_name: resolved.resolved_name,
            target_mount_point: target_mp.to_string_lossy().to_string(),
            naming_source: resolved.source,
            rule,
        });
    }

    results
}

/// Resolve a user-provided target identifier (device name, `/dev/...`, label, mount point, or GPT UUID).
pub fn resolve_partition(identifier: &str) -> Option<PartitionInfo> {
    let needle = identifier.trim();
    if needle.is_empty() {
        return None;
    }
    let clean_dev = needle.strip_prefix("/dev/").unwrap_or(needle);
    let upper = needle.to_uppercase();
    let lower = needle.to_lowercase();

    let parts = list_partitions(false);
    parts.into_iter().find(|p| {
        p.gpt_uuid.eq_ignore_ascii_case(&upper)
            || p.volume_uuid.eq_ignore_ascii_case(&upper)
            || p.bsd_name.eq_ignore_ascii_case(clean_dev)
            || p.device_node.eq_ignore_ascii_case(needle)
            || p.resolved_name.to_lowercase() == lower
            || (!p.fs_label.is_empty() && p.fs_label.to_lowercase() == lower)
            || (!p.mount_point.is_empty() && p.mount_point == needle)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unescape_mountinfo() {
        assert_eq!(
            unescape_mountinfo("/run/media/mosyans/My\\040Windows\\04011"),
            "/run/media/mosyans/My Windows 11"
        );
        assert_eq!(unescape_mountinfo("/mnt/test\\134dir"), "/mnt/test\\dir");
    }

    #[test]
    fn test_normalize_fs_name() {
        assert_eq!(normalize_fs_name("ntfs3"), "ntfs");
        assert_eq!(normalize_fs_name("fuseblk"), "ntfs");
        assert_eq!(normalize_fs_name("vfat"), "fat32");
        assert_eq!(normalize_fs_name("hfsplus"), "hfs+");
        assert_eq!(normalize_fs_name("crypto_luks"), "luks2");
        assert_eq!(normalize_fs_name("zfs_member"), "zfs");
    }

    #[test]
    fn test_parse_mountinfo_text() {
        let sample = "\
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
74 28 259:3 / /run/media/mosyans/Win\\04011 ro,noatime shared:2 - ntfs3 /dev/nvme0n1p3 ro
";
        let mounts = parse_mountinfo_text(sample);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].mount_point, "/");
        assert!(mounts[0].read_write);
        assert_eq!(mounts[1].mount_point, "/run/media/mosyans/Win 11");
        assert!(!mounts[1].read_write);
        assert_eq!(mounts[1].fs_type, "ntfs3");
    }
}
