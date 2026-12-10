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

type SmartCacheEntry = CacheEntry<(Option<i32>, Option<String>)>;

static PARTITIONS_CACHE: Lazy<Mutex<Option<CacheEntry<Vec<PartitionInfo>>>>> =
    Lazy::new(|| Mutex::new(None));
static SMART_CACHE: Lazy<Mutex<HashMap<String, SmartCacheEntry>>> =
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

/// Query filesystem total & available space via POSIX `statvfs` (`statvfs64` on 32-bit glibc
/// to prevent `EOVERFLOW` on drives > 2 TiB on `i686` / `armv7`).
pub fn statvfs_space(mount_point: &str) -> (u64, u64) {
    let Ok(cpath) = CString::new(mount_point) else {
        return (0, 0);
    };
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
    unsafe {
        let mut st: libc::statvfs64 = std::mem::zeroed();
        if libc::statvfs64(cpath.as_ptr(), &mut st) == 0 {
            let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
            let total = (st.f_blocks as u64).saturating_mul(frsize);
            let avail = (st.f_bavail as u64).saturating_mul(frsize);
            return (total, avail);
        }
        return (0, 0);
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) == 0 {
            let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
            let total = (st.f_blocks as u64).saturating_mul(frsize);
            let avail = (st.f_bavail as u64).saturating_mul(frsize);
            return (total, avail);
        }
        (0, 0)
    }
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
            } else if m.fs_type == "zfs" {
                // OpenZFS root/boot pool (e.g. `rpool/ROOT/ubuntu` -> pool `rpool`)
                if let Some(pool) = m.source.split('/').next().filter(|s| !s.is_empty()) {
                    if let Some(zpool) = crate::engines::find_binary("zpool") {
                        if let Ok(out) = Command::new(zpool).args(["status", "-P", pool]).output() {
                            for tok in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                                if tok.starts_with("/dev/") {
                                    if let Some(kn) = resolve_dev_kname(tok) {
                                        collect_backing_slaves(&kn, &mut protected);
                                    }
                                }
                            }
                        }
                    }
                }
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

/// Flexible deserializer accepting u64, stringified digits (util-linux 2.27-2.32), or null.
fn de_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    })
}

/// Flexible deserializer accepting bool, 0/1 integer, or "0"/"1"/"true"/"false" string (legacy util-linux).
fn de_opt_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Bool(b)) => Some(b),
        Some(serde_json::Value::Number(n)) => Some(n.as_u64().unwrap_or(0) != 0),
        Some(serde_json::Value::String(s)) => {
            let t = s.trim().to_lowercase();
            Some(matches!(t.as_str(), "1" | "true" | "yes"))
        }
        _ => None,
    })
}

#[derive(Debug, Deserialize, Default, Clone)]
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
    #[serde(default, deserialize_with = "de_opt_u64")]
    size: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    rm: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    ro: Option<bool>,
    #[serde(default)]
    tran: Option<String>,
    #[serde(default)]
    pkname: Option<String>,
    #[serde(default)]
    children: Vec<LsblkDevice>,
}

/// Normalize Linux `blkid`/`lsblk` filesystem identifiers into UniMount canonical names.
/// Note: `fuseblk` is a generic FUSE block wrapper (NTFS-3G, exfat-fuse, etc.), so it returns
/// empty here to let `blkid` / raw superblock inspection identify the true underlying filesystem.
pub fn normalize_fs_name(raw: &str) -> String {
    let low = raw.trim().to_lowercase();
    match low.as_str() {
        "fuseblk" => String::new(),
        "ntfs3" | "ntfs-3g" | "ntfs" => "ntfs".to_string(),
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

/// Parse `lsblk -b -P -o ...` (`KEY="VALUE"` pairs, supported since util-linux 2.20 / Kernel 3.x)
/// for legacy Linux distros whose `lsblk` lacks `-J` JSON output.
fn parse_lsblk_pairs(raw: &str) -> Vec<LsblkDevice> {
    let mut devices = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut dev = LsblkDevice::default();
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let key_start = i;
            while i < bytes.len() && bytes[i] != b'=' {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let key = &trimmed[key_start..i];
            i += 1; // skip '='
            let val = if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut v = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        v.push(bytes[i] as char);
                        i += 1;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        v.push(bytes[i] as char);
                        i += 1;
                    }
                }
                v
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                trimmed[v_start..i].to_string()
            };
            let opt = if val.is_empty() { None } else { Some(val.clone()) };
            match key {
                "NAME" => dev.name = val,
                "KNAME" => dev.kname = val,
                "TYPE" => dev.dev_type = val,
                "FSTYPE" => dev.fstype = opt,
                "LABEL" => dev.label = opt,
                "PARTLABEL" => dev.partlabel = opt,
                "PARTTYPE" => dev.parttype = opt,
                "PARTUUID" => dev.partuuid = opt,
                "UUID" => dev.uuid = opt,
                "MOUNTPOINT" => dev.mountpoint = opt,
                "SIZE" => dev.size = val.parse::<u64>().ok(),
                "RM" => dev.rm = Some(matches!(val.as_str(), "1" | "true")),
                "RO" => dev.ro = Some(matches!(val.as_str(), "1" | "true")),
                "TRAN" => dev.tran = opt,
                "PKNAME" => dev.pkname = opt,
                _ => {}
            }
        }
        if !dev.kname.is_empty() || !dev.name.is_empty() {
            devices.push(dev);
        }
    }
    devices
}

/// Pure `/sys/class/block` fallback scanner when `lsblk` is absent (e.g. minimal BusyBox / Alpine initramfs).
fn scan_sysfs_block_fallback() -> Vec<LsblkDevice> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/block") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(kname) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if kname.starts_with("loop")
            || kname.starts_with("ram")
            || kname.starts_with("zram")
            || kname.starts_with("nbd")
            || kname.starts_with("sr")
        {
            continue;
        }
        let sys_dir = entry.path();
        let is_part = sys_dir.join("partition").exists();
        let is_dm = kname.starts_with("dm-");
        if !is_part && !is_dm {
            continue;
        }
        let sectors = fs::read_to_string(sys_dir.join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let ro = fs::read_to_string(sys_dir.join("ro"))
            .ok()
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let pkname = fs::canonicalize(&sys_dir)
            .ok()
            .and_then(|p| p.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()).map(|s| s.to_string()))
            .filter(|s| s != "block");
        let rm = pkname
            .as_deref()
            .and_then(|pk| fs::read_to_string(format!("/sys/block/{}/removable", pk)).ok())
            .map(|s| s.trim() == "1")
            .unwrap_or(false);

        out.push(LsblkDevice {
            name: kname.clone(),
            kname,
            path: String::new(),
            dev_type: if is_dm { "crypt".to_string() } else { "part".to_string() },
            size: Some(sectors.saturating_mul(512)),
            rm: Some(rm),
            ro: Some(ro),
            pkname,
            ..Default::default()
        });
    }
    out
}

/// Stable fallback partition identifier when neither `PARTUUID` nor filesystem `UUID` is present
/// (uses parent disk model/serial + partition start sector instead of volatile `LINUX-SDA1`).
fn stable_fallback_uuid(parent_disk: &str, kname: &str) -> String {
    let serial = fs::read_to_string(format!("/sys/block/{}/device/serial", parent_disk))
        .or_else(|_| fs::read_to_string(format!("/sys/block/{}/device/wwid", parent_disk)))
        .or_else(|_| fs::read_to_string(format!("/sys/block/{}/device/model", parent_disk)))
        .unwrap_or_default();
    let start = fs::read_to_string(format!("/sys/class/block/{}/start", kname))
        .unwrap_or_default();
    let clean_ser: String = serial
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let clean_start = start.trim();
    if !clean_ser.is_empty() && !clean_start.is_empty() {
        format!("LINUX-{}-S{}", clean_ser.to_uppercase(), clean_start)
    } else {
        format!("LINUX-{}", kname.to_uppercase())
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

static SMART_INFLIGHT: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));

fn parse_smartctl_text_fallback(stdout: &str) -> (Option<i32>, Option<String>) {
    let mut temp_c = None;
    let mut health = None;
    for line in stdout.lines() {
        if line.contains("overall-health self-assessment test result:") || line.contains("SMART Health Status:") {
            if line.contains("PASSED") || line.contains("OK") {
                health = Some("PASSED".to_string());
            } else if line.contains("FAILED") {
                health = Some("FAILED".to_string());
            }
        }
        if temp_c.is_none() {
            if line.contains("Temperature_Celsius") || line.contains("Airflow_Temperature_Cel") {
                // SATA format: `194 Temperature_Celsius ... - 38 (Min/Max 21/45)`
                let raw_part = line.split(" - ").nth(1).unwrap_or(line);
                if let Some(tok) = raw_part.split_whitespace().next() {
                    if let Ok(t) = tok.parse::<i32>() {
                        if (5..120).contains(&t) {
                            temp_c = Some(t);
                        }
                    }
                }
            } else if let Some(rest) = line.trim_start().strip_prefix("Temperature:") {
                // NVMe format: `Temperature:                        42 Celsius`
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(t) = tok.parse::<i32>() {
                        if (5..120).contains(&t) {
                            temp_c = Some(t);
                        }
                    }
                }
            }
        }
    }
    (temp_c, health)
}

/// Walk `/sys/block/<disk>/device` ancestor chain looking for a USB bus `speed` file (Mbps).
/// Flags `usb_bottleneck = true` if an external SSD/non-rotational (or >64 GB) drive is negotiated
/// at USB 2.0 (`<= 480` Mbps) due to a bad cable or USB 2.0 port!
fn detect_usb_speed_for_disk(parent_disk: &str, size_bytes: u64) -> (Option<u32>, bool) {
    if parent_disk.is_empty() {
        return (None, false);
    }
    let dev_link = PathBuf::from("/sys/block").join(parent_disk).join("device");
    let Ok(mut cur) = fs::canonicalize(&dev_link) else {
        return (None, false);
    };
    let is_ssd = fs::read_to_string(format!("/sys/block/{}/queue/rotational", parent_disk))
        .map(|s| s.trim() == "0")
        .unwrap_or(false);

    for _ in 0..8 {
        let speed_path = cur.join("speed");
        if speed_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&speed_path) {
                if let Ok(mbps) = raw.trim().parse::<u32>() {
                    let bottleneck = mbps <= 480 && (is_ssd || size_bytes >= 64 * 1024 * 1024 * 1024);
                    return (Some(mbps), bottleneck);
                }
            }
        }
        if !cur.pop() {
            break;
        }
    }
    (None, false)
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

    // 2. Non-blocking background `smartctl -n standby` probe (never blocks status API or spins up sleeping HDDs;
    //    supports both modern JSON `-j` and legacy smartmontools < 7.0 text output!)
    if crate::security::is_root() {
        let should_spawn = SMART_INFLIGHT
            .lock()
            .map(|mut s| s.insert(parent_disk.to_string()))
            .unwrap_or(false);
        if should_spawn {
            let disk = parent_disk.to_string();
            let hwmon_temp = temp_c;
            std::thread::spawn(move || {
                let mut t = hwmon_temp;
                let mut h: Option<String> = None;
                let dev_path = format!("/dev/{}", disk);
                if let Ok(out) = Command::new("smartctl")
                    .args(["-n", "standby", "-j", "-A", "-H", &dev_path])
                    .output()
                {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                        if t.is_none() {
                            if let Some(ct) = val["temperature"]["current"].as_i64() {
                                t = Some(ct as i32);
                            }
                        }
                        if let Some(passed) = val["smart_status"]["passed"].as_bool() {
                            h = Some(if passed { "PASSED" } else { "FAILED" }.to_string());
                        }
                    } else if let Ok(out_txt) = Command::new("smartctl")
                        .args(["-n", "standby", "-A", "-H", &dev_path])
                        .output()
                    {
                        let (ft, fh) = parse_smartctl_text_fallback(&String::from_utf8_lossy(&out_txt.stdout));
                        if t.is_none() {
                            t = ft;
                        }
                        h = fh;
                    }
                }
                if let Ok(mut cache) = SMART_CACHE.lock() {
                    cache.insert(
                        disk.clone(),
                        CacheEntry {
                            fetched_at: Instant::now(),
                            data: (t, h),
                        },
                    );
                }
                if let Ok(mut inflight) = SMART_INFLIGHT.lock() {
                    inflight.remove(&disk);
                }
            });
        }
    }

    // Cache fast hwmon reading immediately so subsequent calls have instant temp before smartctl completes
    if let Ok(mut cache) = SMART_CACHE.lock() {
        cache.entry(parent_disk.to_string()).or_insert_with(|| CacheEntry {
            fetched_at: Instant::now(),
            data: (temp_c, None),
        });
    }
    (temp_c, None)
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

fn is_allowed_remote_nbd(kname: &str, remote_nbd_bases: &HashSet<String>) -> bool {
    if !kname.starts_with("nbd") {
        return false;
    }
    remote_nbd_bases
        .iter()
        .any(|base| kname == base || kname.starts_with(&format!("{}p", base)))
}

fn flatten_lsblk(
    dev: &LsblkDevice,
    disk_idx: u32,
    parent_disk: &str,
    parent_rm: bool,
    remote_nbd_bases: &HashSet<String>,
    out: &mut Vec<(LsblkDevice, u32, String, bool)>,
) {
    let is_rm = dev.rm.unwrap_or(parent_rm);
    let cur_parent = if dev.dev_type == "disk" {
        dev.kname.clone()
    } else {
        parent_disk.to_string()
    };

    // Skip loop, zram, sr/rom, and non-remote NBD devices (e.g. image CoW nbd) in the main partition list
    if matches!(dev.dev_type.as_str(), "loop" | "rom")
        || dev.kname.starts_with("loop")
        || dev.kname.starts_with("zram")
        || (dev.kname.starts_with("nbd") && !is_allowed_remote_nbd(&dev.kname, remote_nbd_bases))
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
        flatten_lsblk(child, disk_idx, &cur_parent, is_rm, remote_nbd_bases, out);
    }
}

fn scan_partitions_live() -> Vec<PartitionInfo> {
    let cfg = load_config();
    let mounts = read_active_mounts();
    let host_os_devs = detect_host_os_devices(&mounts);
    let mount_base = default_mount_base();

    let remote_nbd_bases: HashSet<String> = crate::remote::list_remote_mounts()
        .into_iter()
        .filter(|r| r.protocol == "nbd")
        .filter_map(|r| r.dev_node)
        .filter_map(|d| resolve_dev_kname(&d))
        .collect();

    let mut mount_by_kname: HashMap<String, ActiveMount> = HashMap::new();
    let mut mount_by_mp: HashMap<String, ActiveMount> = HashMap::new();
    let mut occupied_mounts: HashSet<String> = HashSet::new();
    for m in &mounts {
        occupied_mounts.insert(m.mount_point.clone());
        mount_by_mp
            .entry(m.mount_point.clone())
            .or_insert_with(|| m.clone());
        if let Some(kname) = resolve_dev_kname(&m.source) {
            mount_by_kname.entry(kname).or_insert_with(|| m.clone());
        }
    }

    // Tiered block discovery for universal Linux compatibility (Kernel 3.x / CentOS 7 through Kernel 7.x):
    // 1. `lsblk -b -J` without `PATH` or `TRAN` columns (util-linux >= 2.27; safe on CentOS 7)
    // 2. `lsblk -b -P` (`--pairs`, util-linux >= 2.20 / Kernel 3.10+)
    // 3. Pure `/sys/class/block` fallback (minimal BusyBox / Alpine without util-linux lsblk)
    const LSBLK_COLS: &str = "NAME,KNAME,TYPE,FSTYPE,LABEL,PARTLABEL,PARTTYPE,PARTUUID,UUID,MOUNTPOINT,SIZE,RM,RO,PKNAME";
    let mut flat = Vec::new();

    let json_ok = Command::new("lsblk")
        .args(["-b", "-J", "-o", LSBLK_COLS])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<LsblkOutput>(&o.stdout).ok());

    if let Some(parsed) = json_ok {
        for (idx, disk) in parsed.blockdevices.iter().enumerate() {
            flatten_lsblk(
                disk,
                idx as u32,
                &disk.kname,
                disk.rm.unwrap_or(false),
                &remote_nbd_bases,
                &mut flat,
            );
        }
    } else {
        let pairs_devs = Command::new("lsblk")
            .args(["-b", "-P", "-o", LSBLK_COLS])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_lsblk_pairs(&String::from_utf8_lossy(&o.stdout)))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(scan_sysfs_block_fallback);

        let disks_with_children: HashSet<String> = pairs_devs
            .iter()
            .filter_map(|d| d.pkname.clone())
            .collect();
        let mut disk_idx_map: HashMap<String, u32> = HashMap::new();
        for dev in pairs_devs {
            if matches!(dev.dev_type.as_str(), "loop" | "rom")
                || dev.kname.starts_with("loop")
                || dev.kname.starts_with("zram")
                || (dev.kname.starts_with("nbd") && !is_allowed_remote_nbd(&dev.kname, &remote_nbd_bases))
            {
                continue;
            }
            if dev.dev_type == "disk"
                && (dev.fstype.is_none() || disks_with_children.contains(&dev.kname))
            {
                continue;
            }
            let pk = dev.pkname.clone().unwrap_or_else(|| dev.kname.clone());
            let next_idx = disk_idx_map.len() as u32;
            let didx = *disk_idx_map.entry(pk.clone()).or_insert(next_idx);
            let rm = dev.rm.unwrap_or(false);
            flat.push((dev, didx, pk, rm));
        }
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

        let active_mount = mount_by_kname.get(&kname).or_else(|| {
            // `apfs-fuse` reports `source = "apfs-fuse"` in `/proc/self/mountinfo` instead of `/dev/sdX`;
            // correlate via the recorded mount sentinel so APFS volumes show as mounted & unmountable!
            crate::mount::sentinel_mount_point_for_dev(&device_node)
                .and_then(|mp| mount_by_mp.get(&mp))
        });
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
            .unwrap_or_else(|| stable_fallback_uuid(&parent_disk, &kname))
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
        let (usb_speed_mbps, usb_bottleneck) = detect_usb_speed_for_disk(&parent_disk, size_bytes);
        let luks_tokens = if encrypted && matches!(filesystem.as_str(), "luks" | "luks2") {
            crate::crypto::detect_luks2_tokens(&device_node)
        } else {
            Vec::new()
        };

        let vol_guid_path = if dev.partuuid.is_some() {
            format!("/dev/disk/by-partuuid/{}", dev.partuuid.as_deref().unwrap_or(""))
        } else {
            String::new()
        };

        let sibling_os_root = if !is_host_os && mounted && !mount_point.is_empty() {
            crate::ufs2::detect_sibling_os_root(&mount_point).map(|s| s.to_string())
        } else {
            None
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
            usb_speed_mbps,
            usb_bottleneck,
            luks_tokens,
            is_system_partition: is_sys,
            is_host_os_drive: is_host_os,
            sibling_os_root,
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

/// Inspect an explicit block device node (such as `/dev/loop8`) that is intentionally excluded
/// from `list_partitions()` so targeted commands (`btrfs`, `rescue`) can operate on loopback images.
pub fn inspect_explicit_block_partition(identifier: &str) -> Option<PartitionInfo> {
    use std::os::unix::fs::FileTypeExt;
    let needle = identifier.trim();
    if !needle.starts_with("/dev/loop") {
        return None;
    }
    let meta = fs::metadata(needle).ok()?;
    if !meta.file_type().is_block_device() {
        return None;
    }
    let kname = resolve_dev_kname(needle)?;
    let mounts = read_active_mounts();
    let active_mount = mounts
        .iter()
        .find(|m| resolve_dev_kname(&m.source).as_deref() == Some(kname.as_str()));
    let raw_sb = inspect_block_device(Path::new(needle));
    let blkid_fs = Command::new("blkid")
        .args(["-o", "value", "-s", "TYPE", needle])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| normalize_fs_name(&String::from_utf8_lossy(&o.stdout)))
        .filter(|s| !s.is_empty());
    let filesystem = blkid_fs
        .or_else(|| active_mount.map(|m| normalize_fs_name(&m.fs_type)).filter(|s| !s.is_empty()))
        .or_else(|| raw_sb.as_ref().map(|s| s.fs.clone()))
        .unwrap_or_default();
    let fs_label = raw_sb
        .as_ref()
        .and_then(|s| s.label.clone())
        .unwrap_or_default();
    let gpt_uuid = format!("LOOP-{}", kname.to_uppercase());
    let rule = PartitionRule::default_for(&gpt_uuid, &filesystem);
    let resolved_name = if !fs_label.is_empty() {
        fs_label.clone()
    } else {
        kname.clone()
    };
    let mount_point = active_mount.map(|m| m.mount_point.clone()).unwrap_or_default();
    let mounted = active_mount.is_some();
    let read_write = active_mount.map(|m| m.read_write).unwrap_or(false);
    let target_mp = if mounted && !mount_point.is_empty() {
        mount_point.clone()
    } else {
        default_mount_base()
            .join(&resolved_name)
            .to_string_lossy()
            .to_string()
    };
    let sibling_os_root = if mounted && !mount_point.is_empty() {
        crate::ufs2::detect_sibling_os_root(&mount_point).map(|s| s.to_string())
    } else {
        None
    };
    Some(PartitionInfo {
        bsd_name: kname.clone(),
        device_node: needle.to_string(),
        parent_disk: kname,
        disk_number: 99,
        partition_number: 1,
        volume_guid_path: String::new(),
        gpt_uuid,
        volume_uuid: String::new(),
        filesystem,
        fs_label,
        gpt_name: String::new(),
        content_type: String::new(),
        size_bytes: 0,
        free_bytes: 0,
        internal: false,
        mounted,
        mount_point,
        read_write,
        read_only: mounted && !read_write,
        driver: active_mount.map(|m| m.fs_type.clone()),
        engine_label: "Loopback Block".to_string(),
        smart_temp_c: None,
        smart_health: None,
        usb_speed_mbps: None,
        usb_bottleneck: false,
        luks_tokens: Vec::new(),
        is_system_partition: false,
        is_host_os_drive: false,
        sibling_os_root,
        apple_ro_trap: false,
        superblock_state: "clean".to_string(),
        encrypted: false,
        encryption_type: None,
        resolved_name,
        target_mount_point: target_mp,
        naming_source: "LOOP".to_string(),
        rule,
    })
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
        assert_eq!(normalize_fs_name("fuseblk"), "");
        assert_eq!(normalize_fs_name("vfat"), "fat32");
        assert_eq!(normalize_fs_name("hfsplus"), "hfs+");
        assert_eq!(normalize_fs_name("crypto_luks"), "luks2");
        assert_eq!(normalize_fs_name("zfs_member"), "zfs");
    }

    #[test]
    fn test_legacy_lsblk_json_and_pairs_parser() {
        // util-linux 2.27-2.32 emitted string numbers/booleans for size/rm/ro
        let old_json = r#"{"blockdevices":[{"name":"sda1","kname":"sda1","type":"part","fstype":"ext4","size":"10737418240","rm":"0","ro":"1"}]}"#;
        let parsed: LsblkOutput = serde_json::from_str(old_json).unwrap();
        assert_eq!(parsed.blockdevices.len(), 1);
        assert_eq!(parsed.blockdevices[0].size, Some(10_737_418_240));
        assert_eq!(parsed.blockdevices[0].rm, Some(false));
        assert_eq!(parsed.blockdevices[0].ro, Some(true));

        // util-linux 2.20-2.26 --pairs output (CentOS 7 / Kernel 3.10)
        let pairs = "NAME=\"sda1\" KNAME=\"sda1\" TYPE=\"part\" FSTYPE=\"ntfs\" LABEL=\"Win 11\" SIZE=\"64424509440\" RM=\"0\" RO=\"0\" PKNAME=\"sda\"\n";
        let devs = parse_lsblk_pairs(pairs);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].kname, "sda1");
        assert_eq!(devs[0].label.as_deref(), Some("Win 11"));
        assert_eq!(devs[0].size, Some(64_424_509_440));
        assert_eq!(devs[0].pkname.as_deref(), Some("sda"));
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

    #[test]
    fn test_parse_smartctl_text_fallback_sata_and_nvme() {
        let sata = "\
SMART overall-health self-assessment test result: PASSED
194 Temperature_Celsius     0x0022   062   055   000    Old_age   Always       -       38 (Min/Max 21/45)
";
        let (t1, h1) = parse_smartctl_text_fallback(sata);
        assert_eq!(t1, Some(38));
        assert_eq!(h1.as_deref(), Some("PASSED"));

        let nvme = "\
SMART overall-health self-assessment test result: PASSED
Temperature:                        42 Celsius
";
        let (t2, h2) = parse_smartctl_text_fallback(nvme);
        assert_eq!(t2, Some(42));
        assert_eq!(h2.as_deref(), Some("PASSED"));
    }
}
