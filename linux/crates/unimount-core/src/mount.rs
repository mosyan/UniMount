//! Native Linux Mount / Unmount Engine, True 0-Bit Kernel Write-Blocker (`BLKROSET`),
//! Write-Ahead Crash Sentinel, 15s `syncfs()` RW Flush Watchdog, Dirty RO Fallback,
//! Anti-Junk/Indexer Guard, Symlink Pinning & Zombie FUSE Cleanup

use crate::config::{
    atomic_write, load_config, mounted_sentinel_path, update_config,
};
use crate::engines::{find_binary, kernel_fs_available};
use crate::linux_disk::{
    invalidate_partition_cache, list_partitions, read_active_mounts, resolve_partition,
};
use crate::locks::{find_mount_locks, terminate_locking_processes};
use crate::logging::log;
use crate::models::{PartitionInfo, PartitionRule};
use crate::security::{
    expand_user_path, is_root, resolve_desktop_user, sanitize_mount_option_value,
    validate_symlink_pin_path,
};
use chrono::Utc;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::symlink;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

/// Linux `BLKROSET` ioctl (`_IO(0x12, 93)` = `0x125d`) — enforces kernel block-device read-only lock.
/// Uses `libc::Ioctl` so it compiles portably across glibc (`c_ulong`), musl (`c_int`), 32-bit, and 64-bit.
const BLKROSET: libc::Ioctl = 0x125d as libc::Ioctl;
/// Linux `BLKROGET` ioctl (`_IO(0x12, 94)` = `0x125e`) — reads kernel block-device read-only flag.
const BLKROGET: libc::Ioctl = 0x125e as libc::Ioctl;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelEntry {
    pub gpt_uuid: String,
    pub device_node: String,
    pub filesystem: String,
    pub mount_point: String,
    pub mode: String,
    pub mounted_at: String,
}

static SENTINEL_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static CRASH_GUARD_UUIDS: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));

pub fn is_crash_guarded_uuid(uuid: &str) -> bool {
    let key = uuid.trim().to_uppercase();
    CRASH_GUARD_UUIDS
        .lock()
        .map(|g| g.contains(&key))
        .unwrap_or(false)
}

pub fn record_crash_guard_uuid(uuid: &str) {
    let key = uuid.trim().to_uppercase();
    if key.is_empty() {
        return;
    }
    if let Ok(mut g) = CRASH_GUARD_UUIDS.lock() {
        g.insert(key);
    }
}

pub fn clear_crash_guard_uuid(uuid: &str) {
    let key = uuid.trim().to_uppercase();
    if let Ok(mut g) = CRASH_GUARD_UUIDS.lock() {
        g.remove(&key);
    }
}

fn load_sentinel_unlocked() -> HashMap<String, SentinelEntry> {
    let p = mounted_sentinel_path();
    if !p.exists() {
        return HashMap::new();
    }
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_sentinel_unlocked(map: &HashMap<String, SentinelEntry>) {
    let p = mounted_sentinel_path();
    if let Ok(json) = serde_json::to_string_pretty(map) {
        let _ = atomic_write(&p, &json);
    }
}

pub fn record_mount_sentinel(part: &PartitionInfo, mount_point: &str, mode: &str) {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let mut map = load_sentinel_unlocked();
    let key = part.gpt_uuid.to_uppercase();
    map.insert(
        key.clone(),
        SentinelEntry {
            gpt_uuid: key,
            device_node: part.device_node.clone(),
            filesystem: part.filesystem.clone(),
            mount_point: mount_point.to_string(),
            mode: mode.to_string(),
            mounted_at: Utc::now().to_rfc3339(),
        },
    );
    save_sentinel_unlocked(&map);
}

pub fn clear_mount_sentinel(gpt_uuid: &str) {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let mut map = load_sentinel_unlocked();
    if map.remove(&gpt_uuid.to_uppercase()).is_some() {
        save_sentinel_unlocked(&map);
    }
}

pub fn clear_all_mount_sentinels() {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    save_sentinel_unlocked(&HashMap::new());
}

/// Lookup an active sentinel mount point by block device node (used to match FUSE mounts like
/// `apfs-fuse` whose `/proc/self/mountinfo` source column is `"apfs-fuse"` rather than `/dev/...`).
pub fn sentinel_mount_point_for_dev(device_node: &str) -> Option<String> {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    load_sentinel_unlocked()
        .values()
        .find(|e| e.device_node == device_node && !e.mount_point.is_empty())
        .map(|e| e.mount_point.clone())
}

/// Write-Ahead Crash Sentinel Startup Recovery (parity with commit `0a8fbe9`).
/// Runs on elevated daemon startup before boot auto-mount:
/// - Detects any RW mounts that were active when power was lost / kernel crashed.
/// - Cleans zombie FUSE mount points.
/// - Safely replays EXT3/EXT4 journals (`e2fsck -p -E journal_only`) unless Forensic profile is active.
/// - Places unverified RW volumes into `CRASH_GUARD_UUIDS` (forcing safe-RO until verified/repaired).
pub fn recover_from_unclean_shutdown() {
    if !is_root() {
        return;
    }
    let cfg = load_config();
    let forensic = cfg.global_settings.mount_profile == "forensic";

    let entries: Vec<SentinelEntry> = {
        let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let map = load_sentinel_unlocked();
        if map.is_empty() {
            return;
        }
        let vals: Vec<SentinelEntry> = map.values().cloned().collect();
        save_sentinel_unlocked(&HashMap::new());
        vals
    };

    log(
        "WARN",
        &format!(
            "[CRASH-RECOVERY-GUARD] Detected {} leftover mount sentinel(s) from prior unclean shutdown.",
            entries.len()
        ),
    );

    cleanup_zombie_fuse_mounts();
    let active_mounts = read_active_mounts();

    for entry in entries {
        if entry.mode != "rw" {
            continue;
        }
        // H6 Guard: NEVER run e2fsck on a device that is currently mounted!
        let still_mounted = active_mounts.iter().any(|m| {
            m.source == entry.device_node || m.mount_point == entry.mount_point
        });
        if still_mounted {
            log(
                "INFO",
                &format!(
                    "[CRASH-RECOVERY-GUARD] Skipping {} ({}) — currently mounted and active.",
                    entry.device_node, entry.mount_point
                ),
            );
            continue;
        }
        let key = entry.gpt_uuid.to_uppercase();
        if let Ok(mut guard) = CRASH_GUARD_UUIDS.lock() {
            guard.insert(key.clone());
        }

        // Attempt safe journal-only replay for EXT3/EXT4 when not in Forensic profile
        if !forensic && matches!(entry.filesystem.as_str(), "ext3" | "ext4") {
            if let Some(e2fsck) = find_binary("e2fsck") {
                if Path::new(&entry.device_node).exists() {
                    log(
                        "INFO",
                        &format!(
                            "[CRASH-RECOVERY-GUARD] Replaying journal on {} ({})...",
                            entry.device_node, entry.filesystem
                        ),
                    );
                    if let Ok(out) = Command::new(e2fsck)
                        .args(["-p", "-E", "journal_only", &entry.device_node])
                        .output()
                    {
                        let code = out.status.code().unwrap_or(99);
                        if code == 0 || code == 1 {
                            log(
                                "INFO",
                                &format!(
                                    "[CRASH-RECOVERY-GUARD] Journal replay SUKSES on {} (exit {}).",
                                    entry.device_node, code
                                ),
                            );
                            clear_crash_guard_uuid(&key);
                        } else {
                            log(
                                "WARN",
                                &format!(
                                    "[CRASH-RECOVERY-GUARD] Journal replay incomplete on {} (exit {}); holding in Safe-RO guard.",
                                    entry.device_node, code
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Set or clear kernel block-device Read-Only lock via `ioctl(BLKROSET)`.
pub fn set_block_device_readonly(device_node: &str, readonly: bool) -> Result<(), String> {
    let f = OpenOptions::new()
        .read(true)
        .open(device_node)
        .map_err(|e| format!("Failed opening {} for BLKROSET: {}", device_node, e))?;
    let val: libc::c_int = if readonly { 1 } else { 0 };
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), BLKROSET as _, &val as *const libc::c_int) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("ioctl(BLKROSET={}) failed on {}: {}", val, device_node, err));
    }
    Ok(())
}

/// Query kernel block-device Read-Only state via `ioctl(BLKROGET)`.
pub fn get_block_device_readonly(device_node: &str) -> Option<bool> {
    let f = File::open(device_node).ok()?;
    let mut val: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), BLKROGET as _, &mut val as *mut libc::c_int) };
    if rc == 0 {
        Some(val != 0)
    } else {
        None
    }
}

/// Per-mount `syncfs(fd)` flush for active RW managed partitions & RW/CoW mounted images.
/// Called every 15 seconds by `unimountd`'s watchdog thread without stalling unrelated host mounts.
pub fn flush_active_rw_volumes() -> usize {
    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" {
        return 0;
    }

    let mut flushed = 0usize;
    let sentinel_mps: Vec<String> = {
        let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        load_sentinel_unlocked()
            .values()
            .filter(|e| e.mode == "rw")
            .map(|e| e.mount_point.clone())
            .collect()
    };

    for mp in sentinel_mps {
        if syncfs_path(&mp) {
            flushed += 1;
        }
    }

    for img in crate::config::load_mounted_images_raw() {
        if matches!(img.mode.as_str(), "rw" | "cow") && syncfs_path(&img.mount_point) {
            flushed += 1;
        }
    }

    for bm in crate::storage_linux::list_tracked_btrfs_mounts() {
        if bm.mode == "rw" && syncfs_path(&bm.mount_point) {
            flushed += 1;
        }
    }

    flushed
}

pub fn syncfs_path(path: &str) -> bool {
    if path.is_empty() || !Path::new(path).exists() {
        return false;
    }
    if let Ok(f) = File::open(path) {
        let rc = unsafe { libc::syncfs(f.as_raw_fd()) };
        return rc == 0;
    }
    false
}

/// Detect and lazily detach dead/zombie FUSE mount points returning `ENOTCONN` or `EIO`.
/// Strictly restricted to UniMount-managed mount directories (never touches user sshfs/rclone/gvfs).
pub fn cleanup_zombie_fuse_mounts() -> usize {
    if !is_root() {
        return 0;
    }
    let mount_base = crate::linux_disk::default_mount_base();
    let img_base = crate::engines::staging_base_dir("mounts");
    let mounts = read_active_mounts();
    let mut cleaned = 0usize;
    for m in mounts {
        if !m.fs_type.starts_with("fuse") {
            continue;
        }
        let mp = Path::new(&m.mount_point);
        if !mp.starts_with(&mount_base) && !mp.starts_with(&img_base) {
            continue;
        }
        if let Err(e) = fs::metadata(&m.mount_point) {
            let raw = e.raw_os_error().unwrap_or(0);
            if raw == libc::ENOTCONN || raw == libc::EIO {
                log(
                    "WARN",
                    &format!("[ZOMBIE-FUSE] Detaching stale UniMount FUSE mount at {}", m.mount_point),
                );
                let _ = Command::new("umount").args(["-l", &m.mount_point]).status();
                let _ = fs::remove_dir(&m.mount_point);
                cleaned += 1;
            }
        }
    }
    cleaned
}

/// Returns true if a partition should be skipped during bulk `mount-all` / `unmount-all`.
pub fn is_protected_from_bulk_ops(p: &PartitionInfo) -> bool {
    p.is_host_os_drive || p.is_system_partition
}

/// Probe NTFS hibernation / dirty volume state using `ntfs-3g.probe --readwrite`,
/// with a fail-closed pure-Rust `$Volume` MFT / `hiberfil.sys` fallback when `ntfs-3g.probe`
/// is not installed (e.g., kernel `ntfs3`-only hosts).
/// Exit 14 specifically indicates Windows Fast Startup / Hibernation!
pub fn probe_ntfs_rw_safety(device_node: &str) -> (bool, bool, String) {
    if let Some(probe) = find_binary("ntfs-3g.probe") {
        if let Ok(out) = Command::new(probe)
            .args(["--readwrite", device_node])
            .output()
        {
            let code = out.status.code().unwrap_or(0);
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if code == 0 {
                return (true, false, "NTFS volume clean for R/W".to_string());
            } else if code == 14 {
                return (
                    false,
                    true,
                    "Windows Fast Startup / Hibernation detected (hiberfil.sys active)!".to_string(),
                );
            } else {
                return (
                    false,
                    false,
                    if msg.is_empty() {
                        format!("NTFS dirty bit set (probe exit {})", code)
                    } else {
                        msg
                    },
                );
            }
        }
    }
    crate::superblock::inspect_ntfs_dirty_or_hibernated(Path::new(device_node))
}

/// Inspect FreeBSD UFS2 superblock + cylinder groups prior to R/W mount via `fuse-ufs`,
/// returning both the policy decision and the already-scanned `Ufs2HealthReport` (single-pass I/O).
pub fn probe_ufs2_rw_safety_detailed(
    device_node: &str,
) -> (bool, String, crate::ufs2::Ufs2HealthReport) {
    let fuse_ufs_is_ng = find_binary("fuse-ufs")
        .map(|p| crate::ufs2::detect_fuse_ufs_ng_capabilities(Path::new(&p)))
        .unwrap_or(false);
    let (safe, msg, report) = crate::ufs2::evaluate_ufs2_rw_policy(device_node, fuse_ufs_is_ng);
    if safe {
        (
            true,
            if fuse_ufs_is_ng {
                "UFS2 superblock & all CG CRC32C check-hashes verified for fuse-ufs2-ng Safe R/W"
                    .to_string()
            } else {
                "UFS2 superblock compatible with legacy R/W".to_string()
            },
            report,
        )
    } else {
        (false, msg, report)
    }
}

/// Inspect FreeBSD UFS2 superblock + cylinder groups prior to R/W mount via `fuse-ufs`.
pub fn probe_ufs2_rw_safety(device_node: &str) -> (bool, String) {
    let (safe, msg, _) = probe_ufs2_rw_safety_detailed(device_node);
    (safe, msg)
}

/// Apply cross-OS Anti-Junk, Linux Indexer Guard (`.nomedia` / `.trackerignore`),
/// and optional best-effort custom icon (KDE `.directory` / GNOME `gio`) on RW non-forensic mounts.
/// Skips all root-directory writes when `mount_point` is a sibling OS root partition.
fn apply_post_mount_hygiene(mount_point: &str, rule: &PartitionRule, global_anti_junk: bool) {
    if rule.write_blocker {
        return;
    }
    if let Some(sibling_os) = crate::ufs2::detect_sibling_os_root(mount_point) {
        log(
            "INFO",
            &format!(
                "[OS-ROOT-SHIELD] Skipped root-directory hygiene writes on sibling {} root partition at {}",
                sibling_os, mount_point
            ),
        );
        return;
    }
    if global_anti_junk && rule.anti_macos_junk && rule.disable_spotlight {
        for marker in [".nomedia", ".trackerignore"] {
            let p = Path::new(mount_point).join(marker);
            if !p.exists() {
                let _ = fs::write(&p, b"");
            }
        }
    }
    let icon = rule.custom_icon.trim();
    let icon_name = if icon.is_empty() || icon == "auto" {
        "unimount-disk-rw"
    } else {
        match icon {
            "windows" => "drive-harddisk-windows",
            "linux" => "drive-harddisk-linux",
            "macos" | "apple" => "drive-harddisk-mac",
            "freebsd" => "drive-harddisk",
            "usb" => "drive-removable-media-usb",
            "ssd" => "drive-harddisk-solidstate",
            other => other,
        }
    };
    let safe_icon = sanitize_mount_option_value(icon_name);
    if !safe_icon.is_empty() {
        let dot_dir = Path::new(mount_point).join(".directory");
        if !dot_dir.exists() {
            let _ = fs::write(&dot_dir, format!("[Desktop Entry]\nIcon={}\n", safe_icon));
        }
    }
}

/// Clean cross-OS junk files (`.Trash-*`, `Thumbs.db`, `desktop.ini`, `.DS_Store`) at root before unmount.
/// Never touches root-directory files on a sibling OS root partition.
fn clean_pre_unmount_junk(mount_point: &str, rule: &PartitionRule, global_anti_junk: bool) {
    if rule.write_blocker || !global_anti_junk || !rule.anti_macos_junk {
        return;
    }
    if crate::ufs2::detect_sibling_os_root(mount_point).is_some() {
        return;
    }
    let mp = Path::new(mount_point);
    for junk in [".DS_Store", "Thumbs.db", "desktop.ini"] {
        let p = mp.join(junk);
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
}

/// Create or update user's custom symlink pin pointing to `mount_point`.
pub fn apply_symlink_pin(rule: &PartitionRule, mount_point: &str) {
    let raw = rule.symlink_path.trim();
    if raw.is_empty() {
        return;
    }
    let expanded = expand_user_path(raw);
    if validate_symlink_pin_path(raw, &expanded).is_err() {
        return;
    }
    if let Some(parent) = expanded.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = expanded.symlink_metadata() {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&expanded);
        } else {
            log(
                "WARN",
                &format!(
                    "[SYMLINK] SECURITY BLOCK: Refused replacing non-symlink file/dir at {:?}",
                    expanded
                ),
            );
            return;
        }
    }
    if let Err(e) = symlink(mount_point, &expanded) {
        log(
            "WARN",
            &format!("Failed creating symlink pin {:?} -> {}: {}", expanded, mount_point, e),
        );
    } else {
        log(
            "INFO",
            &format!("[SYMLINK] Pinned {:?} -> {}", expanded, mount_point),
        );
    }
}

pub fn remove_symlink_pin(rule: &PartitionRule) {
    let raw = rule.symlink_path.trim();
    if raw.is_empty() {
        return;
    }
    let expanded = expand_user_path(raw);
    if validate_symlink_pin_path(raw, &expanded).is_err() {
        return;
    }
    if let Ok(meta) = expanded.symlink_metadata() {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&expanded);
        }
    }
}

/// Scan non-active Linux swap partitions on the machine for active `swsusp` hibernation images
/// (`S1SUSPEND`, `S2SUSPEND`, `ULSUSPEND` at `page_size - 10`, checking both dynamic system page
/// size for 16K/64K ARM64 kernels and standard 4096-byte x86/ARM pages).
pub fn detect_hibernated_linux_swap() -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let active_swaps: HashSet<String> = fs::read_to_string("/proc/swaps")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
        .collect();

    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let mut offsets: Vec<u64> = Vec::new();
    if page_size >= 4096 {
        offsets.push((page_size as u64) - 10);
    }
    if !offsets.contains(&4086) {
        offsets.push(4086);
    }

    let Ok(out) = Command::new("lsblk")
        .args(["-ln", "-o", "KNAME,FSTYPE"])
        .output()
    else {
        return None;
    };
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let Some(kname) = parts.next() else {
            continue;
        };
        let fstype = parts.next().unwrap_or("");
        if !fstype.eq_ignore_ascii_case("swap") && !fstype.eq_ignore_ascii_case("swsuspend") {
            continue;
        }
        let dev = format!("/dev/{}", kname);
        if active_swaps.contains(&dev) {
            continue;
        }
        if let Ok(mut f) = File::open(&dev) {
            let mut sig = [0u8; 10];
            for &off in &offsets {
                if f.seek(SeekFrom::Start(off)).is_ok()
                    && f.read_exact(&mut sig).is_ok()
                    && (&sig == b"S1SUSPEND\0" || &sig == b"S2SUSPEND\0" || &sig == b"ULSUSPEND\0")
                {
                    return Some(dev);
                }
            }
        }
    }
    None
}

/// Build a full, non-overlapping Kernel 5.12+ `X-mount.idmap=...` specification covering `0..65534`
/// that swaps `src_uid <-> dst_uid` and `src_gid <-> dst_gid` while preserving 1:1 identity for
/// all other IDs (preventing unrelated inodes from collapsing to `65534/nobody`).
pub fn build_idmap_mount_option(src_uid: u32, dst_uid: u32, src_gid: u32, dst_gid: u32) -> String {
    fn emit_axis(prefix: char, src: u32, dst: u32, out: &mut Vec<String>) {
        const MAX_ID: u32 = 65534;
        if src == dst || src >= MAX_ID || dst >= MAX_ID {
            out.push(format!("{}:0:0:{}", prefix, MAX_ID));
            return;
        }
        let (lo, hi) = if src < dst { (src, dst) } else { (dst, src) };
        if lo > 0 {
            out.push(format!("{}:0:0:{}", prefix, lo));
        }
        out.push(format!("{}:{}:{}:1", prefix, lo, hi));
        if hi > lo + 1 {
            out.push(format!("{}:{}:{}:{}", prefix, lo + 1, lo + 1, hi - lo - 1));
        }
        out.push(format!("{}:{}:{}:1", prefix, hi, lo));
        if MAX_ID > hi + 1 {
            out.push(format!("{}:{}:{}:{}", prefix, hi + 1, hi + 1, MAX_ID - hi - 1));
        }
    }
    let mut parts = Vec::new();
    emit_axis('u', src_uid, dst_uid, &mut parts);
    emit_axis('g', src_gid, dst_gid, &mut parts);
    format!("X-mount.idmap={}", parts.join(" "))
}

/// Mount a Linux partition using native kernel drivers (or FUSE3 fallback) with full
/// Forensic Write-Blocker, Dirty/Hibernation RO fallback, and Crash Sentinel recording.
pub fn mount_partition(id: &str, requested_mode: Option<&str>) -> Value {
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("PROTECTED: {} is an active Linux Host OS partition and cannot be remounted.", part.device_node)
        });
    }

    if part.encrypted && !part.mounted {
        return json!({
            "success": false,
            "requires_password": true,
            "encryption_type": part.encryption_type.clone().unwrap_or_else(|| "luks2".to_string()),
            "message": format!("{} is encrypted ({}). Use Unlock & Mount first.", part.resolved_name, part.filesystem.to_uppercase())
        });
    }

    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to mount partitions. Start unimountd service or run via pkexec/sudo."
        });
    }

    let cfg = load_config();
    let global_forensic = cfg.global_settings.mount_profile == "forensic";
    let write_blocked = part.rule.write_blocker || global_forensic;
    let req_mode = requested_mode
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_else(|| {
            if write_blocked {
                "ro".to_string()
            } else {
                part.rule.mount_mode.clone()
            }
        });

    if req_mode == "rw" && write_blocked {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!(
                "FORENSIC WRITE-BLOCKER ACTIVE: Refused R/W mount on {} (0-bit write protection enforced).",
                part.resolved_name
            )
        });
    }

    let mut effective_mode = if req_mode == "ro" || write_blocked {
        "ro".to_string()
    } else {
        "rw".to_string()
    };
    let mut ro_fallback = false;
    let mut fallback_reason = String::new();

    // If already mounted in desired mode, return early
    if part.mounted {
        if (effective_mode == "rw" && part.read_write) || (effective_mode == "ro" && part.read_only) {
            return json!({
                "success": true,
                "mount_point": part.mount_point,
                "mode": effective_mode,
                "message": format!("{} is already mounted ({}) at {}", part.resolved_name, effective_mode.to_uppercase(), part.mount_point)
            });
        }
        // Remount requested: cleanly unmount first (abort if locked)
        let um = unmount_partition(&part.gpt_uuid, false);
        if um["success"].as_bool() != Some(true) {
            return um;
        }
    }

    // Dirty / Hibernation / Crash-Guard check before RW mount
    if effective_mode == "rw" {
        let safe_ro = part.rule.safe_ro_fallback || cfg.global_settings.safe_ro_fallback_on_dirty;
        let crash_guarded = is_crash_guarded_uuid(&part.gpt_uuid);

        if crash_guarded {
            if safe_ro {
                effective_mode = "ro".to_string();
                ro_fallback = true;
                fallback_reason = "Volume flagged by Crash-Recovery Guard after prior unclean shutdown".to_string();
            } else {
                return json!({
                    "success": false,
                    "dirty": true,
                    "message": format!("{} is in Crash-Recovery Guard. Run `unimount repair` or mount Read-Only.", part.resolved_name)
                });
            }
        } else if part.filesystem == "ntfs" {
            let (clean, hibernated, msg) = probe_ntfs_rw_safety(&part.device_node);
            if !clean {
                if safe_ro {
                    effective_mode = "ro".to_string();
                    ro_fallback = true;
                    fallback_reason = msg;
                } else {
                    return json!({
                        "success": false,
                        "hibernated": hibernated,
                        "dirty": !hibernated,
                        "message": format!("Aborted R/W NTFS mount: {}", msg)
                    });
                }
            }
        } else if matches!(part.filesystem.as_str(), "ext2" | "ext3" | "ext4")
            && part.superblock_state != "clean"
        {
            let mut repaired_journal = false;
            if part.rule.run_fsck_premount && !write_blocked {
                if let Some(e2fsck) = find_binary("e2fsck") {
                    if let Ok(out) = Command::new(e2fsck)
                        .args(["-p", "-E", "journal_only", &part.device_node])
                        .output()
                    {
                        let code = out.status.code().unwrap_or(99);
                        repaired_journal = code == 0 || code == 1;
                    }
                }
            }
            if !repaired_journal {
                if safe_ro {
                    effective_mode = "ro".to_string();
                    ro_fallback = true;
                    fallback_reason = format!("EXT superblock state is '{}'", part.superblock_state);
                } else {
                    return json!({
                        "success": false,
                        "dirty": true,
                        "message": format!("{} superblock is '{}'. Run repair first or mount Read-Only.", part.resolved_name, part.superblock_state)
                    });
                }
            }
        } else if part.filesystem == "ufs" {
            let (safe_rw, reason, ufs_rep) = probe_ufs2_rw_safety_detailed(&part.device_node);
            if !safe_rw {
                // Tier 2 Auto-Routing (single-pass): if volume is clean/healthy with FS_SUJ and
                // Micro-FreeBSD Bridge is ready, route transparently to native FreeBSD kernel R/W!
                if ufs_rep.healthy
                    && ufs_rep.has_suj
                    && crate::freebsd_bridge::probe_freebsd_bridge().ready
                {
                    let _ = set_block_device_readonly(&part.device_node, false);
                    let res = crate::freebsd_bridge::mount_ufs2_via_freebsd_bridge(
                        &part.device_node,
                        &part.target_mount_point,
                        false,
                    );
                    if res["success"] == true {
                        record_mount_sentinel(&part, &part.target_mount_point, "rw");
                        apply_symlink_pin(&part.rule, &part.target_mount_point);
                        crate::desktop_integration::apply_desktop_mount_presentation(
                            &part.target_mount_point,
                            &part.resolved_name,
                            false,
                            false,
                            &part.rule.custom_icon,
                        );
                        invalidate_partition_cache();
                        return res;
                    }
                }
                if safe_ro {
                    effective_mode = "ro".to_string();
                    ro_fallback = true;
                    fallback_reason = reason;
                } else {
                    return json!({
                        "success": false,
                        "dirty": true,
                        "message": reason
                    });
                }
            }
        } else if matches!(part.filesystem.as_str(), "hfs+" | "hfsx")
            && matches!(
                part.superblock_state.as_str(),
                "journaled" | "dirty_journaled" | "dirty"
            )
        {
            let reason = format!(
                "macOS HFS+ volume header state is '{}' — Linux kernel hfsplus forbids safe R/W without disabling journaling in macOS",
                part.superblock_state
            );
            if safe_ro {
                effective_mode = "ro".to_string();
                ro_fallback = true;
                fallback_reason = reason;
            } else {
                return json!({
                    "success": false,
                    "dirty": true,
                    "message": format!("Aborted R/W HFS+ mount: {}", reason)
                });
            }
        }

        // Cross-Distro Linux `swsusp` Hibernate Guard: if a sibling OS is hibernated in a swap partition,
        // force Safe-RO on Linux filesystems to prevent kernel panic / filesystem corruption on resume!
        if effective_mode == "rw"
            && matches!(part.filesystem.as_str(), "ext2" | "ext3" | "ext4" | "btrfs" | "xfs" | "f2fs")
        {
            if let Some(hib_swap) = detect_hibernated_linux_swap() {
                let reason = format!(
                    "Active Linux hibernation image (swsusp) detected on swap partition {} — blocking R/W to protect hibernated sibling OS",
                    hib_swap
                );
                if safe_ro {
                    effective_mode = "ro".to_string();
                    ro_fallback = true;
                    fallback_reason = reason;
                } else {
                    return json!({
                        "success": false,
                        "hibernated": true,
                        "message": reason
                    });
                }
            }
        }
    }

    // True 0-Bit Kernel Write-Blocker enforcement via BLKROSET BEFORE mounting
    if write_blocked {
        if let Err(e) = set_block_device_readonly(&part.device_node, true) {
            return json!({
                "success": false,
                "write_blocked": true,
                "message": format!("FORENSIC ABORT: Failed enforcing kernel BLKROSET on {}: {}", part.device_node, e)
            });
        }
    } else if effective_mode == "rw" {
        let _ = set_block_device_readonly(&part.device_node, false);
    }

    // Special case: OpenZFS pool import
    if part.filesystem == "zfs" {
        return mount_zfs_partition(&part, effective_mode == "ro");
    }

    let mount_point = part.target_mount_point.clone();
    if let Err(e) = fs::create_dir_all(&mount_point) {
        return json!({
            "success": false,
            "message": format!("Failed creating mount directory {}: {}", mount_point, e)
        });
    }

    let (desktop_uid, desktop_gid, _, _) = resolve_desktop_user();
    let uid = if part.rule.linux_uid > 0 {
        part.rule.linux_uid
    } else if cfg.global_settings.default_linux_uid > 0 {
        cfg.global_settings.default_linux_uid
    } else {
        desktop_uid
    };
    let gid = if part.rule.linux_gid > 0 {
        part.rule.linux_gid
    } else if cfg.global_settings.default_linux_gid > 0 {
        cfg.global_settings.default_linux_gid
    } else {
        desktop_gid
    };
    let is_ro = effective_mode == "ro";

    let mount_res = execute_linux_mount(&part, &mount_point, is_ro, write_blocked, uid, gid);
    match mount_res {
        Ok((driver_used, actual_ro)) => {
            if actual_ro && effective_mode != "ro" {
                effective_mode = "ro".to_string();
            }
            record_mount_sentinel(&part, &mount_point, &effective_mode);
            if !actual_ro {
                apply_post_mount_hygiene(&mount_point, &part.rule, cfg.global_settings.anti_macos_junk);
                if matches!(
                    part.filesystem.as_str(),
                    "ntfs" | "apfs" | "hfs+" | "hfsx" | "ufs" | "exfat" | "fat32" | "fat16"
                ) {
                    crate::mutation_audit::watch_mount_point(&mount_point);
                }
            }
            apply_symlink_pin(&part.rule, &mount_point);
            crate::desktop_integration::apply_desktop_mount_presentation(
                &mount_point,
                &part.resolved_name,
                actual_ro,
                false,
                &part.rule.custom_icon,
            );
            invalidate_partition_cache();

            let msg = if ro_fallback {
                format!(
                    "SUKSES: Mounted {} as SAFE READ-ONLY at {} (Driver: {}). Reason: {}",
                    part.resolved_name, mount_point, driver_used, fallback_reason
                )
            } else {
                format!(
                    "SUKSES: Mounted {} ({}) at {} using {}",
                    part.resolved_name,
                    effective_mode.to_uppercase(),
                    mount_point,
                    driver_used
                )
            };
            log("INFO", &format!("[MOUNT] {}", msg));

            json!({
                "success": true,
                "mount_point": mount_point,
                "mode": effective_mode,
                "driver": driver_used,
                "ro_fallback": ro_fallback,
                "write_blocked": write_blocked,
                "message": msg
            })
        }
        Err(err) => {
            let _ = fs::remove_dir(&mount_point);
            log("ERROR", &format!("[MOUNT] Failed mounting {}: {}", part.device_node, err));
            json!({
                "success": false,
                "missing_engine": err.contains("missing engine"),
                "message": err
            })
        }
    }
}

fn execute_linux_mount(
    part: &PartitionInfo,
    mount_point: &str,
    is_ro: bool,
    write_blocked: bool,
    uid: u32,
    gid: u32,
) -> Result<(String, bool), String> {
    let fs = part.filesystem.as_str();
    let dev = part.device_node.as_str();

    // 1. Apple APFS -> prefer kernel `apfs` when RW is requested & installed, else `apfs-fuse` (strict R/O)
    if fs == "apfs" {
        if !is_ro
            && !write_blocked
            && kernel_fs_available("apfs")
            && run_mount_cmd("apfs", "rw", dev, mount_point).is_ok()
        {
            return Ok(("kernel:apfs".to_string(), false));
        }
        if let Some(apfs_fuse) = find_binary("apfs-fuse") {
            let mut args = vec!["-o".to_string(), format!("allow_other,uid={},gid={}", uid, gid)];
            args.push(dev.to_string());
            args.push(mount_point.to_string());
            let out = Command::new(apfs_fuse)
                .args(&args)
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                return Ok(("apfs-fuse (R/O)".to_string(), true));
            }
            if let Some(fsapfs) = find_binary("fsapfsmount") {
                let out_fb = Command::new(fsapfs)
                    .args(["-X", "allow_other", dev, mount_point])
                    .output();
                if let Ok(o) = out_fb {
                    if o.status.success() {
                        return Ok(("fsapfsmount (R/O)".to_string(), true));
                    }
                }
            }
            return Err(format!(
                "apfs-fuse failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        } else if let Some(fsapfs) = find_binary("fsapfsmount") {
            let out = Command::new(fsapfs)
                .args(["-X", "allow_other", dev, mount_point])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                return Ok(("fsapfsmount (R/O)".to_string(), true));
            }
            return Err(format!(
                "fsapfsmount failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        } else if kernel_fs_available("apfs") {
            let opts = if is_ro || write_blocked { "ro,noatime" } else { "rw" };
            run_mount_cmd("apfs", opts, dev, mount_point)?;
            return Ok(("kernel:apfs".to_string(), is_ro || write_blocked));
        }
        return Err("missing engine: Install `apfs-fuse` (1-Click Build in Engines), `fsapfsmount`, or `linux-apfs-rw` to mount Apple APFS volumes.".to_string());
    }

    // 2. FreeBSD UFS1/UFS2 -> `fuse-ufs` (RW) or kernel `ufs` (strict R/O with UFS2 -> UFS1 44bsd fallback)
    if fs == "ufs" {
        if !is_ro && !write_blocked {
            if let Some(fuse_ufs) = find_binary("fuse-ufs") {
                let opts = format!(
                    "rw,allow_other,fsname=ufs://{}",
                    sanitize_mount_option_value(&part.bsd_name)
                );
                let out = Command::new(fuse_ufs)
                    .args([dev, mount_point, "-o", &opts])
                    .output()
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    return Ok(("fuse-ufs".to_string(), false));
                }
            }
        }
        if kernel_fs_available("ufs") {
            if run_mount_cmd("ufs", "ro,ufstype=ufs2,noatime", dev, mount_point).is_ok() {
                return Ok(("kernel:ufs (R/O UFS2)".to_string(), true));
            }
            run_mount_cmd("ufs", "ro,ufstype=44bsd,noatime", dev, mount_point)?;
            return Ok(("kernel:ufs (R/O UFS1)".to_string(), true));
        }
        return Err("missing engine: Kernel `ufs` module or `fuse-ufs` is not installed.".to_string());
    }

    // 3. Windows NTFS -> Kernel `ntfs3` first (with Kernel 5.15-6.1 `windows_names` retry),
    //    then `ntfs-3g` fallback (with FUSE3 `big_writes` retry for legacy/modern compatibility)
    if fs == "ntfs" {
        if kernel_fs_available("ntfs3") {
            let mut base_opts = vec![
                if is_ro { "ro" } else { "rw" }.to_string(),
                format!("uid={}", uid),
                format!("gid={}", gid),
                "iocharset=utf8".to_string(),
            ];
            if is_ro {
                base_opts.push("noatime".to_string());
            } else if part.rule.steam_ntfs_guard {
                base_opts.push("exec".to_string());
            }
            if part.rule.selinux_container_context && crate::gaming::is_selinux_enforcing() {
                base_opts.push("context=system_u:object_r:container_file_t:s0".to_string());
            }
            let mut opts = base_opts.clone();
            if !is_ro {
                opts.push("windows_names".to_string());
            }
            if run_mount_cmd("ntfs3", &opts.join(","), dev, mount_point).is_ok() {
                return Ok(("kernel:ntfs3".to_string(), is_ro || write_blocked));
            }
            // Retry without `windows_names` (unsupported on Kernel 5.15 - 6.1 ntfs3), preserving `exec` & SELinux context
            if !is_ro && run_mount_cmd("ntfs3", &base_opts.join(","), dev, mount_point).is_ok() {
                return Ok(("kernel:ntfs3".to_string(), false));
            }
        }
        if let Some(ntfs3g) = find_binary("ntfs-3g") {
            let mut base_opts = vec![
                if is_ro { "ro" } else { "rw" }.to_string(),
                format!("uid={}", uid),
                format!("gid={}", gid),
            ];
            if is_ro || write_blocked {
                base_opts.push("norecover".to_string());
                base_opts.push("noatime".to_string());
            } else {
                base_opts.push("windows_names".to_string());
                if part.rule.steam_ntfs_guard {
                    base_opts.push("exec".to_string());
                    base_opts.push("permissions".to_string());
                }
            }
            if part.rule.selinux_container_context && crate::gaming::is_selinux_enforcing() {
                base_opts.push("context=system_u:object_r:container_file_t:s0".to_string());
            }
            let mut opts_bw = base_opts.clone();
            opts_bw.push("big_writes".to_string());

            let out = Command::new(&ntfs3g)
                .args(["-o", &opts_bw.join(","), dev, mount_point])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                return Ok(("ntfs-3g".to_string(), is_ro || write_blocked));
            }
            // Retry without `big_writes` (deprecated/rejected on FUSE3 ntfs-3g builds)
            let out2 = Command::new(&ntfs3g)
                .args(["-o", &base_opts.join(","), dev, mount_point])
                .output()
                .map_err(|e| e.to_string())?;
            if out2.status.success() {
                return Ok(("ntfs-3g".to_string(), is_ro || write_blocked));
            }
            return Err(format!(
                "ntfs-3g failed: {}",
                String::from_utf8_lossy(&out2.stderr).trim()
            ));
        }
        return Err("missing engine: Neither kernel `ntfs3` nor `ntfs-3g` is available.".to_string());
    }

    // 4. Native Linux Kernel filesystems (ext2/3/4, btrfs, xfs, f2fs, exfat, fat32/vfat, hfs+, befs)
    //    with full Kernel 3.x / 4.x / 5.x compatibility fallbacks
    let kernel_type = match fs {
        "fat32" | "fat16" | "fat12" => "vfat",
        "hfs+" | "hfsx" => "hfsplus",
        "bfs" => "befs",
        other => other,
    };

    let forced_ro = is_ro || write_blocked || kernel_type == "befs";
    let mut opts = Vec::new();
    if forced_ro {
        opts.push("ro".to_string());
        opts.push("noatime".to_string());
        if matches!(kernel_type, "ext3" | "ext4" | "xfs") {
            opts.push("norecovery".to_string());
        } else if kernel_type == "btrfs" {
            opts.push("nologreplay".to_string());
        }
    } else {
        opts.push("rw".to_string());
    }

    if matches!(kernel_type, "exfat" | "vfat" | "hfsplus") {
        opts.push(format!("uid={}", uid));
        opts.push(format!("gid={}", gid));
    }

    // SELinux Container/VM Auto-Labeling (Fedora / RHEL / openSUSE Enforcing)
    if part.rule.selinux_container_context && crate::gaming::is_selinux_enforcing() {
        opts.push("context=system_u:object_r:container_file_t:s0".to_string());
    }

    // Kernel 5.12+ Non-Destructive `idmap` Ownership Mount (zero disk inode modification!)
    // Uses full non-overlapping `u:` and `g:` mappings covering 0..65534 so unrelated inodes stay valid.
    let (desktop_uid, desktop_gid, _, _) = resolve_desktop_user();
    let target_uid = if desktop_uid >= 1000 { desktop_uid } else { uid };
    let target_gid = if desktop_gid >= 1000 { desktop_gid } else { gid };
    let try_idmap = part.rule.idmap_current_user
        && target_uid >= 1000
        && crate::gaming::kernel_supports_idmap()
        && matches!(kernel_type, "ext4" | "ext3" | "ext2" | "btrfs" | "xfs");
    if try_idmap {
        let src_uid = if part.rule.linux_uid > 0 && part.rule.linux_uid != target_uid {
            part.rule.linux_uid
        } else {
            0
        };
        let src_gid = if part.rule.linux_gid > 0 && part.rule.linux_gid != target_gid {
            part.rule.linux_gid
        } else {
            0
        };
        let mut idmap_opts = opts.clone();
        idmap_opts.push(build_idmap_mount_option(src_uid, target_uid, src_gid, target_gid));
        if run_mount_cmd(kernel_type, &idmap_opts.join(","), dev, mount_point).is_ok() {
            return Ok((format!("kernel:{} (idmap {}->{})", kernel_type, src_uid, target_uid), forced_ro));
        }
    }

    // Automatic non-destructive `bindfs` UID/GID mapping fallback when `idmap_current_user` is enabled
    // and kernel `X-mount.idmap` is unavailable/unsupported (Kernel < 5.12, util-linux < 2.39, F2FS, etc.).
    if part.rule.idmap_current_user && target_uid >= 1000 && matches!(kernel_type, "ext4" | "ext3" | "ext2" | "btrfs" | "xfs" | "f2fs") {
        if let Some(bindfs_bin) = find_binary("bindfs") {
            let backing_dir = crate::logging::runtime_dir()
                .join("backing")
                .join(sanitize_mount_option_value(&part.bsd_name));
            if fs::create_dir_all(&backing_dir).is_ok() {
                let backing_str = backing_dir.to_string_lossy().to_string();
                if run_mount_cmd(kernel_type, &opts.join(","), dev, &backing_str).is_ok() {
                    let src_uid = if part.rule.linux_uid > 0 && part.rule.linux_uid != target_uid {
                        part.rule.linux_uid
                    } else {
                        1000
                    };
                    let src_gid = if part.rule.linux_gid > 0 && part.rule.linux_gid != target_gid {
                        part.rule.linux_gid
                    } else {
                        1000
                    };
                    let map_arg = format!(
                        "--map={}/{}:@{}/@{}",
                        src_uid, target_uid, src_gid, target_gid
                    );
                    let mut b_args = vec![map_arg, "-o".to_string()];
                    if forced_ro {
                        b_args.push("allow_other,ro".to_string());
                    } else {
                        b_args.push("allow_other".to_string());
                    }
                    b_args.push(backing_str.clone());
                    b_args.push(mount_point.to_string());
                    let ok = Command::new(&bindfs_bin)
                        .args(&b_args)
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if ok {
                        return Ok((
                            format!("bindfs+kernel:{} ({}->{})", kernel_type, src_uid, target_uid),
                            forced_ro,
                        ));
                    }
                    let _ = Command::new("umount").arg(&backing_str).status();
                    let _ = fs::remove_dir(&backing_dir);
                }
            }
        }
    }

    match run_mount_cmd(kernel_type, &opts.join(","), dev, mount_point) {
        Ok(()) => Ok((format!("kernel:{}", kernel_type), forced_ro)),
        Err(first_err) => {
            // Legacy Kernel < 4.5 Btrfs: `nologreplay` not yet supported -> retry plain `ro,noatime`
            if kernel_type == "btrfs"
                && forced_ro
                && run_mount_cmd("btrfs", "ro,noatime", dev, mount_point).is_ok()
            {
                return Ok(("kernel:btrfs".to_string(), true));
            }
            // Legacy Kernel < 5.7 exFAT: fall back to `mount.exfat-fuse` / `mount.exfat`
            if kernel_type == "exfat" {
                if let Some(exfat_fuse) = find_binary("mount.exfat-fuse").or_else(|| find_binary("mount.exfat")) {
                    let f_opts = format!(
                        "{},uid={},gid={}",
                        if forced_ro { "ro,noatime" } else { "rw" },
                        uid,
                        gid
                    );
                    if let Ok(o) = Command::new(exfat_fuse)
                        .args(["-o", &f_opts, dev, mount_point])
                        .output()
                    {
                        if o.status.success() {
                            return Ok(("exfat-fuse".to_string(), forced_ro));
                        }
                    }
                }
            }
            // Journaled Apple HFS+: Linux kernel `hfsplus` refuses RW on journaled volumes -> safe-RO fallback
            if kernel_type == "hfsplus" && !forced_ro && part.rule.safe_ro_fallback {
                let ro_opts = format!("ro,noatime,uid={},gid={}", uid, gid);
                if run_mount_cmd("hfsplus", &ro_opts, dev, mount_point).is_ok() {
                    return Ok(("kernel:hfsplus (Journaled R/O)".to_string(), true));
                }
            }
            Err(first_err)
        }
    }
}

fn run_mount_cmd(fs_type: &str, opts: &str, dev: &str, mount_point: &str) -> Result<(), String> {
    let mut args = Vec::new();
    if !fs_type.is_empty() {
        args.push("-t".to_string());
        args.push(fs_type.to_string());
    }
    if !opts.is_empty() {
        args.push("-o".to_string());
        args.push(opts.to_string());
    }
    args.push(dev.to_string());
    args.push(mount_point.to_string());

    let out = Command::new("mount")
        .args(&args)
        .output()
        .map_err(|e| format!("Failed executing mount: {}", e))?;

    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn detect_zfs_pool_name(part: &PartitionInfo) -> Option<String> {
    let lbl = part.fs_label.trim();
    if !lbl.is_empty() && lbl.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return Some(lbl.to_string());
    }
    if let Some(zdb) = find_binary("zdb") {
        if let Ok(out) = Command::new(zdb).args(["-l", &part.device_node]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("name:") {
                    let cleaned = rest.trim().trim_matches('\'').trim_matches('"').trim();
                    if !cleaned.is_empty() {
                        return Some(cleaned.to_string());
                    }
                }
            }
        }
    }
    None
}

fn mount_zfs_partition(part: &PartitionInfo, readonly: bool) -> Value {
    let Some(pool_name) = detect_zfs_pool_name(part) else {
        return json!({
            "success": false,
            "message": format!(
                "Could not determine target OpenZFS pool name for {} (refused global `zpool import -a`).",
                part.device_node
            )
        });
    };
    let res = crate::zfs::import_pool_altroot(&pool_name, readonly, false);
    if res["success"] == true {
        let altroot = res["altroot"]
            .as_str()
            .unwrap_or(&format!("/run/unimount/zfs/{}", pool_name))
            .to_string();
        record_mount_sentinel(part, &altroot, if readonly { "ro" } else { "rw" });
    }
    res
}

/// Safely unmount a partition: junk cleanup (RW non-forensic) -> syncfs -> umount ->
/// optional force/lazy fallback -> cleanup empty mount dir & symlink pin -> clear sentinel.
pub fn unmount_partition(id: &str, force: bool) -> Value {
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("PROTECTED: {} is an active Linux Host OS partition and cannot be unmounted.", part.device_node)
        });
    }

    if !part.mounted || part.mount_point.is_empty() {
        clear_mount_sentinel(&part.gpt_uuid);
        return json!({
            "success": true,
            "message": format!("{} is already unmounted.", part.resolved_name)
        });
    }

    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to unmount partitions."
        });
    }

    // Stop any active QEMU/KVM virtiofsd bridge holding this mount point before unmounting
    crate::virtiofs::stop_virtiofs_for_path(&part.mount_point);

    let cfg = load_config();
    if part.read_write && cfg.global_settings.mount_profile != "forensic" {
        clean_pre_unmount_junk(&part.mount_point, &part.rule, cfg.global_settings.anti_macos_junk);
        let _ = syncfs_path(&part.mount_point);
    }

    // ZFS pool export (target specific pool name, never global `-a` on single partition; skip `umount`)
    if part.filesystem == "zfs" {
        let Some(zpool) = find_binary("zpool") else {
            return json!({
                "success": false,
                "missing_engine": true,
                "message": "OpenZFS (`zpool`) is not installed."
            });
        };
        let pool_name = detect_zfs_pool_name(&part).unwrap_or_else(|| {
            if !part.fs_label.is_empty() {
                part.fs_label.clone()
            } else {
                part.resolved_name.clone()
            }
        });
        let mut args = vec!["export"];
        if force {
            args.push("-f");
        }
        args.push(&pool_name);
        return match Command::new(zpool).args(&args).output() {
            Ok(out) if out.status.success() => {
                clear_mount_sentinel(&part.gpt_uuid);
                remove_symlink_pin(&part.rule);
                invalidate_partition_cache();
                log("INFO", &format!("[UNMOUNT] SUKSES: Exported OpenZFS pool '{}'", pool_name));
                json!({
                    "success": true,
                    "message": format!("SUKSES: Exported OpenZFS pool '{}'.", pool_name)
                })
            }
            Ok(out) => json!({
                "success": false,
                "message": format!(
                    "zpool export '{}' failed: {}",
                    pool_name,
                    String::from_utf8_lossy(&out.stderr).trim()
                )
            }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        };
    }

    // Stop any fanotify mutation watcher on this mount point BEFORE umount so fd does not hold mount busy
    crate::mutation_audit::unwatch_mount_point(&part.mount_point);

    let mut umount_ok = Command::new("umount")
        .arg(&part.mount_point)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !umount_ok && part.driver.as_deref().map(|d| d.starts_with("fuse")).unwrap_or(false) {
        if let Some(fm) = find_binary("fusermount3").or_else(|| find_binary("fusermount")) {
            umount_ok = Command::new(fm)
                .args(["-u", &part.mount_point])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
    }

    if !umount_ok && force {
        umount_ok = Command::new("umount")
            .args(["-f", "-l", &part.mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    }

    if !umount_ok {
        let locks = find_mount_locks(&part.mount_point);
        return json!({
            "success": false,
            "locked": !locks.is_empty(),
            "locked_by": locks,
            "message": format!(
                "Volume {} is busy ({} open lock(s)). Close open files or use Kill Lock & Safe Eject.",
                part.resolved_name,
                locks.len()
            )
        });
    }

    // Wait briefly for FUSE helper exit & stop any Tier 2 Micro-FreeBSD Bridge VM cleanly
    crate::freebsd_bridge::stop_freebsd_bridge_for_mount(&part.mount_point);
    // Tear down any private `/run/unimount/backing/<bsd_name>` backing mount used by `bindfs` UID mapping
    let backing_dir = crate::logging::runtime_dir()
        .join("backing")
        .join(sanitize_mount_option_value(&part.bsd_name));
    if backing_dir.is_dir() {
        let backing_str = backing_dir.to_string_lossy().to_string();
        let _ = Command::new("umount").arg(&backing_str).status();
        let _ = fs::remove_dir(&backing_dir);
    }
    thread::sleep(Duration::from_millis(120));
    unsafe { libc::sync() };

    // Only remove empty mount directories created inside UniMount's mount base (never delete user /etc/fstab dirs!)
    let mount_base = crate::linux_disk::default_mount_base();
    if Path::new(&part.mount_point).starts_with(&mount_base) {
        let _ = fs::remove_dir(&part.mount_point);
    }
    remove_symlink_pin(&part.rule);
    crate::desktop_integration::remove_desktop_mount_presentation(&part.mount_point);
    clear_mount_sentinel(&part.gpt_uuid);

    // If this was a UniMount-unlocked dm-crypt mapper device (either /dev/mapper/unimount_* or /dev/dm-*), close it cleanly
    let dm_name = part
        .device_node
        .strip_prefix("/dev/mapper/")
        .map(|s| s.to_string())
        .or_else(|| {
            fs::read_to_string(format!("/sys/class/block/{}/dm/name", part.bsd_name))
                .ok()
                .map(|s| s.trim().to_string())
        });
    if let Some(name) = dm_name {
        if name.starts_with("unimount_") {
            if let Some(cs) = find_binary("cryptsetup") {
                let _ = Command::new(cs).args(["close", &name]).status();
            }
        }
    }

    invalidate_partition_cache();

    // Post-Unmount Integrity Sentinel for FreeBSD UFS2 partitions
    if part.filesystem == "ufs" {
        let sentinel = crate::ufs2::verify_ufs2_post_unmount(&part.device_node);
        if sentinel.checked && !sentinel.clean {
            record_crash_guard_uuid(&part.gpt_uuid);
            log(
                "ERROR",
                &format!("[UFS2-SENTINEL] {} -> {} (flagged in Crash-Recovery Guard)", part.resolved_name, sentinel.message),
            );
            return json!({
                "success": true,
                "crash_guarded": true,
                "ufs2_integrity_warning": true,
                "ufs2_health": sentinel.report,
                "message": format!(
                    "{} unmounted, but {}",
                    part.resolved_name, sentinel.message
                )
            });
        } else if sentinel.checked {
            log(
                "INFO",
                &format!("[UFS2-SENTINEL] {} -> {}", part.resolved_name, sentinel.message),
            );
        }
    }

    log(
        "INFO",
        &format!("[UNMOUNT] SUKSES: Cleanly unmounted {} from {}", part.resolved_name, part.mount_point),
    );

    json!({
        "success": true,
        "message": format!("SUKSES: {} safely unmounted and buffers flushed.", part.resolved_name)
    })
}

/// Mount any physical partition inside a volatile RAM Copy-on-Write Sandbox (`overlayfs` + `tmpfs`):
/// 1. Enforces kernel `BLKROSET=1` on the physical partition so 0 bytes are ever written to disk.
/// 2. Mounts the partition Read-Only as `lowerdir` and overlays a writable `tmpfs` (`upperdir`/`workdir`).
/// 3. Registers the overlay in `mounted_images` so standard Unmount/Shutdown cleans up everything cleanly.
pub fn mount_partition_cow_sandbox(id: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required for Physical Partition CoW Sandbox (overlayfs + tmpfs)."
        });
    }
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({ "success": false, "message": "PROTECTED: Cannot wrap active Host OS partition in CoW Sandbox." });
    }
    if part.mounted {
        return json!({
            "success": false,
            "message": format!("{} is currently mounted at {}. Unmount it first before launching CoW Sandbox.", part.resolved_name, part.mount_point)
        });
    }
    if part.encrypted {
        return json!({ "success": false, "message": "Unlock the encrypted partition first before launching CoW Sandbox." });
    }
    if !crate::engines::kernel_fs_available("overlay") {
        return json!({ "success": false, "missing_engine": true, "message": "Kernel `overlay` filesystem module not available." });
    }

    let safe_name = crate::naming::sanitize_volume_name(&part.resolved_name);
    let ov_id = format!("cowpart_{}_{}", safe_name, rand::random::<u16>());
    let stage = crate::engines::staging_base_dir("overlays").join(&ov_id);
    let lower_dir = stage.join("lower");
    let ram_dir = stage.join("ram");
    let occupied: HashSet<String> = read_active_mounts()
        .into_iter()
        .map(|m| m.mount_point)
        .collect();
    let mount_dir = crate::naming::resolve_collision_safe_mount_point(
        &crate::linux_disk::default_mount_base(),
        &format!("{}_CoW_Sandbox", safe_name),
        &part.bsd_name,
        &occupied,
    );

    if let Err(e) = fs::create_dir_all(&lower_dir)
        .and_then(|_| fs::create_dir_all(&ram_dir))
        .and_then(|_| fs::create_dir_all(&mount_dir))
    {
        return json!({ "success": false, "message": e.to_string() });
    }

    let prev_ro = get_block_device_readonly(&part.device_node).unwrap_or(false);
    let _ = set_block_device_readonly(&part.device_node, true);
    let lower_str = lower_dir.to_string_lossy().to_string();
    let ram_str = ram_dir.to_string_lossy().to_string();
    let mp_str = mount_dir.to_string_lossy().to_string();

    let (desktop_uid, desktop_gid, _, _) = resolve_desktop_user();
    let mut ro_part = part.clone();
    ro_part.rule.write_blocker = true;
    if let Err(e) = execute_linux_mount(&ro_part, &lower_str, true, true, desktop_uid, desktop_gid) {
        if !prev_ro {
            let _ = set_block_device_readonly(&part.device_node, false);
        }
        let _ = fs::remove_dir_all(&stage);
        let _ = fs::remove_dir(&mount_dir);
        return json!({ "success": false, "message": format!("Failed mounting CoW lowerdir R/O: {}", e) });
    }

    if !Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=25%", "tmpfs", &ram_str])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        let _ = Command::new("umount").arg(&lower_str).status();
        if !prev_ro {
            let _ = set_block_device_readonly(&part.device_node, false);
        }
        let _ = fs::remove_dir_all(&stage);
        let _ = fs::remove_dir(&mount_dir);
        return json!({ "success": false, "message": "Failed mounting tmpfs RAM upperdir." });
    }
    let upper_dir = ram_dir.join("upper");
    let work_dir = ram_dir.join("work");
    let _ = fs::create_dir_all(&upper_dir);
    let _ = fs::create_dir_all(&work_dir);
    if desktop_uid >= 1000 {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&upper_dir, fs::Permissions::from_mode(0o775));
        if let Ok(cp) = std::ffi::CString::new(upper_dir.to_string_lossy().as_bytes()) {
            unsafe {
                libc::lchown(cp.as_ptr(), desktop_uid, desktop_gid);
            }
        }
        if let Ok(cp) = std::ffi::CString::new(mount_dir.to_string_lossy().as_bytes()) {
            unsafe {
                libc::lchown(cp.as_ptr(), desktop_uid, desktop_gid);
            }
        }
    }

    let ov_opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        lower_str,
        upper_dir.to_string_lossy(),
        work_dir.to_string_lossy()
    );
    match Command::new("mount")
        .args(["-t", "overlay", "overlay", "-o", &ov_opts, &mp_str])
        .output()
    {
        Ok(o) if o.status.success() => {
            let item = crate::models::MountedImage {
                id: ov_id.clone(),
                file_path: part.device_node.clone(),
                file_name: format!("{} (CoW Sandbox)", part.resolved_name),
                format: part.filesystem.clone(),
                engine: "overlayfs+tmpfs".to_string(),
                mount_point: mp_str.clone(),
                dev_node: None,
                staging_dir: Some(stage.to_string_lossy().to_string()),
                pid: None,
                mode: "cow-sandbox".to_string(),
                overlay: true,
                overlay_path: None,
                sub_mounts: vec![ram_str, lower_str],
                mounted_at: Utc::now().to_rfc3339(),
            };
            crate::config::update_mounted_images(|imgs| {
                imgs.push(item);
            });
            invalidate_partition_cache();
            log(
                "INFO",
                &format!(
                    "[COW-SANDBOX] Mounted {} ({}) as 0-bit-intact RAM CoW Sandbox at {}",
                    part.resolved_name, part.device_node, mp_str
                ),
            );
            json!({
                "success": true,
                "id": ov_id,
                "mount_point": mp_str,
                "overlay": true,
                "message": format!("SUKSES: {} mounted in 0-bit-intact RAM CoW Sandbox at {}", part.resolved_name, mp_str)
            })
        }
        Ok(o) => {
            let _ = Command::new("umount").arg(&ram_str).status();
            let _ = Command::new("umount").arg(&lower_str).status();
            if !prev_ro {
                let _ = set_block_device_readonly(&part.device_node, false);
            }
            let _ = fs::remove_dir_all(&stage);
            let _ = fs::remove_dir(&mount_dir);
            json!({
                "success": false,
                "message": format!("CoW Sandbox overlayfs failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            })
        }
        Err(e) => {
            let _ = Command::new("umount").arg(&ram_str).status();
            let _ = Command::new("umount").arg(&lower_str).status();
            if !prev_ro {
                let _ = set_block_device_readonly(&part.device_node, false);
            }
            let _ = fs::remove_dir_all(&stage);
            let _ = fs::remove_dir(&mount_dir);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

/// Toggle Forensic 0-Bit Write-Blocker on a partition with atomic kernel BLKROSET enforcement
/// and safe remount-as-RO (aborting if locked by open files!).
pub fn toggle_write_blocker(gpt_uuid: &str, enabled: bool) -> Value {
    let Some(part) = resolve_partition(gpt_uuid) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", gpt_uuid) });
    };

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": "PROTECTED: Cannot enable Write-Blocker on the active Linux Host OS partition."
        });
    }

    let cfg = load_config();
    if !enabled && cfg.global_settings.mount_profile == "forensic" {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": "Cannot disable Write-Blocker while global Forensic / Safe Mode profile is active."
        });
    }

    if enabled && part.mounted && part.read_write {
        // Attempt clean non-force unmount first; abort remount if locked!
        let um = unmount_partition(&part.gpt_uuid, false);
        if um["success"].as_bool() != Some(true) {
            return um;
        }
    }

    if is_root() {
        if let Err(e) = set_block_device_readonly(&part.device_node, enabled) {
            return json!({
                "success": false,
                "message": format!("Failed toggling kernel BLKROSET on {}: {}", part.device_node, e)
            });
        }
    }

    let key = part.gpt_uuid.to_uppercase();
    let _ = update_config(|c| {
        let rule = c
            .partition_rules
            .entry(key.clone())
            .or_insert_with(|| PartitionRule::default_for(&key, &part.filesystem));
        rule.write_blocker = enabled;
        if enabled {
            rule.mount_mode = "ro".to_string();
        }
    });

    invalidate_partition_cache();

    // If it was previously mounted RW and we just turned Write-Blocker ON, remount strictly RO
    if enabled && part.mounted && part.read_write && is_root() {
        let remount = mount_partition(&part.gpt_uuid, Some("ro"));
        if remount["success"].as_bool() != Some(true) {
            return remount;
        }
    }

    let status_txt = if enabled { "ENABLED (Kernel BLKROSET=1, Strict 0-Bit R/O)" } else { "DISABLED" };
    log(
        "INFO",
        &format!("[WRITE-BLOCKER] {} -> {}", part.resolved_name, status_txt),
    );
    json!({
        "success": true,
        "write_blocker": enabled,
        "message": format!("Forensic Write-Blocker for {} is now {}.", part.resolved_name, status_txt)
    })
}

pub fn kill_locks_and_eject(id: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to terminate locking processes and eject partitions."
        });
    }
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": "PROTECTED: Refused kill-eject on active Linux Host OS partition."
        });
    }
    if !part.mounted || part.mount_point.is_empty() {
        return json!({ "success": true, "message": format!("{} is already unmounted.", part.resolved_name) });
    }
    let (killed, skipped) = terminate_locking_processes(&part.mount_point);
    let mut res = unmount_partition(&part.gpt_uuid, true);
    res["killed_pids"] = json!(killed);
    res["skipped_system_pids"] = json!(skipped);
    res
}

pub fn mount_all_managed() -> Value {
    let cfg = load_config();
    let parts = list_partitions(true);
    let mut mounted = Vec::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();

    for p in parts {
        if is_protected_from_bulk_ops(&p)
            || p.rule.ignored
            || !p.rule.enabled
            || !p.rule.auto_mount_boot
            || p.rule.auto_mount_policy.as_deref() == Some("ask")
            || p.mounted
            || p.encrypted
        {
            skipped += 1;
            continue;
        }
        let mode = if cfg.global_settings.mount_profile == "forensic" || p.rule.write_blocker {
            "ro"
        } else {
            p.rule.mount_mode.as_str()
        };
        let res = mount_partition(&p.gpt_uuid, Some(mode));
        if res["success"].as_bool() == Some(true) {
            mounted.push(p.resolved_name);
        } else {
            errors.push(format!("{}: {}", p.resolved_name, res["message"].as_str().unwrap_or("error")));
        }
    }

    json!({
        "success": errors.is_empty(),
        "mounted": mounted,
        "skipped": skipped,
        "errors": errors,
        "message": format!("Mount All complete: {} mounted, {} skipped, {} error(s).", mounted.len(), skipped, errors.len())
    })
}

/// Returns true if a mounted partition is managed by UniMount (recorded in sentinel,
/// mounted under UniMount's mount base, or backed by a `unimount_*` dm-crypt mapper)
/// so we never forcibly unmount unrelated `/etc/fstab` drives.
fn is_unimount_managed_mount(part: &PartitionInfo, sentinel_uuids: &HashSet<String>, mount_base: &Path) -> bool {
    if sentinel_uuids.contains(&part.gpt_uuid.to_uppercase()) {
        return true;
    }
    if !part.mount_point.is_empty() && Path::new(&part.mount_point).starts_with(mount_base) {
        return true;
    }
    if part.device_node.starts_with("/dev/mapper/unimount_") {
        return true;
    }
    if let Ok(dm_name) = fs::read_to_string(format!("/sys/class/block/{}/dm/name", part.bsd_name)) {
        if dm_name.trim().starts_with("unimount_") {
            return true;
        }
    }
    false
}

pub fn unmount_all_managed(shutdown_mode: bool) -> Value {
    log(
        "INFO",
        &format!("[SAFE-UNMOUNT] Running unmount_all (shutdown_mode={})...", shutdown_mode),
    );
    let _ = flush_active_rw_volumes();

    // 0. Tear down active QEMU/KVM virtiofs bridges, Micro-FreeBSD Bridges & OS Rescue chroots first
    let _ = crate::virtiofs::stop_all_virtiofs_bridges();
    let _ = crate::freebsd_bridge::stop_all_freebsd_bridges();
    let _ = crate::rescue::cleanup_all_rescue_sessions();

    // 1. Unmount all mounted images and tracked Btrfs subvolume mounts
    let img_count = crate::images::unmount_all_images(shutdown_mode);
    let _ = crate::storage_linux::unmount_all_btrfs_subvolumes(shutdown_mode);

    // 2. Unmount ONLY UniMount-managed non-Host-OS partitions BEFORE detaching NBD/RBD/iSCSI remotes!
    //    (Allows unmounting user-mounted foreign OS partitions that are tracked in our sentinel.)
    let sentinel_uuids: HashSet<String> = {
        let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        load_sentinel_unlocked().keys().cloned().collect()
    };
    let mount_base = crate::linux_disk::default_mount_base();
    let parts = list_partitions(true);
    let mut unmounted = Vec::new();
    let mut errors = Vec::new();
    let mut managed_zfs_pools: Vec<String> = Vec::new();

    for p in parts {
        if p.is_host_os_drive || !p.mounted {
            continue;
        }
        if !is_unimount_managed_mount(&p, &sentinel_uuids, &mount_base) {
            continue;
        }
        if p.filesystem == "zfs" && !p.fs_label.is_empty() {
            managed_zfs_pools.push(p.fs_label.clone());
        }
        let res = unmount_partition(&p.gpt_uuid, shutdown_mode);
        if res["success"].as_bool() == Some(true) {
            unmounted.push(p.resolved_name);
        } else {
            errors.push(format!("{}: {}", p.resolved_name, res["message"].as_str().unwrap_or("error")));
        }
    }

    // 3. Detach remote mounts (SSHFS, NBD, RBD, iSCSI) AFTER all child partitions are unmounted
    let _ = crate::remote::unmount_all_remote_mounts();

    // 4. Export only UniMount-managed ZFS pools on shutdown
    if shutdown_mode {
        if !managed_zfs_pools.is_empty() {
            if let Some(zpool) = find_binary("zpool") {
                for pool in managed_zfs_pools {
                    let _ = Command::new(&zpool).args(["export", &pool]).status();
                }
            }
        }
        unsafe { libc::sync() };
        clear_all_mount_sentinels();
    }

    json!({
        "success": errors.is_empty(),
        "unmounted": unmounted,
        "unmounted_images": img_count,
        "errors": errors,
        "message": format!(
            "Safe Unmount complete: {} partition(s) & {} image(s) unmounted cleanly.",
            unmounted.len(),
            img_count
        )
    })
}

/// Sleep/Suspend helper: flushes all RW/CoW mounts and cleanly unmounts ONLY standard managed
/// partitions (never discarding active QEMU CoW or volatile RAM overlay sessions across laptop sleep!).
pub fn unmount_managed_partitions_for_sleep() -> usize {
    let _ = flush_active_rw_volumes();
    let sentinel_uuids: HashSet<String> = {
        let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        load_sentinel_unlocked().keys().cloned().collect()
    };
    let mount_base = crate::linux_disk::default_mount_base();
    let mut count = 0usize;
    for p in list_partitions(true) {
        if p.is_host_os_drive || !p.mounted {
            continue;
        }
        if !is_unimount_managed_mount(&p, &sentinel_uuids, &mount_base) {
            continue;
        }
        if unmount_partition(&p.gpt_uuid, false)["success"].as_bool() == Some(true) {
            count += 1;
        }
    }
    unsafe { libc::sync() };
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_crash_sentinel_record_and_clear() {
        let _env_guard = crate::config::TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        std::env::set_var("UNIMOUNT_DATA_DIR", dir.path());

        let part = PartitionInfo {
            bsd_name: "sdb1".to_string(),
            device_node: "/dev/sdb1".to_string(),
            parent_disk: "sdb".to_string(),
            disk_number: 1,
            partition_number: 1,
            volume_guid_path: String::new(),
            gpt_uuid: "TEST-UUID-1234".to_string(),
            volume_uuid: String::new(),
            filesystem: "ext4".to_string(),
            fs_label: "DATA".to_string(),
            gpt_name: String::new(),
            content_type: String::new(),
            size_bytes: 10_000_000_000,
            free_bytes: 0,
            internal: true,
            mounted: false,
            mount_point: String::new(),
            read_write: false,
            read_only: false,
            driver: None,
            engine_label: "Kernel Native".to_string(),
            smart_temp_c: None,
            smart_health: None,
            usb_speed_mbps: None,
            usb_bottleneck: false,
            luks_tokens: Vec::new(),
            is_system_partition: false,
            is_host_os_drive: false,
            sibling_os_root: None,
            apple_ro_trap: false,
            superblock_state: "clean".to_string(),
            encrypted: false,
            encryption_type: None,
            resolved_name: "DATA".to_string(),
            target_mount_point: "/mnt/unimount/DATA".to_string(),
            naming_source: "FS".to_string(),
            rule: PartitionRule::default_for("TEST-UUID-1234", "ext4"),
        };

        record_mount_sentinel(&part, "/mnt/unimount/DATA", "rw");
        assert!(mounted_sentinel_path().exists());
        clear_mount_sentinel("TEST-UUID-1234");
        let after = load_sentinel_unlocked();
        assert!(after.is_empty());
    }

    #[test]
    fn test_build_idmap_mount_option_covers_full_range() {
        let opt = build_idmap_mount_option(0, 1000, 0, 1000);
        assert!(opt.starts_with("X-mount.idmap="));
        assert!(opt.contains("u:0:1000:1"));
        assert!(opt.contains("u:1:1:999"));
        assert!(opt.contains("u:1000:0:1"));
        assert!(opt.contains("g:0:1000:1"));
        assert!(opt.contains("g:1001:1001:64533"));
    }

    #[test]
    fn test_cross_feature_crash_guard_and_sibling_os_hygiene_shield() {
        // 1. Crash-Recovery Guard case-insensitive lifecycle
        let uuid = "fbsd-test-uuid-9988";
        clear_crash_guard_uuid(uuid);
        assert!(!is_crash_guarded_uuid(uuid));
        record_crash_guard_uuid(uuid);
        assert!(is_crash_guarded_uuid("FBSD-TEST-UUID-9988"));
        assert!(is_crash_guarded_uuid("  fbsd-test-uuid-9988  "));
        clear_crash_guard_uuid("FBSD-TEST-UUID-9988");
        assert!(!is_crash_guarded_uuid(uuid));

        // 2. Sibling OS-Root Shield MUST block ALL hygiene clutter writes on FreeBSD root!
        let base = std::env::temp_dir().join("unimount_test_hygiene_shield");
        let _ = fs::remove_dir_all(&base);
        let fbsd_root = base.join("freebsd_root");
        fs::create_dir_all(fbsd_root.join("boot/kernel")).unwrap();
        fs::write(fbsd_root.join("boot/kernel/kernel"), b"ELF").unwrap();

        let mut rule = PartitionRule::default_for("FBSD-ROOT", "ufs");
        rule.anti_macos_junk = true;
        rule.disable_spotlight = true;
        rule.custom_icon = "freebsd".to_string();
        rule.write_blocker = false;

        apply_post_mount_hygiene(&fbsd_root.to_string_lossy(), &rule, true);
        assert!(!fbsd_root.join(".nomedia").exists(), "MUST NOT write .nomedia on FreeBSD root");
        assert!(!fbsd_root.join(".trackerignore").exists(), "MUST NOT write .trackerignore on FreeBSD root");
        assert!(!fbsd_root.join(".directory").exists(), "MUST NOT write .directory on FreeBSD root");

        // 3. On a plain data volume (not a sibling OS root), hygiene markers SHOULD work normally
        let data_vol = base.join("plain_data");
        fs::create_dir_all(&data_vol).unwrap();
        apply_post_mount_hygiene(&data_vol.to_string_lossy(), &rule, true);
        assert!(data_vol.join(".nomedia").exists());
        assert!(data_vol.join(".trackerignore").exists());
        assert!(data_vol.join(".directory").exists());

        // 4. With write_blocker=true, even plain data volume MUST receive 0 writes
        let wb_vol = base.join("wb_data");
        fs::create_dir_all(&wb_vol).unwrap();
        rule.write_blocker = true;
        apply_post_mount_hygiene(&wb_vol.to_string_lossy(), &rule, true);
        assert!(!wb_vol.join(".nomedia").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
