//! Core macOS Mount / Unmount Engine, 4-Layer Multi-Boot Hygiene,
//! Write-Ahead Crash Recovery Sentinel, 15s RW Flush Watchdog & Safe Shutdown Guard.

use crate::config::{atomic_write, load_config, mounted_sentinel_path, update_config};
use crate::darwin_disk::{fetch_active_mounts, find_partition, invalidate_partition_cache, list_partitions};
use crate::engines::{any_fuse_ready, fuse_t_installed, macfuse_loaded};
use crate::libproc_locks::{find_locks, terminate_lock_holders};
use crate::logging::log;
use crate::macho_guard::find_trusted_binary;
use crate::models::{HealthResult, PartitionInfo};
use crate::security::{expand_user_path, is_root, resolve_desktop_user, sanitize_mount_option_value, validate_symlink_pin_path};
use crate::vm_bridge::mount_via_vm_or_lkl;
use chrono::Utc;
use once_cell::sync::Lazy;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

static CRASH_GUARD_UUIDS: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));
static SENTINEL_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

fn read_sentinel() -> HashMap<String, Value> {
    let p = mounted_sentinel_path();
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_sentinel(map: &HashMap<String, Value>) {
    if let Ok(s) = serde_json::to_string_pretty(map) {
        let _ = atomic_write(&mounted_sentinel_path(), &s);
    }
}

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

pub fn record_sentinel_mount(uuid: &str, bsd: &str, mp: &str, rw: bool) {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let mut map = read_sentinel();
    map.insert(
        uuid.to_string(),
        json!({
            "bsd_name": bsd,
            "mount_point": mp,
            "rw": rw,
            "pid": std::process::id(),
            "mounted_at": Utc::now().to_rfc3339()
        }),
    );
    write_sentinel(&map);
}

pub fn clear_sentinel_mount(uuid: &str) {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let mut map = read_sentinel();
    if map.remove(uuid).is_some() {
        write_sentinel(&map);
    }
}

/// Write-Ahead Crash Sentinel recovery on daemon startup: detects unclean blackout leftovers
/// and guards previously-RW partitions into safe R/O until checked.
pub fn recover_from_unclean_shutdown() {
    let _g = SENTINEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let map = read_sentinel();
    if map.is_empty() {
        return;
    }
    let active = fetch_active_mounts();
    let mut dirty_uuids = Vec::new();
    for (uuid, info) in &map {
        let rw = info.get("rw").and_then(|v| v.as_bool()).unwrap_or(false);
        let bsd = info.get("bsd_name").and_then(|v| v.as_str()).unwrap_or("");
        if rw && !active.contains_key(bsd) {
            dirty_uuids.push(uuid.clone());
        }
    }
    if !dirty_uuids.is_empty() {
        log(
            "WARN",
            &format!(
                "[CRASH-SENTINEL] Unclean shutdown detected for {} RW volume(s); arming safe R/O guard until verified.",
                dirty_uuids.len()
            ),
        );
        if let Ok(mut cg) = CRASH_GUARD_UUIDS.lock() {
            for u in dirty_uuids {
                cg.insert(u.trim().to_uppercase());
            }
        }
    }
    write_sentinel(&HashMap::new());
}

/// 15-second periodic buffer flush watchdog & zombie FUSE sweeper.
pub fn flush_active_rw_and_sweep_zombies() {
    let active = fetch_active_mounts();
    let has_rw_fuse = active.values().any(|m| {
        !m.read_only
            && (m.fs_type.contains("fuse")
                || m.fs_type.contains("ntfs")
                || m.fs_type.contains("macfuse"))
    });
    if has_rw_fuse {
        unsafe {
            libc::sync();
        }
    }

    // Sweep stale/zombie FUSE mount points (returning ENXIO or EIO on stat)
    if is_root() {
        for m in active.values() {
            if !m.mount_point.starts_with("/Volumes/") {
                continue;
            }
            if m.fs_type.contains("fuse") || m.fs_type.contains("macfuse") {
                if let Err(e) = fs::metadata(&m.mount_point) {
                    if matches!(e.raw_os_error(), Some(libc::ENXIO) | Some(libc::EIO)) {
                        log(
                            "WARN",
                            &format!("[ZOMBIE-SWEEP] Force-unmounting dead FUSE mount {}", m.mount_point),
                        );
                        let _ = Command::new("/sbin/umount")
                            .args(["-f", &m.mount_point])
                            .output();
                        let _ = fs::remove_dir(&m.mount_point);
                    }
                }
            }
        }
    }
}

/// Check partition health (`ntfs-3g.probe --readwrite`, `e2fsck -n`, or superblock state).
pub fn check_health(id: &str) -> HealthResult {
    let Some(part) = find_partition(id) else {
        return HealthResult {
            healthy: false,
            clean: false,
            hibernated: false,
            dirty: false,
            requires_root: false,
            status: "not_found".to_string(),
            message: format!("Partition '{}' not found.", id),
        };
    };

    match part.filesystem.as_str() {
        "ntfs" => {
            if let Some(probe) = find_trusted_binary("ntfs-3g.probe") {
                if let Ok(o) = Command::new(&probe)
                    .args(["--readwrite", &part.device_node])
                    .output()
                {
                    let code = o.status.code().unwrap_or(1);
                    if code == 0 {
                        return HealthResult {
                            healthy: true,
                            clean: true,
                            hibernated: false,
                            dirty: false,
                            requires_root: false,
                            status: "clean".to_string(),
                            message: "NTFS volume is clean and ready for Read-Write mount.".to_string(),
                        };
                    }
                    if code == 14 {
                        return HealthResult {
                            healthy: false,
                            clean: false,
                            hibernated: true,
                            dirty: true,
                            requires_root: false,
                            status: "hibernated".to_string(),
                            message: "Windows Fast Startup / Hibernation detected (exit 14). Safe Read-Only fallback enforced to prevent data loss.".to_string(),
                        };
                    }
                    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    return HealthResult {
                        healthy: false,
                        clean: false,
                        hibernated: false,
                        dirty: true,
                        requires_root: err.to_lowercase().contains("permission"),
                        status: "dirty".to_string(),
                        message: if err.is_empty() {
                            format!("NTFS probe flagged unclean journal (exit {}).", code)
                        } else {
                            err
                        },
                    };
                }
            }
        }
        "ext4" | "ext3" | "ext2" => {
            if let Some(e2fsck) = find_trusted_binary("e2fsck") {
                if let Ok(o) = Command::new(&e2fsck)
                    .args(["-n", &part.device_node])
                    .output()
                {
                    if o.status.success() {
                        return HealthResult {
                            healthy: true,
                            clean: true,
                            hibernated: false,
                            dirty: false,
                            requires_root: false,
                            status: "clean".to_string(),
                            message: format!("{} filesystem passed e2fsck -n verification.", part.filesystem.to_uppercase()),
                        };
                    }
                    let out = format!(
                        "{} {}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    return HealthResult {
                        healthy: false,
                        clean: false,
                        hibernated: false,
                        dirty: true,
                        requires_root: out.to_lowercase().contains("permission"),
                        status: "dirty".to_string(),
                        message: out.trim().chars().take(240).collect(),
                    };
                }
            }
        }
        "ufs" => {
            let ufs = crate::ufs2::inspect_ufs2_health(&part.device_node);
            if ufs.valid_ufs2 {
                if ufs.healthy && ufs.status == "clean" {
                    clear_crash_guard_uuid(&part.gpt_uuid);
                }
                return HealthResult {
                    healthy: ufs.healthy,
                    clean: ufs.status == "clean",
                    hibernated: false,
                    dirty: !ufs.healthy,
                    requires_root: false,
                    status: ufs.status.clone(),
                    message: if ufs.healthy {
                        format!(
                            "UFS2 CLEAN (fs_ckhash OK, {}/{} CG CRC32C OK, SU+J={}). {}",
                            ufs.cgs_scanned, ufs.fs_ncg, ufs.has_suj, ufs.advice
                        )
                    } else {
                        format!(
                            "UFS2 INTEGRITY ISSUE ({}): {}",
                            ufs.reasons.join(", "),
                            ufs.advice
                        )
                    },
                };
            }
        }
        _ => {}
    }

    let clean = part.superblock_state == "clean" || part.superblock_state == "unknown";
    HealthResult {
        healthy: clean,
        clean,
        hibernated: false,
        dirty: !clean,
        requires_root: false,
        status: part.superblock_state.clone(),
        message: format!(
            "Superblock state for {} ({}): {}",
            part.bsd_name,
            part.filesystem.to_uppercase(),
            part.superblock_state
        ),
    }
}

/// Safe pre-mount repair (`ntfsfix -d` / `e2fsck -p`). Strictly blocked under Write-Blocker / Forensic / Host OS!
pub fn repair_partition(id: &str) -> Value {
    let Some(part) = find_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    let cfg = load_config();
    if part.is_host_os_drive {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!("SAFETY BLOCK: Refused repair on protected system partition {}.", part.bsd_name)
        });
    }
    if part.rule.write_blocker || cfg.global_settings.mount_profile == "forensic" {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!("0-BIT WRITE-BLOCKER ACTIVE: Repair refused on {} to preserve bit-level integrity.", part.bsd_name)
        });
    }
    if part.mounted {
        let u = unmount_partition(&part.gpt_uuid, false);
        if u["success"] != true {
            return json!({
                "success": false,
                "message": format!("Cannot repair {} while mounted and unmount failed: {}", part.bsd_name, u["message"].as_str().unwrap_or(""))
            });
        }
    }

    match part.filesystem.as_str() {
        "ntfs" => {
            let h = check_health(&part.gpt_uuid);
            if h.hibernated {
                return json!({
                    "success": false,
                    "message": "SAFETY BLOCK: Refused ntfsfix on hibernated Windows NTFS partition. Boot Windows and perform full shutdown first."
                });
            }
            let Some(ntfsfix) = find_trusted_binary("ntfsfix") else {
                return json!({ "success": false, "missing_engine": true, "message": "ntfsfix not found." });
            };
            match Command::new(&ntfsfix).args(["-d", &part.device_node]).output() {
                Ok(o) if o.status.success() => {
                    if let Ok(mut cg) = CRASH_GUARD_UUIDS.lock() {
                        cg.remove(&part.gpt_uuid);
                    }
                    json!({ "success": true, "message": format!("NTFS dirty bit cleared cleanly on {} via ntfsfix -d.", part.bsd_name) })
                }
                Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "ext4" | "ext3" | "ext2" => {
            let Some(e2fsck) = find_trusted_binary("e2fsck") else {
                return json!({ "success": false, "missing_engine": true, "message": "e2fsck not found." });
            };
            match Command::new(&e2fsck).args(["-p", &part.device_node]).output() {
                Ok(o) if matches!(o.status.code(), Some(0) | Some(1)) => {
                    if let Ok(mut cg) = CRASH_GUARD_UUIDS.lock() {
                        cg.remove(&part.gpt_uuid);
                    }
                    json!({ "success": true, "message": format!("e2fsck -p repaired {} cleanly.", part.bsd_name) })
                }
                Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        other => json!({
            "success": false,
            "message": format!("Automated repair is not supported for '{}' partitions.", other)
        }),
    }
}

/// Apply 4-Layer Multi-Boot Hygiene on freshly mounted RW foreign volumes.
fn apply_macos_hygiene(part: &PartitionInfo, mp: &str) {
    let cfg = load_config();
    if part.rule.write_blocker || cfg.global_settings.mount_profile == "forensic" {
        return; // ZERO-BIT guarantee!
    }
    let mp_path = Path::new(mp);
    let sibling_os = crate::ufs2::detect_sibling_os_root(mp);

    // Layer 1: Spotlight immunization (non-destructive mdutil always safe; root marker file skipped on sibling OS roots!)
    if cfg.global_settings.disable_spotlight_indexing && part.rule.disable_spotlight {
        if sibling_os.is_none() {
            let _ = fs::write(mp_path.join(".metadata_never_index"), b"");
        }
        let _ = Command::new("/usr/bin/mdutil").args(["-i", "off", mp]).output();
        let _ = Command::new("/usr/bin/mdutil").args(["-d", mp]).output();
    }

    if let Some(os_name) = sibling_os {
        log(
            "INFO",
            &format!(
                "[OS-ROOT-SHIELD] Skipped root-directory hygiene clutter (.metadata_never_index/.fseventsd/.VolumeIcon.icns) on sibling {} root at {}",
                os_name, mp
            ),
        );
    } else {
        // Layer 2: Anti-macOS junk (.fseventsd/no_log & AppleDouble cleanup)
        if cfg.global_settings.anti_macos_junk && part.rule.anti_macos_junk {
            let fsev = mp_path.join(".fseventsd");
            if fs::create_dir_all(&fsev).is_ok() {
                let _ = fs::write(fsev.join("no_log"), b"");
            }
        }

        // Layer 3: Custom Volume Icon (`.VolumeIcon.icns` + pure-Rust `com.apple.FinderInfo` kHasCustomIcon)
        if part.rule.custom_icon != "none" {
            let icon_raw = if part.rule.custom_icon == "auto" {
                match part.filesystem.as_str() {
                    "ntfs" => "windows",
                    "ufs" | "zfs" => "freebsd",
                    "bfs" => "haiku",
                    _ => "linux",
                }
            } else {
                part.rule.custom_icon.as_str()
            };
            let icon_name: String = icon_raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(32)
                .collect();
            if !icon_name.is_empty() {
                let candidates = [
                    Path::new("/Applications/UniMount.app/Contents/Resources/vol_icons")
                        .join(format!("{}.icns", icon_name)),
                    Path::new("/Library/Application Support/UniMount/vol_icons")
                        .join(format!("{}.icns", icon_name)),
                    Path::new("/Applications/UniMount.app/Contents/Resources/app/resources/vol_icons")
                        .join(format!("{}.icns", icon_name)),
                ];
                for src in candidates {
                    if src.is_file() {
                        let dst = mp_path.join(".VolumeIcon.icns");
                        if fs::copy(&src, &dst).is_ok() {
                            set_finder_custom_icon_flag(mp);
                        }
                        break;
                    }
                }
            }
        }
    }

    // Layer 4: Custom Symlink Pin outside /Volumes/ (NEVER deletes non-symlink regular files!)
    if !part.rule.symlink_path.trim().is_empty() {
        let expanded = expand_user_path(&part.rule.symlink_path);
        if validate_symlink_pin_path(&part.rule.symlink_path, &expanded).is_ok() {
            if let Some(parent) = expanded.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match expanded.symlink_metadata() {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let _ = fs::remove_file(&expanded);
                    let _ = symlink(mp, &expanded);
                }
                Err(_) => {
                    let _ = symlink(mp, &expanded);
                }
                Ok(_) => {
                    log(
                        "WARN",
                        &format!(
                            "[SYMLINK] Refused overwriting existing non-symlink path {}",
                            expanded.display()
                        ),
                    );
                }
            }
        }
    }
}

/// Set `kHasCustomIcon` (0x0400) in Darwin `com.apple.FinderInfo` xattr directly via `libc::setxattr`
/// so we NEVER trigger the macOS "Install Xcode Command Line Tools" dialog from `SetFile`.
fn set_finder_custom_icon_flag(mp: &str) {
    let Ok(cpath) = std::ffi::CString::new(mp) else {
        return;
    };
    let Ok(cname) = std::ffi::CString::new("com.apple.FinderInfo") else {
        return;
    };
    let mut info = [0u8; 32];
    let cur = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            info.as_mut_ptr() as *mut libc::c_void,
            info.len(),
            0,
            0,
        )
    };
    if cur < 10 {
        info = [0u8; 32];
    }
    // FinderInfo flags sit at bytes 8..10 (big-endian); kHasCustomIcon = 0x0400
    info[8] |= 0x04;
    unsafe {
        libc::setxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            info.as_ptr() as *const libc::c_void,
            info.len(),
            0,
            0,
        );
    }
}

/// Pre-unmount sanitization: `dot_clean -m`, `.DS_Store`, `com.apple.quarantine` & AppleDouble `._*` cleanup.
fn clean_macos_junk_before_unmount(part: &PartitionInfo, mp: &str) {
    let cfg = load_config();
    if part.rule.write_blocker || cfg.global_settings.mount_profile == "forensic" || !part.read_write {
        return;
    }
    if cfg.global_settings.anti_macos_junk && part.rule.anti_macos_junk {
        if cfg.global_settings.strip_appledouble {
            let _ = Command::new("/usr/sbin/dot_clean").args(["-m", mp]).output();
        }
        if cfg.global_settings.strip_quarantine_xattr {
            let _ = Command::new("/usr/bin/xattr")
                .args(["-d", "com.apple.quarantine", mp])
                .output();
        }
        let ds = Path::new(mp).join(".DS_Store");
        if ds.is_file() {
            let _ = fs::remove_file(ds);
        }
    }
}

/// Spawn FUSE binary in foreground (`-f`) inside a detached `setsid()` session with
/// `OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES` and non-blocking stderr drain (zero pipe deadlock).
fn spawn_fuse_foreground(bin: &Path, args: &[String], mp: &str) -> Result<(), String> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("OBJC_DISABLE_INITIALIZE_FORK_SAFETY", "YES")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning {}: {}", bin.display(), e))?;

    // Drain stderr asynchronously so the 64 KB pipe buffer can NEVER block the FUSE daemon!
    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    if let Some(mut se) = child.stderr.take() {
        let buf_clone = stderr_buf.clone();
        std::thread::spawn(move || {
            let mut tmp = [0u8; 4096];
            loop {
                match se.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut g) = buf_clone.lock() {
                            if g.len() < 4096 {
                                g.push_str(&String::from_utf8_lossy(&tmp[..n]));
                            }
                        }
                    }
                }
            }
        });
    }

    // Wait up to 4 seconds for mount point to appear in `/sbin/mount`
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(100));
        let mounts = fetch_active_mounts();
        if mounts.values().any(|m| m.mount_point == mp) {
            // Reap child in background thread when it eventually exits (prevents zombie)
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let err = stderr_buf
                .lock()
                .map(|g| g.trim().to_string())
                .unwrap_or_default();
            return Err(format!(
                "{} exited early ({}): {}",
                bin.display(),
                status,
                err
            ));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(format!("Timed out waiting for {} to mount at {}", bin.display(), mp))
}

/// Inspect FreeBSD UFS2 superblock + cylinder groups prior to R/W mount via `fuse-ufs`,
/// returning both the policy decision and the already-scanned `Ufs2HealthReport` (single-pass I/O).
pub fn probe_ufs2_rw_safety_detailed(
    device_node: &str,
) -> (bool, String, crate::ufs2::Ufs2HealthReport) {
    let fuse_ufs_is_ng = find_trusted_binary("fuse-ufs")
        .map(|p| crate::ufs2::detect_fuse_ufs_ng_capabilities(&p))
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

pub fn mount_partition(id: &str, requested_mode: Option<&str>) -> Value {
    let Some(part) = find_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    let cfg = load_config();
    let mut mode = requested_mode
        .unwrap_or(&part.rule.mount_mode)
        .trim()
        .to_lowercase();
    if mode != "ro" && mode != "rw" {
        mode = "rw".to_string();
    }

    // Hard safety guards
    if part.is_host_os_drive {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!(
                "SAFETY BLOCK: {} is protected ({}).",
                part.bsd_name,
                part.protection_reason.as_deref().unwrap_or("System/Bootloader Guard")
            )
        });
    }

    let write_blocked = part.rule.write_blocker || cfg.global_settings.mount_profile == "forensic";
    if write_blocked && mode == "rw" {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!(
                "0-BIT WRITE-BLOCKER ACTIVE: R/W mount rejected for {}. Use --ro or disable Write-Blocker.",
                part.bsd_name
            )
        });
    }

    let crash_guarded = is_crash_guarded_uuid(&part.gpt_uuid);
    if crash_guarded && mode == "rw" && cfg.global_settings.safe_ro_fallback_on_dirty {
        log(
            "WARN",
            &format!("[CRASH-GUARD] Forcing R/O fallback on {} due to prior unclean shutdown.", part.bsd_name),
        );
        mode = "ro".to_string();
    }

    // Escape Apple LIFS Read-Only Trap if mounting NTFS R/W
    if part.apple_ro_trap && mode == "rw" {
        log(
            "INFO",
            &format!("[APPLE-RO-TRAP] Unmounting Apple LIFS read-only mount on {} before R/W mount.", part.bsd_name),
        );
        let _ = Command::new("/usr/sbin/diskutil")
            .args(["unmount", "force", &part.device_node])
            .output();
    } else if part.mounted {
        return json!({
            "success": true,
            "mount_point": part.mount_point,
            "message": format!("{} is already mounted at {}.", part.bsd_name, part.mount_point)
        });
    }

    let mut mp = part.target_mount_point.clone();
    if let Err(e) = fs::create_dir_all(&mp) {
        return json!({
            "success": false,
            "message": format!("Failed creating mount point {} (requires root): {}", mp, e)
        });
    }

    let volname = sanitize_mount_option_value(&part.resolved_name);
    let mut final_ro = mode == "ro" || write_blocked;
    let mut driver_used = String::from("native");

    match part.filesystem.as_str() {
        "ntfs" => {
            if !any_fuse_ready() {
                let _ = fs::remove_dir(&mp);
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": "No FUSE backend ready (install FUSE-T or macFUSE, or use macOS 15.4+ FSKit)."
                });
            }
            if !final_ro {
                let health = check_health(&part.gpt_uuid);
                if health.hibernated && cfg.global_settings.safe_ro_fallback_on_dirty {
                    log(
                        "WARN",
                        &format!("[FAST-STARTUP] Windows hibernation detected on {} -> forcing Safe R/O.", part.bsd_name),
                    );
                    final_ro = true;
                }
            }
            let Some(ntfs3g) = find_trusted_binary("ntfs-3g") else {
                let _ = fs::remove_dir(&mp);
                return json!({ "success": false, "missing_engine": true, "message": "ntfs-3g binary not found." });
            };
            let mut opts = format!(
                "local,allow_other,auto_xattr,defer_permissions,negative_vncache,windows_names,volname={},fsname=ntfs://{}",
                volname, part.bsd_name
            );
            if final_ro {
                opts.push_str(",ro,norecover,noatime");
            } else {
                opts.push_str(",recover");
            }
            let out = Command::new(&ntfs3g)
                .args([&part.device_node, &mp, "-o", &opts])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    driver_used = if fuse_t_installed() && !macfuse_loaded() {
                        "fuse-t".to_string()
                    } else {
                        "ntfs-3g".to_string()
                    };
                }
                Ok(o) => {
                    let _ = fs::remove_dir(&mp);
                    return json!({
                        "success": false,
                        "message": format!("ntfs-3g failed: {}", String::from_utf8_lossy(&o.stderr).trim())
                    });
                }
                Err(e) => {
                    let _ = fs::remove_dir(&mp);
                    return json!({ "success": false, "message": e.to_string() });
                }
            }
        }
        "ext4" | "ext3" | "ext2" => {
            if !any_fuse_ready() {
                let _ = fs::remove_dir(&mp);
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": "No FUSE backend ready (install FUSE-T or macFUSE)."
                });
            }
            // Optional pre-mount journal replay (never under write-blocker!)
            if !final_ro && part.rule.run_fsck_premount {
                if let Some(e2fsck) = find_trusted_binary("e2fsck") {
                    let _ = Command::new(&e2fsck)
                        .args(["-p", "-E", "journal_only", &part.device_node])
                        .output();
                }
            }
            let (duid, dgid, _, _) = resolve_desktop_user();
            let uid = if part.rule.linux_uid > 0 { part.rule.linux_uid } else { duid };
            let gid = if part.rule.linux_gid > 0 { part.rule.linux_gid } else { dgid };

            if let Some(fuse2fs) = find_trusted_binary("fuse2fs").or_else(|| find_trusted_binary("fuse-ext2")) {
                let mut opts = format!(
                    "local,allow_other,volname={},uid={},gid={}",
                    volname, uid, gid
                );
                if final_ro {
                    opts.push_str(",ro,norecovery");
                }
                let args = vec![
                    "-f".to_string(),
                    "-o".to_string(),
                    opts,
                    part.device_node.clone(),
                    mp.clone(),
                ];
                if let Err(e) = spawn_fuse_foreground(&fuse2fs, &args, &mp) {
                    let _ = fs::remove_dir(&mp);
                    return json!({ "success": false, "message": e });
                }
                driver_used = "fuse2fs".to_string();
            } else if let Some(ext4fuse) = find_trusted_binary("ext4fuse") {
                final_ro = true;
                let opts = format!("allow_other,volname={}", volname);
                match Command::new(&ext4fuse)
                    .args([&part.device_node, &mp, "-o", &opts])
                    .output()
                {
                    Ok(o) if o.status.success() => driver_used = "ext4fuse".to_string(),
                    Ok(o) => {
                        let _ = fs::remove_dir(&mp);
                        return json!({
                            "success": false,
                            "message": format!("ext4fuse failed: {}", String::from_utf8_lossy(&o.stderr).trim())
                        });
                    }
                    Err(e) => {
                        let _ = fs::remove_dir(&mp);
                        return json!({ "success": false, "message": e.to_string() });
                    }
                }
            } else {
                let _ = fs::remove_dir(&mp);
                return json!({ "success": false, "missing_engine": true, "message": "fuse2fs / ext4fuse not found." });
            }
        }
        "ufs" => {
            let mut mounted_via_freebsd_bridge = false;
            if !final_ro {
                let (safe_rw, reason, ufs_rep) = probe_ufs2_rw_safety_detailed(&part.device_node);
                if !safe_rw {
                    // Tier 2 Auto-Routing (single-pass): clean FS_SUJ volume -> Micro-FreeBSD Bridge if installed
                    if ufs_rep.healthy
                        && ufs_rep.has_suj
                        && crate::freebsd_bridge::probe_freebsd_bridge().ready
                    {
                        let res = crate::freebsd_bridge::mount_ufs2_via_freebsd_bridge(
                            &part.device_node,
                            &mp,
                            false,
                        );
                        if res["success"] == true {
                            driver_used = "freebsd-bridge".to_string();
                            mounted_via_freebsd_bridge = true;
                        }
                    }
                    if !mounted_via_freebsd_bridge {
                        if cfg.global_settings.safe_ro_fallback_on_dirty {
                            log("WARN", &format!("[UFS2-GUARD] {} -> {}", part.bsd_name, reason));
                            final_ro = true;
                        } else {
                            let _ = fs::remove_dir(&mp);
                            return json!({
                                "success": false,
                                "dirty": true,
                                "message": reason
                            });
                        }
                    }
                }
            }
            if mounted_via_freebsd_bridge {
                // Already mounted R/W natively via Tier 2 Micro-FreeBSD Bridge
            } else if let Some(fuse_ufs) = find_trusted_binary("fuse-ufs") {
                if any_fuse_ready() {
                    let mut opts = format!(
                        "local,allow_other,noappledouble,noapplexattr,volname={}",
                        volname
                    );
                    if final_ro {
                        opts.push_str(",ro");
                    }
                    match Command::new(&fuse_ufs)
                        .args([&part.device_node, &mp, "-o", &opts])
                        .output()
                    {
                        Ok(o) if o.status.success() => driver_used = "fuse-ufs".to_string(),
                        _ => {
                            let _ = fs::remove_dir(&mp);
                            return json!({ "success": false, "message": "fuse-ufs failed to mount UFS partition." });
                        }
                    }
                } else {
                    let _ = fs::remove_dir(&mp);
                    return json!({ "success": false, "missing_engine": true, "message": "FUSE backend not loaded for fuse-ufs." });
                }
            } else {
                let _ = fs::remove_dir(&mp);
                let out = Command::new("/usr/sbin/diskutil")
                    .args(["mount", "readOnly", &part.device_node])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        final_ro = true;
                        driver_used = "native".to_string();
                    }
                    _ => return json!({ "success": false, "missing_engine": true, "message": "fuse-ufs not found and native UFS mount failed." }),
                }
            }
        }
        "zfs" => {
            let Some(zpool) = find_trusted_binary("zpool") else {
                let _ = fs::remove_dir(&mp);
                return json!({ "success": false, "missing_engine": true, "message": "OpenZFS (zpool) not installed." });
            };
            let pool_target = if !part.fs_label.trim().is_empty() {
                part.fs_label.trim().to_string()
            } else {
                "-a".to_string()
            };
            let mut args = vec!["import", "-f", "-R", &mp];
            if final_ro {
                args.extend(["-o", "readonly=on"]);
            }
            args.push(&pool_target);
            match Command::new(&zpool).args(&args).output() {
                Ok(o) if o.status.success() => driver_used = "zfs".to_string(),
                Ok(o) => {
                    let _ = fs::remove_dir(&mp);
                    return json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() });
                }
                Err(e) => {
                    let _ = fs::remove_dir(&mp);
                    return json!({ "success": false, "message": e.to_string() });
                }
            }
        }
        "btrfs" | "xfs" | "f2fs" | "bfs" => {
            let res = mount_via_vm_or_lkl(&part.device_node, &part.filesystem, &mp, final_ro);
            if res["success"] != true {
                let _ = fs::remove_dir(&mp);
                return res;
            }
            driver_used = res["driver"].as_str().unwrap_or("virtiofs").to_string();
        }
        _ => {
            // Native macOS (exFAT, FAT32, HFS+): mount explicitly or discover actual mount point
            let mut args = vec!["mount"];
            if final_ro {
                args.push("readOnly");
            }
            args.extend(["-mountPoint", &mp, &part.device_node]);
            let first = Command::new("/usr/sbin/diskutil").args(&args).output();
            let mounted_native = match first {
                Ok(o) if o.status.success() => true,
                _ => {
                    let _ = fs::remove_dir(&mp);
                    let mut fallback = vec!["mount"];
                    if final_ro {
                        fallback.push("readOnly");
                    }
                    fallback.push(&part.device_node);
                    match Command::new("/usr/sbin/diskutil").args(&fallback).output() {
                        Ok(o) if o.status.success() => true,
                        Ok(o) => {
                            return json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() });
                        }
                        Err(e) => return json!({ "success": false, "message": e.to_string() }),
                    }
                }
            };
            if mounted_native {
                driver_used = "native".to_string();
                if let Some(am) = fetch_active_mounts().get(&part.bsd_name) {
                    mp = am.mount_point.clone();
                }
            }
        }
    }

    if !final_ro {
        apply_macos_hygiene(&part, &mp);
    }
    record_sentinel_mount(&part.gpt_uuid, &part.bsd_name, &mp, !final_ro);
    invalidate_partition_cache();

    log(
        "INFO",
        &format!(
            "[MOUNT] {} ({}) mounted {} via {} at {}",
            part.bsd_name,
            part.filesystem.to_uppercase(),
            if final_ro { "R/O" } else { "R/W" },
            driver_used,
            mp
        ),
    );

    json!({
        "success": true,
        "bsd_name": part.bsd_name,
        "mount_point": mp,
        "mode": if final_ro { "ro" } else { "rw" },
        "driver": driver_used,
        "message": format!(
            "Mounted {} ({}) at {} [{}].",
            part.resolved_name,
            part.filesystem.to_uppercase(),
            mp,
            if final_ro { "Read-Only" } else { "Read-Write" }
        )
    })
}

pub fn unmount_partition(id: &str, force: bool) -> Value {
    let Some(part) = find_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("SAFETY BLOCK: Refused unmounting protected system volume {}.", part.bsd_name)
        });
    }
    if !part.mounted {
        clear_sentinel_mount(&part.gpt_uuid);
        return json!({ "success": true, "message": format!("{} is already unmounted.", part.bsd_name) });
    }

    // Check locks via instant native Darwin libproc (<5ms) when not forcing
    if !force {
        let locks = find_locks(&part.mount_point);
        if !locks.is_empty() {
            return json!({
                "success": false,
                "locked": true,
                "locks": locks,
                "locked_by": locks,
                "message": format!(
                    "Volume {} is locked by {} process(es). Use kill-eject or --force.",
                    part.resolved_name,
                    locks.len()
                )
            });
        }
    }

    clean_macos_junk_before_unmount(&part, &part.mount_point);
    unsafe {
        libc::sync();
    }

    let ok = if part.filesystem == "zfs" {
        let pool_target = if !part.fs_label.trim().is_empty() {
            part.fs_label.trim().to_string()
        } else {
            "-a".to_string()
        };
        find_trusted_binary("zpool")
            .and_then(|z| Command::new(z).args(["export", &pool_target]).output().ok())
            .map(|o| o.status.success())
            .unwrap_or(false)
    } else {
        let mut args = vec!["unmount"];
        if force {
            args.push("force");
        }
        args.push(&part.mount_point);
        let d_ok = Command::new("/usr/sbin/diskutil")
            .args(&args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if d_ok {
            true
        } else {
            let mut uargs = Vec::new();
            if force {
                uargs.push("-f");
            }
            uargs.push(&part.mount_point);
            Command::new("/sbin/umount")
                .args(&uargs)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
    };

    if !ok {
        return json!({
            "success": false,
            "message": format!("Failed unmounting {} at {}.", part.bsd_name, part.mount_point)
        });
    }

    // Clean up symlink pin & empty mount point
    if !part.rule.symlink_path.trim().is_empty() {
        let exp = expand_user_path(&part.rule.symlink_path);
        if exp
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&exp);
        }
    }
    let _ = fs::remove_dir(&part.mount_point);
    crate::freebsd_bridge::stop_freebsd_bridge_for_mount(&part.mount_point);
    clear_sentinel_mount(&part.gpt_uuid);
    invalidate_partition_cache();

    // Post-Unmount Integrity Sentinel for FreeBSD UFS2 partitions
    if part.filesystem == "ufs" {
        let sentinel = crate::ufs2::verify_ufs2_post_unmount(&part.device_node);
        if sentinel.checked && !sentinel.clean {
            record_crash_guard_uuid(&part.gpt_uuid);
            log(
                "ERROR",
                &format!("[UFS2-SENTINEL] {} -> {} (flagged in Crash-Recovery Guard)", part.bsd_name, sentinel.message),
            );
            return json!({
                "success": true,
                "bsd_name": part.bsd_name,
                "crash_guarded": true,
                "ufs2_integrity_warning": true,
                "ufs2_health": sentinel.report,
                "message": format!("Unmounted {}, but {}", part.resolved_name, sentinel.message)
            });
        } else if sentinel.checked {
            log(
                "INFO",
                &format!("[UFS2-SENTINEL] {} -> {}", part.bsd_name, sentinel.message),
            );
        }
    }

    log(
        "INFO",
        &format!("[UNMOUNT] Safely unmounted {} from {}", part.bsd_name, part.mount_point),
    );
    json!({
        "success": true,
        "bsd_name": part.bsd_name,
        "message": format!("Safely unmounted {}.", part.resolved_name)
    })
}

pub fn kill_locks_and_eject(id: &str) -> Value {
    let Some(part) = find_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if !part.mounted {
        return json!({ "success": true, "message": format!("{} is already unmounted.", part.bsd_name) });
    }
    let locks = find_locks(&part.mount_point);
    let killed = terminate_lock_holders(&locks);
    let mut res = unmount_partition(&part.gpt_uuid, true);
    res["killed_pids"] = json!(killed);
    res
}

pub fn mount_all_enabled() -> Value {
    let parts = list_partitions(true);
    let mut mounted = Vec::new();
    let mut errors = Vec::new();
    for p in parts {
        if p.is_host_os_drive || p.rule.ignored || !p.rule.enabled || !p.rule.auto_mount_boot || p.mounted {
            continue;
        }
        let r = mount_partition(&p.gpt_uuid, None);
        if r["success"] == true {
            mounted.push(p.bsd_name);
        } else {
            errors.push(format!("{}: {}", p.bsd_name, r["message"].as_str().unwrap_or("error")));
        }
    }
    json!({
        "success": errors.is_empty(),
        "mounted": mounted,
        "errors": errors,
        "message": format!("Mounted {} partition(s), {} error(s).", mounted.len(), errors.len())
    })
}

pub fn unmount_all_managed(shutdown: bool) -> Value {
    unsafe {
        libc::sync();
    }
    let parts = list_partitions(true);
    let mut unmounted = Vec::new();
    let mut errors = Vec::new();
    for p in parts {
        if !p.mounted || p.is_host_os_drive {
            continue;
        }
        // Only unmount foreign/managed partitions in /Volumes/
        if !p.mount_point.starts_with("/Volumes/") {
            continue;
        }
        let r = unmount_partition(&p.gpt_uuid, shutdown);
        if r["success"] == true {
            unmounted.push(p.bsd_name);
        } else {
            errors.push(format!("{}: {}", p.bsd_name, r["message"].as_str().unwrap_or("error")));
        }
    }
    // Also cleanly detach tracked mounted disk images/archives on shutdown/unmount-all
    for img in crate::images::list_mounted_images() {
        let ir = crate::images::unmount_image(&img.id, "discard");
        if ir["success"] == true {
            unmounted.push(img.file_name);
        } else if !shutdown {
            errors.push(format!("{}: {}", img.file_name, ir["message"].as_str().unwrap_or("error")));
        }
    }
    unsafe {
        libc::sync();
    }
    json!({
        "success": errors.is_empty(),
        "unmounted": unmounted,
        "errors": errors,
        "message": format!("Safely unmounted {} volume(s).", unmounted.len())
    })
}

pub fn toggle_write_blocker(id: &str, enabled: bool) -> Value {
    let Some(part) = find_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    let uuid = part.gpt_uuid.clone();
    let fs_name = part.filesystem.clone();
    if let Err(e) = update_config(|cfg| {
        let entry = cfg
            .partition_rules
            .entry(uuid.clone())
            .or_insert_with(|| crate::models::PartitionRule::default_for(&uuid, &fs_name));
        entry.write_blocker = enabled;
        if enabled {
            entry.mount_mode = "ro".to_string();
        }
    }) {
        return json!({ "success": false, "message": e });
    }

    // If enabling write-blocker while currently mounted R/W, immediately remount strict R/O!
    if enabled && part.mounted && part.read_write {
        let ures = unmount_partition(&uuid, false);
        if ures["success"] != true {
            return json!({
                "success": false,
                "gpt_uuid": uuid,
                "write_blocker": true,
                "locked": ures["locked"],
                "locks": ures["locks"],
                "locked_by": ures["locked_by"],
                "message": format!(
                    "Write-Blocker saved in config, but volume {} is still mounted R/W because unmount failed: {}",
                    part.resolved_name,
                    ures["message"].as_str().unwrap_or("busy")
                )
            });
        }
        let mres = mount_partition(&uuid, Some("ro"));
        if mres["success"] != true {
            return json!({
                "success": false,
                "gpt_uuid": uuid,
                "write_blocker": true,
                "message": format!(
                    "Write-Blocker enabled and unmounted R/W volume, but strict R/O remount failed: {}",
                    mres["message"].as_str().unwrap_or("error")
                )
            });
        }
    }
    invalidate_partition_cache();
    log(
        "INFO",
        &format!(
            "[WRITE-BLOCKER] {} on {} ({})",
            if enabled { "ENABLED" } else { "DISABLED" },
            part.bsd_name,
            uuid
        ),
    );
    json!({
        "success": true,
        "gpt_uuid": uuid,
        "write_blocker": enabled,
        "message": if enabled {
            format!("0-Bit Forensic Write-Blocker ENABLED for {}.", part.resolved_name)
        } else {
            format!("0-Bit Forensic Write-Blocker DISABLED for {}.", part.resolved_name)
        }
    })
}

pub fn set_symlink_pin(id: &str, raw_path: &str) -> Value {
    let Some(part) = find_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    let expanded = expand_user_path(raw_path);
    if let Err(e) = validate_symlink_pin_path(raw_path, &expanded) {
        return json!({ "success": false, "message": e });
    }
    let uuid = part.gpt_uuid.clone();
    let fs_name = part.filesystem.clone();
    let old_pin = part.rule.symlink_path.clone();

    if let Err(e) = update_config(|cfg| {
        let entry = cfg
            .partition_rules
            .entry(uuid.clone())
            .or_insert_with(|| crate::models::PartitionRule::default_for(&uuid, &fs_name));
        entry.symlink_path = raw_path.trim().to_string();
    }) {
        return json!({ "success": false, "message": e });
    }

    if !old_pin.is_empty() {
        let old_exp = expand_user_path(&old_pin);
        if old_exp
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&old_exp);
        }
    }

    if !raw_path.trim().is_empty() && part.mounted {
        if let Some(parent) = expanded.parent() {
            let _ = fs::create_dir_all(parent);
        }
        match expanded.symlink_metadata() {
            Ok(meta) if meta.file_type().is_symlink() => {
                let _ = fs::remove_file(&expanded);
                let _ = symlink(&part.mount_point, &expanded);
            }
            Err(_) => {
                let _ = symlink(&part.mount_point, &expanded);
            }
            Ok(_) => {
                return json!({
                    "success": false,
                    "message": format!("Refused overwriting existing non-symlink file at {}.", expanded.display())
                });
            }
        }
    }
    invalidate_partition_cache();
    json!({
        "success": true,
        "symlink_path": raw_path.trim(),
        "message": if raw_path.trim().is_empty() {
            "Symlink pin removed.".to_string()
        } else {
            format!("Symlink pin set to {}.", expanded.display())
        }
    })
}

