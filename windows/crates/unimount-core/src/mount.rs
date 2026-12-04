//! Multi-Engine Mount / Unmount Dispatcher & Windows Multi-Boot Hygiene Guard
//!
//! Strict Non-WSL Architecture:
//! - Native Windows: NTFS, exFAT, FAT32, ReFS (Drive Letter & Folder Mount)
//! - WinFsp + Ext2Fsd: EXT2/3/4
//! - WinBtrfs: Native Btrfs R/W
//! - OpenZFS on Windows: Native ZFS pools
//! - WinFsp fuse-ufs: FreeBSD UFS2
//! - QEMU WHPX Micro-Linux Bridge: XFS, F2FS, Haiku BFS, fallback EXT4/UFS/Btrfs
//! - Hygiene: Anti-Windows-Junk, Registry DriveIcons (0 files written to foreign OS),
//!   NTFS Directory Junction Symlink Pin, Safe Pre-Shutdown Unmount All.

use crate::config::{atomic_write, load_config, save_config};
use crate::doctor::inspect_locking_processes;
use crate::engines::{detect_engines, project_root};
use crate::logging::{log, system_data_dir};
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::pick_available_drive_letter;
use crate::win32_disk::{
    find_partition, invalidate_status_cache, scan_partitions, set_partition_readonly_attr,
    used_drive_letters,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WinFspMountRecord {
    gpt_uuid: String,
    bsd_name: String,
    drive_letter: String,
    pid: u32,
    engine: String,
}

fn winfsp_mounts_file() -> PathBuf {
    system_data_dir().join("winfsp_mounts.json")
}

fn load_winfsp_mounts() -> Vec<WinFspMountRecord> {
    fs::read_to_string(winfsp_mounts_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_winfsp_mounts(list: &[WinFspMountRecord]) {
    if let Ok(json) = serde_json::to_string_pretty(list) {
        let _ = atomic_write(&winfsp_mounts_file(), &json);
    }
}

fn register_winfsp_mount(part: &PartitionInfo, drive_letter: &str, pid: u32, engine: &str) {
    let mut list = load_winfsp_mounts();
    list.retain(|m| !m.gpt_uuid.eq_ignore_ascii_case(&part.gpt_uuid));
    list.push(WinFspMountRecord {
        gpt_uuid: part.gpt_uuid.clone(),
        bsd_name: part.bsd_name.clone(),
        drive_letter: drive_letter.to_string(),
        pid,
        engine: engine.to_string(),
    });
    save_winfsp_mounts(&list);
}

fn unmount_tracked_whpx(mount_point: &str) -> bool {
    let bridge = project_root().join("scripts").join("whpx-linux-bridge.ps1");
    let tracking = system_data_dir().join("whpx_mounts.json");
    if !bridge.exists() || !tracking.exists() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&tracking) else {
        return false;
    };
    let clean_mp = mount_point.trim().trim_end_matches('\\').to_uppercase();
    if clean_mp.is_empty() || !raw.to_uppercase().contains(&clean_mp) {
        return false;
    }
    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &bridge.to_string_lossy(),
            "-Action",
            "unmount",
            "-MountPoint",
            mount_point,
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn unmount_all_whpx_bridges() {
    let bridge = project_root().join("scripts").join("whpx-linux-bridge.ps1");
    let tracking = system_data_dir().join("whpx_mounts.json");
    if bridge.exists() && tracking.exists() {
        let _ = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &bridge.to_string_lossy(),
                "-Action",
                "unmount-all",
            ])
            .output();
    }
}

fn unmount_tracked_winfsp(part: &PartitionInfo) -> bool {
    let mut list = load_winfsp_mounts();
    let Some(pos) = list.iter().position(|m| {
        m.gpt_uuid.eq_ignore_ascii_case(&part.gpt_uuid)
            || m.bsd_name.eq_ignore_ascii_case(&part.bsd_name)
    }) else {
        return false;
    };
    let rec = list.remove(pos);
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill.exe")
            .args(["/PID", &rec.pid.to_string(), "/T", "/F"])
            .output();
    }
    save_winfsp_mounts(&list);
    log(
        "INFO",
        &format!(
            "[WINFSP] Unmounted {} ({} PID {}) cleanly.",
            rec.drive_letter, rec.engine, rec.pid
        ),
    );
    true
}

fn assign_native_drive_letter(part: &PartitionInfo, letter: char) -> Result<(), String> {
    if !letter.is_ascii_alphabetic() {
        return Err(format!("Drive letter tidak valid: '{}'", letter));
    }
    let letter = letter.to_ascii_uppercase();
    let target_mp = format!("{}:\\", letter);
    // Fast native Win32 SetVolumeMountPointW when Volume GUID is known
    #[cfg(windows)]
    if !part.volume_guid_path.is_empty() {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::SetVolumeMountPointW;

        let mut mp_w: Vec<u16> = OsStr::new(&target_mp).encode_wide().collect();
        mp_w.push(0);
        let mut vg_w: Vec<u16> = OsStr::new(&part.volume_guid_path).encode_wide().collect();
        vg_w.push(0);
        if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vg_w.as_ptr()) } != 0 {
            return Ok(());
        }
    }

    // If the physical disk is currently Offline in Windows, bring it Online first on explicit user mount
    if crate::win32_disk::is_disk_offline(part.disk_number) {
        log(
            "INFO",
            &format!(
                "[MOUNT] PhysicalDrive{} sedang Offline — mengaktifkan Online sebelum mount {}...",
                part.disk_number, target_mp
            ),
        );
        let online_ps = format!(
            "Set-Disk -Number {} -IsOffline $false -ErrorAction Stop",
            part.disk_number
        );
        let online_out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &online_ps])
            .output()
            .map_err(|e| e.to_string())?;
        if !online_out.status.success() {
            return Err(format!(
                "Disk {} sedang Offline dan gagal di-online-kan: {}",
                part.disk_number,
                String::from_utf8_lossy(&online_out.stderr).trim()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(600));
    }

    let ps = format!(
        "Add-PartitionAccessPath -DiskNumber {} -PartitionNumber {} -AccessPath '{}' -ErrorAction Stop",
        part.disk_number, part.partition_number, target_mp
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
}

pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix(r"~\")) {
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| r"C:\Users\Public".to_string());
        return PathBuf::from(home).join(rest);
    }
    if trimmed == "~" {
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| r"C:\Users\Public".to_string());
        return PathBuf::from(home);
    }
    PathBuf::from(trimmed)
}

/// Apply Windows-side Multi-Boot Hygiene:
/// 1. Disable Windows Search indexing marker (`.metadata_never_index`) if writable & not write-blocked
/// 2. Apply Custom OS Drive Icon via Windows Registry `DriveIcons` (zero junk written onto foreign OS!)
/// 3. Create NTFS Directory Junction / Symlink Pin (e.g., `C:\Users\<user>\mnt\kali -> X:\`)
pub fn apply_windows_hygiene(mount_point: &str, rule: &PartitionRule, filesystem: &str) {
    if mount_point.trim().is_empty() {
        return;
    }

    // 1. Custom OS Drive Icon in Windows Explorer via Registry (0 bytes touched on target partition!)
    if let Some(letter) = mount_point.chars().next().filter(|c| c.is_ascii_alphabetic()) {
        if mount_point.len() >= 2 && mount_point.as_bytes()[1] == b':' {
            apply_explorer_drive_icon(letter, rule, filesystem, mount_point);
        }
    }

    // 2. Custom Symlink / Directory Junction Pin
    let sym = rule.symlink_path.trim();
    if !sym.is_empty() {
        let expanded = expand_user_path(sym);
        if let Some(parent) = expanded.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if expanded.exists() {
            let _ = remove_junction_or_symlink(&expanded);
        }
        let _ = create_directory_junction(&expanded, Path::new(mount_point));
    }

    // 3. Respect Forensic 0-Bit Write-Blocker & Global Forensic Profile — NEVER write to partition when locked!
    let forensic_profile = load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    if rule.write_blocker || forensic_profile {
        return;
    }

    // 4. Optional Anti-Junk / Search Indexing Hygiene
    if rule.anti_macos_junk || rule.disable_spotlight {
        let mp = Path::new(mount_point);
        if mp.exists() {
            let marker = mp.join(".metadata_never_index");
            if !marker.exists() {
                let _ = fs::write(&marker, b"");
            }
        }
    }
}

fn apply_explorer_drive_icon(letter: char, rule: &PartitionRule, filesystem: &str, mount_point: &str) {
    let mut choice = rule.custom_icon.trim().to_lowercase();
    if choice.is_empty() {
        choice = "auto".to_string();
    }
    if choice == "none" {
        let _ = remove_explorer_drive_icon(letter);
        return;
    }
    if choice == "auto" {
        let fs_l = filesystem.to_lowercase();
        let mp_l = mount_point.to_lowercase();
        choice = if mp_l.contains("haiku") || fs_l == "bfs" {
            "haiku"
        } else if fs_l == "ntfs" {
            "windows"
        } else if fs_l.starts_with("ext") || fs_l == "btrfs" || fs_l == "xfs" || fs_l == "f2fs" {
            "linux"
        } else if fs_l == "ufs" || fs_l == "zfs" {
            "freebsd"
        } else if fs_l == "apfs" || fs_l == "hfs+" {
            "macos"
        } else {
            ""
        }
        .to_string();
    }
    // Strict icon allowlist prevents path traversal via `rule.custom_icon`
    if !matches!(choice.as_str(), "windows" | "linux" | "freebsd" | "haiku" | "macos") {
        return;
    }

    let icon_path = project_root()
        .join("icons")
        .join("vol_icons")
        .join(format!("{}.ico", choice));
    if !icon_path.exists() {
        return;
    }

    #[cfg(windows)]
    {
        let reg_key = format!(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{}\DefaultIcon",
            letter.to_ascii_uppercase()
        );
        let _ = Command::new("reg.exe")
            .args([
                "add",
                &reg_key,
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                &icon_path.to_string_lossy(),
                "/f",
            ])
            .output();
    }
}

fn remove_explorer_drive_icon(letter: char) -> Result<(), String> {
    #[cfg(windows)]
    {
        let reg_key = format!(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{}",
            letter.to_ascii_uppercase()
        );
        let _ = Command::new("reg.exe")
            .args(["delete", &reg_key, "/f"])
            .output();
    }
    let _ = letter;
    Ok(())
}

/// Pre-unmount cleanup of Windows Explorer junk (`Thumbs.db`, `desktop.ini`) on foreign drives
pub fn clean_windows_junk(mount_point: &str) {
    let root = Path::new(mount_point);
    if !root.exists() {
        return;
    }
    for junk in ["Thumbs.db", "desktop.ini"] {
        let p = root.join(junk);
        if p.is_file() {
            let _ = fs::remove_file(p);
        }
    }
    // Immediate 1-level child sweep
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_file(p.join("Thumbs.db"));
            }
        }
    }
}

pub fn create_directory_junction(link_path: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Native Win32 CreateSymbolicLinkW (zero cmd.exe shell invocation, prevents metacharacter injection)
        std::os::windows::fs::symlink_dir(target, link_path).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link_path).map_err(|e| e.to_string())
    }
}

pub fn remove_junction_or_symlink(link_path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Native Win32 RemoveDirectoryW / DeleteFileW removes symlink/junction without touching target contents
        fs::remove_dir(link_path)
            .or_else(|_| fs::remove_file(link_path))
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(link_path).map_err(|e| e.to_string())
    }
}

/// Flush volume filesystem buffers before unmount (`FlushFileBuffers`)
pub fn flush_volume(mount_point: &str) {
    #[cfg(windows)]
    {
        if let Some(letter) = mount_point.chars().next().filter(|c| c.is_ascii_alphabetic()) {
            let vol_path = format!(r"\\.\{}:", letter.to_ascii_uppercase());
            if let Ok(f) = fs::OpenOptions::new().read(true).write(true).open(&vol_path) {
                let _ = f.sync_all();
            }
        }
    }
    let _ = mount_point;
}

pub fn mount_partition(identifier: &str, requested_mode: Option<&str>) -> Value {
    let Some(part) = find_partition(identifier, true) else {
        return json!({
            "success": false,
            "message": format!("Partisi '{}' tidak ditemukan.", identifier)
        });
    };

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("DILINDUNGI: Partisi sistem aktif Windows ({}) tidak dapat diubah mode mount / di-remount demi stabilitas OS.", part.mount_point)
        });
    }

    let cfg = load_config();
    let forensic_profile = cfg.global_settings.mount_profile.eq_ignore_ascii_case("forensic");
    let write_blocker = part.rule.write_blocker || forensic_profile;

    if write_blocker && requested_mode.map(|m| m.eq_ignore_ascii_case("rw")).unwrap_or(false) {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": if forensic_profile {
                format!("DITOLAK (Forensic Profile Aktif): Partisi {} dipaksa Strict Read-Only.", part.bsd_name)
            } else {
                format!("DITOLAK (Write-Blocker Aktif): Partisi {} dikunci Strict Read-Only (0-bit write).", part.bsd_name)
            }
        });
    }

    let mode = if write_blocker {
        "ro".to_string()
    } else {
        requested_mode
            .unwrap_or(&part.rule.mount_mode)
            .to_lowercase()
    };

    let used = used_drive_letters();
    let target_mp = if !part.mount_point.is_empty() {
        part.mount_point.clone()
    } else {
        pick_available_drive_letter(&used, part.rule.drive_letter.as_deref())
    };
    let letter = target_mp.chars().next().unwrap_or('Z').to_ascii_uppercase();

    let engines = detect_engines(false);
    log(
        "INFO",
        &format!(
            "Memulai mount {} ({}) -> {} [Mode: {}, Sumber Nama: {}]",
            part.bsd_name,
            part.filesystem.to_uppercase(),
            target_mp,
            mode.to_uppercase(),
            part.naming_source
        ),
    );

    match part.filesystem.as_str() {
        // 1. Native Windows Filesystems (NTFS, exFAT, FAT32, ReFS) + WinBtrfs (if driver installed)
        "ntfs" | "exfat" | "fat32" | "fat16" | "refs" | "btrfs" => {
            if part.filesystem == "btrfs"
                && !engines
                    .pointer("/btrfs_engine/installed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            {
                return mount_via_whpx_bridge(&part, &target_mp, &mode);
            }

            // Apply Read-Only kernel attribute before mounting when RO / Write-Blocker
            let _ = set_partition_readonly_attr(&part, mode != "rw");

            if !part.mounted {
                if let Err(err) = assign_native_drive_letter(&part, letter) {
                    log("ERROR", &format!("Gagal mount {} -> {}: {}", part.bsd_name, target_mp, err));
                    return json!({
                        "success": false,
                        "message": format!("Gagal mount {} ke {}: {}", part.bsd_name, target_mp, err)
                    });
                }
            }

            apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
            invalidate_status_cache();
            log(
                "INFO",
                &format!(
                    "SUKSES mount {} {} ({}) di {}",
                    part.filesystem.to_uppercase(),
                    part.bsd_name,
                    mode.to_uppercase(),
                    target_mp
                ),
            );
            json!({
                "success": true,
                "mount_point": target_mp,
                "mode": mode,
                "message": format!("Berhasil mount {} {} ({}) di {}", part.filesystem.to_uppercase(), part.resolved_name, mode.to_uppercase(), target_mp)
            })
        }

        // 2. EXT2 / EXT3 / EXT4 (Strict Non-WSL: Ext2Fsd kernel driver -> WinFsp fuse2fs -> WHPX Bridge)
        "ext4" | "ext3" | "ext2" => {
            let ext2fsd = engines
                .pointer("/ext4_engine/ext2fsd_driver")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let fuse2fs = engines
                .pointer("/ext4_engine/fuse2fs_binary")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let winfsp = engines
                .pointer("/winfsp/installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if ext2fsd {
                let _ = set_partition_readonly_attr(&part, mode != "rw");
                let ps = format!(
                    "Set-Partition -DiskNumber {} -PartitionNumber {} -NewDriveLetter '{}' -ErrorAction Stop",
                    part.disk_number, part.partition_number, letter
                );
                if let Ok(o) = Command::new("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                    .output()
                {
                    if o.status.success() {
                        apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
                        invalidate_status_cache();
                        return json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": mode,
                            "message": format!("Berhasil mount {} {} ({}) via Ext2Fsd di {}", part.filesystem.to_uppercase(), part.resolved_name, mode.to_uppercase(), target_mp)
                        });
                    }
                }
            }

            if let (Some(bin), true) = (fuse2fs, winfsp) {
                let dev_arg = if !part.volume_guid_path.is_empty() {
                    part.volume_guid_path.trim_end_matches('\\').to_string()
                } else {
                    format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number)
                };
                let safe_vol = crate::security::sanitize_mount_option_value(&part.resolved_name);
                let opts = format!("{},volname={}", if mode == "rw" { "rw" } else { "ro" }, safe_vol);
                if let Ok(child) = Command::new(&bin)
                    .args([&dev_arg, &format!("{}:", letter), "-o", &opts])
                    .spawn()
                {
                    register_winfsp_mount(&part, &target_mp, child.id(), "fuse2fs");
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
                    invalidate_status_cache();
                    return json!({
                        "success": true,
                        "mount_point": target_mp,
                        "mode": mode,
                        "message": format!("Berhasil mount {} {} ({}) via WinFsp fuse2fs di {}", part.filesystem.to_uppercase(), part.resolved_name, mode.to_uppercase(), target_mp)
                    });
                }
            }

            mount_via_whpx_bridge(&part, &target_mp, &mode)
        }

        // 3. OpenZFS on Windows
        "zfs" => {
            let Some(zpool) = engines.pointer("/zfs_engine/binary").and_then(|v| v.as_str()) else {
                return json!({
                    "success": false,
                    "missing_driver": "OpenZFS on Windows",
                    "message": "OpenZFS on Windows belum terpasang. Klik 'Install Drivers' di tab Engines & Drivers."
                });
            };
            let pool_target = if part.fs_label.is_empty() { "-a" } else { &part.fs_label };
            let mut args = vec!["import", "-f"];
            if mode != "rw" {
                args.push("-o");
                args.push("readonly=on");
            }
            args.push(pool_target);

            match Command::new(zpool).args(&args).output() {
                Ok(o) if o.status.success() => {
                    invalidate_status_cache();
                    log("INFO", &format!("SUKSES import ZFS pool ({})", pool_target));
                    json!({
                        "success": true,
                        "mode": mode,
                        "message": format!("Berhasil import ZFS pool {}", pool_target)
                    })
                }
                Ok(o) => json!({
                    "success": false,
                    "message": format!("Gagal import ZFS pool: {}", String::from_utf8_lossy(&o.stderr).trim())
                }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }

        // 4. FreeBSD UFS2 (WinFsp fuse-ufs -> WHPX Bridge)
        "ufs" => {
            let ufs_bin = engines.pointer("/ufs_engine/binary").and_then(|v| v.as_str());
            let winfsp = engines.pointer("/winfsp/installed").and_then(|v| v.as_bool()).unwrap_or(false);
            if let (Some(bin), true) = (ufs_bin, winfsp) {
                let dev_arg = format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number);
                let safe_vol = crate::security::sanitize_mount_option_value(&part.resolved_name);
                let opts = format!("{},volname={}", if mode == "rw" { "rw" } else { "ro" }, safe_vol);
                if let Ok(child) = Command::new(bin)
                    .args([&dev_arg, &format!("{}:", letter), "-o", &opts])
                    .spawn()
                {
                    register_winfsp_mount(&part, &target_mp, child.id(), "fuse-ufs");
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
                    invalidate_status_cache();
                    return json!({
                        "success": true,
                        "mount_point": target_mp,
                        "mode": mode,
                        "message": format!("Berhasil mount UFS2 {} ({}) via WinFsp di {}", part.resolved_name, mode.to_uppercase(), target_mp)
                    });
                }
            }
            mount_via_whpx_bridge(&part, &target_mp, &mode)
        }

        // 5. Apple APFS (Strict Non-WSL: Paragon APFS / MacDrive R/W -> WinFsp apfs-fuse R/O -> QEMU WHPX Bridge)
        "apfs" => {
            let apfs_rw = engines
                .pointer("/apfs_engine/rw_capable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let apfs_fuse = engines
                .pointer("/apfs_engine/apfs_fuse_binary")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let winfsp = engines
                .pointer("/winfsp/installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if apfs_rw {
                let _ = set_partition_readonly_attr(&part, mode != "rw");
                if !part.mounted {
                    if let Err(err) = assign_native_drive_letter(&part, letter) {
                        return json!({
                            "success": false,
                            "message": format!("Gagal mount APFS {} ke {}: {}", part.bsd_name, target_mp, err)
                        });
                    }
                }
                apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
                invalidate_status_cache();
                return json!({
                    "success": true,
                    "mount_point": target_mp,
                    "mode": mode,
                    "message": format!("Berhasil mount Apple APFS {} ({}) via Native Kernel Driver di {}", part.resolved_name, mode.to_uppercase(), target_mp)
                });
            }

            if let (Some(bin), true) = (apfs_fuse, winfsp) {
                if mode == "rw" {
                    log("WARN", "[APFS] apfs-fuse berjalan Strict Read-Only; mount otomatis dialihkan ke R/O demi keamanan metadata APFS.");
                }
                let dev_arg = format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number);
                let safe_vol = crate::security::sanitize_mount_option_value(&part.resolved_name);
                let opts = format!("allow_other,volname={}", safe_vol);
                if let Ok(child) = Command::new(&bin)
                    .args(["-o", &opts, &dev_arg, &format!("{}:", letter)])
                    .spawn()
                {
                    register_winfsp_mount(&part, &target_mp, child.id(), "apfs-fuse");
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
                    invalidate_status_cache();
                    return json!({
                        "success": true,
                        "mount_point": target_mp,
                        "mode": "ro",
                        "message": format!("Berhasil mount Apple APFS {} (RO) via WinFsp apfs-fuse di {}", part.resolved_name, target_mp)
                    });
                }
            }

            mount_via_whpx_bridge(&part, &target_mp, &mode)
        }

        // 6. Apple HFS+ / HFSX (Strict Non-WSL: Paragon HFS+ / MacDrive R/W -> Apple Boot Camp AppleHFS.sys R/O -> QEMU WHPX Bridge)
        "hfs+" | "hfs" | "hfsx" => {
            let hfs_rw = engines
                .pointer("/hfs_engine/rw_capable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let apple_bootcamp = engines
                .pointer("/hfs_engine/apple_bootcamp_driver")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if hfs_rw || (apple_bootcamp && mode != "rw") {
                let effective_mode = if hfs_rw { mode.as_str() } else { "ro" };
                let _ = set_partition_readonly_attr(&part, effective_mode != "rw");
                if !part.mounted {
                    if let Err(err) = assign_native_drive_letter(&part, letter) {
                        return json!({
                            "success": false,
                            "message": format!("Gagal mount Apple HFS+ {} ke {}: {}", part.bsd_name, target_mp, err)
                        });
                    }
                }
                apply_windows_hygiene(&target_mp, &part.rule, &part.filesystem);
                invalidate_status_cache();
                return json!({
                    "success": true,
                    "mount_point": target_mp,
                    "mode": effective_mode,
                    "message": format!(
                        "Berhasil mount Apple HFS+ {} ({}) via {} di {}",
                        part.resolved_name,
                        effective_mode.to_uppercase(),
                        if hfs_rw { "Native HFS+ Kernel Driver" } else { "Apple Boot Camp (AppleHFS.sys)" },
                        target_mp
                    )
                });
            }

            mount_via_whpx_bridge(&part, &target_mp, &mode)
        }

        // 7. XFS, F2FS, Haiku BFS -> QEMU WHPX Micro-Linux Bridge
        _ => mount_via_whpx_bridge(&part, &target_mp, &mode),
    }
}

fn mount_via_whpx_bridge(part: &PartitionInfo, target_mp: &str, mode: &str) -> Value {
    let bridge = project_root().join("scripts").join("whpx-linux-bridge.ps1");
    if bridge.exists() {
        let out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &bridge.to_string_lossy(),
                "-Action",
                "mount",
                "-Device",
                &part.device_node,
                "-Partition",
                &part.partition_number.to_string(),
                "-MountPoint",
                target_mp,
                "-Format",
                &part.filesystem,
                "-Mode",
                mode,
            ])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                apply_windows_hygiene(target_mp, &part.rule, &part.filesystem);
                invalidate_status_cache();
                return json!({
                    "success": true,
                    "mount_point": target_mp,
                    "mode": mode,
                    "message": String::from_utf8_lossy(&o.stdout).trim().to_string()
                });
            } else {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let out_s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                return json!({
                    "success": false,
                    "missing_driver": format!("Engine {} (WinFsp / WHPX Bridge)", part.filesystem.to_uppercase()),
                    "message": format!("WHPX Bridge: {} {}", err, out_s).trim().to_string()
                });
            }
        }
    }

    json!({
        "success": false,
        "missing_driver": format!("Engine {} (WinFsp / QEMU WHPX)", part.filesystem.to_uppercase()),
        "message": format!(
            "Format {} membutuhkan driver WinFsp/native (Ext2Fsd/WinBtrfs/OpenZFS) atau QEMU WHPX Micro-Linux Bridge. Klik 'Install Drivers' di tab Engines.",
            part.filesystem.to_uppercase()
        )
    })
}

pub fn unmount_partition(identifier: &str, force: bool) -> Value {
    let Some(part) = find_partition(identifier, true) else {
        return json!({
            "success": false,
            "message": format!("Partisi '{}' tidak ditemukan.", identifier)
        });
    };

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("DILINDUNGI: Partisi sistem aktif Windows ({}) tidak boleh di-unmount.", part.mount_point)
        });
    }

    if !part.mounted {
        return json!({
            "success": true,
            "message": format!("{} sudah dalam keadaan unmounted.", part.bsd_name)
        });
    }

    let mp = part.mount_point.clone();
    log(
        "INFO",
        &format!("Memulai safe unmount {} ({}) dari {}...", part.bsd_name, part.filesystem.to_uppercase(), mp),
    );

    // 1. Pre-unmount junk cleanup (strictly skipped if Write-Blocker, Forensic Profile, or Read-Only)
    let forensic_profile = load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    if !part.rule.write_blocker && !forensic_profile && part.read_write {
        clean_windows_junk(&mp);
    }

    // 2. Flush filesystem cache buffers
    flush_volume(&mp);

    // 3. Check locks first if not forcing
    if !force {
        let locks = inspect_locking_processes(&mp);
        if !locks.is_empty() {
            let names: Vec<String> = locks
                .iter()
                .map(|l| format!("{} (PID {})", l.command, l.pid))
                .collect();
            let msg = format!(
                "Gagal unmount {}: Volume sedang dikunci oleh {}",
                mp,
                names.join(", ")
            );
            log("WARN", &msg);
            return json!({
                "success": false,
                "locked_by": locks,
                "message": msg
            });
        }
    }

    // 4. ZFS pool export if ZFS
    if part.filesystem == "zfs" {
        if let Some(zpool) = detect_engines(false)
            .pointer("/zfs_engine/binary")
            .and_then(|v| v.as_str())
        {
            if !part.fs_label.is_empty() {
                let _ = Command::new(zpool).args(["export", &part.fs_label]).output();
            }
        }
    }

    // 5. If mounted via tracked WinFsp FUSE process or WHPX Micro-Linux Bridge, unmount cleanly first
    let winfsp_unmounted = unmount_tracked_winfsp(&part);
    let whpx_unmounted = if !winfsp_unmounted {
        unmount_tracked_whpx(&mp)
    } else {
        false
    };

    // 6. Remove Drive Letter / Mount Point cleanly via Win32 DeleteVolumeMountPointW -> Remove-PartitionAccessPath -> mountvol
    let mut ok = winfsp_unmounted || whpx_unmounted;
    let mut err_detail = String::new();
    if !ok {
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::DeleteVolumeMountPointW;
            let mut mp_w: Vec<u16> = OsStr::new(&mp).encode_wide().collect();
            mp_w.push(0);
            if unsafe { DeleteVolumeMountPointW(mp_w.as_ptr()) } != 0 {
                ok = true;
            }
        }
    }
    if !ok {
        let quoted_mp = crate::security::ps_single_quote(&mp).unwrap_or_else(|_| "''".to_string());
        let ps = format!(
            "Remove-PartitionAccessPath -DiskNumber {} -PartitionNumber {} -AccessPath {} -ErrorAction Stop",
            part.disk_number, part.partition_number, quoted_mp
        );
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output();
        ok = match out {
            Ok(ref o) if o.status.success() => true,
            _ if force => Command::new("mountvol.exe")
                .args([&mp, "/P"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false),
            Ok(ref o) => {
                err_detail = String::from_utf8_lossy(&o.stderr).trim().to_string();
                false
            }
            Err(e) => {
                err_detail = e.to_string();
                false
            }
        };
    }

    if ok {
        let sym = part.rule.symlink_path.trim();
        if !sym.is_empty() {
            let exp = expand_user_path(sym);
            let _ = remove_junction_or_symlink(&exp);
        }
        if let Some(letter) = mp.chars().next().filter(|c| c.is_ascii_alphabetic()) {
            let _ = remove_explorer_drive_icon(letter);
        }
        invalidate_status_cache();
        log("INFO", &format!("SUKSES safe unmount {} ({}) — Buffer bersih.", part.bsd_name, mp));
        json!({
            "success": true,
            "message": format!("Partisi {} ({}) berhasil di-unmount dengan aman.", part.bsd_name, mp)
        })
    } else {
        let locks = inspect_locking_processes(&mp);
        json!({
            "success": false,
            "locked_by": locks,
            "message": format!("Gagal unmount {}: {}", mp, err_detail)
        })
    }
}

pub fn mount_all_configured(boot_mode: bool) -> Value {
    let cfg = load_config();
    if boot_mode && !cfg.global_settings.auto_mount_on_boot {
        log("INFO", "Auto-mount saat startup dinonaktifkan di Global Settings.");
        return json!({
            "success": true,
            "results": [],
            "message": "Auto-mount startup nonaktif."
        });
    }

    let parts = scan_partitions(true);
    let mut results = Vec::new();
    for part in parts {
        if !part.rule.enabled || part.rule.ignored {
            continue;
        }
        if boot_mode
            && (!part.rule.auto_mount_boot
                || part.rule.auto_mount_policy.as_deref() == Some("ask"))
        {
            continue;
        }
        // Never touch Windows system boot drive C:\
        if part.mount_point.to_uppercase().starts_with("C:") {
            continue;
        }
        // Respect user-offlined disks during unattended boot auto-mount
        if boot_mode && crate::win32_disk::is_disk_offline(part.disk_number) {
            log(
                "INFO",
                &format!(
                    "[BOOT-MOUNT] Lewati {} (PhysicalDrive{} sedang Offline).",
                    part.bsd_name, part.disk_number
                ),
            );
            continue;
        }
        let res = mount_partition(&part.gpt_uuid, Some(&part.rule.mount_mode));
        results.push(json!({
            "bsd_name": part.bsd_name,
            "resolved_name": part.resolved_name,
            "result": res
        }));
    }

    json!({
        "success": true,
        "results": results,
        "message": format!("Proses mount selesai untuk {} partisi.", results.len())
    })
}

pub fn unmount_all_managed(shutdown_mode: bool) -> Value {
    log(
        "INFO",
        if shutdown_mode {
            "[PRESHUTDOWN-GUARD] Memulai prosedur Safe Auto-Unmount sebelum Windows mati/restart..."
        } else {
            "Melepas semua partisi non-sistem yang dikelola..."
        },
    );

    let parts = scan_partitions(true);
    let mut results = Vec::new();

    // Cleanly stop & flush all active WHPX Micro-Linux Bridge VMs (QMP ACPI powerdown -> sync + umount)
    unmount_all_whpx_bridges();

    // Export OpenZFS pools cleanly if installed
    if let Some(zpool) = detect_engines(false)
        .pointer("/zfs_engine/binary")
        .and_then(|v| v.as_str())
    {
        let _ = Command::new(zpool).args(["export", "-a"]).output();
    }

    for part in parts {
        if !part.mounted {
            continue;
        }
        // CRITICAL SAFETY: Never unmount Windows OS boot drive (C:\)!
        if part.mount_point.to_uppercase().starts_with("C:") {
            continue;
        }
        let res = unmount_partition(&part.gpt_uuid, shutdown_mode);
        results.push(json!({
            "bsd_name": part.bsd_name,
            "mount_point": part.mount_point,
            "result": res
        }));
    }

    log(
        "INFO",
        if shutdown_mode {
            "[PRESHUTDOWN-GUARD] Semua partisi non-OS telah di-flush & unmount bersih. Windows aman untuk shutdown/restart."
        } else {
            "Semua partisi selesai di-unmount."
        },
    );

    json!({
        "success": true,
        "results": results,
        "message": format!("Berhasil melepas {} partisi dengan aman.", results.len())
    })
}

pub fn set_symlink_pin(uuid: &str, symlink_path: &str) -> Value {
    let Some(part) = find_partition(uuid, false) else {
        return json!({ "success": false, "message": format!("Partisi '{}' tidak ditemukan.", uuid) });
    };

    let mut cfg = load_config();
    let mut rule = cfg
        .partition_rules
        .get(&part.gpt_uuid)
        .cloned()
        .unwrap_or_else(|| part.rule.clone());

    let old_sym = rule.symlink_path.trim().to_string();
    let new_sym = symlink_path.trim().to_string();

    if !old_sym.is_empty() && old_sym != new_sym {
        let _ = remove_junction_or_symlink(&expand_user_path(&old_sym));
    }

    rule.gpt_uuid = part.gpt_uuid.clone();
    rule.filesystem = part.filesystem.clone();
    rule.symlink_path = new_sym.clone();
    cfg.partition_rules.insert(part.gpt_uuid.clone(), rule);
    if let Err(e) = save_config(&cfg) {
        return json!({ "success": false, "message": e });
    }
    invalidate_status_cache();

    if !new_sym.is_empty() && part.mounted && !part.mount_point.is_empty() {
        let exp = expand_user_path(&new_sym);
        if let Some(parent) = exp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if exp.exists() {
            let _ = remove_junction_or_symlink(&exp);
        }
        match create_directory_junction(&exp, Path::new(&part.mount_point)) {
            Ok(_) => {
                return json!({
                    "success": true,
                    "symlink": exp.to_string_lossy(),
                    "message": format!("Directory Junction aktif: {} -> {}", exp.display(), part.mount_point)
                });
            }
            Err(e) => {
                return json!({
                    "success": false,
                    "message": format!("Symlink pin disimpan, tapi gagal membuat junction: {}", e)
                });
            }
        }
    }

    json!({
        "success": true,
        "message": if new_sym.is_empty() {
            "Symlink pin dihapus.".to_string()
        } else {
            format!("Symlink pin disimpan ({}); aktif saat partisi di-mount.", new_sym)
        }
    })
}

