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

use crate::config::{atomic_write, load_config};
use crate::doctor::inspect_locking_processes;
use crate::engines::{detect_engines, project_root};
use crate::logging::{log, system_data_dir};
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::pick_available_drive_letter;
use crate::security::{
    extract_drive_root_letter, hidden_command, ps_single_quote, sanitize_mount_option_value,
    validate_symlink_pin_path,
};
use crate::win32_disk::{
    find_partition, invalidate_status_cache, scan_partitions, set_partition_readonly_attr,
    used_drive_letters,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;

static WINFSP_MOUNTS_MUTEX: Mutex<()> = Mutex::new(());
static NATIVE_MOUNTS_MUTEX: Mutex<()> = Mutex::new(());
static SENTINEL_MUTEX: Mutex<()> = Mutex::new(());
static CRASH_GUARD_UUIDS: once_cell::sync::Lazy<Mutex<HashSet<String>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(HashSet::new()));

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MountSentinelEntry {
    gpt_uuid: String,
    bsd_name: String,
    disk_number: u32,
    partition_number: u32,
    filesystem: String,
    mode: String,
    mount_point: String,
    #[serde(default)]
    volume_guid_path: String,
    started_at: String,
}

fn sentinel_file() -> PathBuf {
    system_data_dir().join("mounted_sentinel.json")
}

fn load_sentinel_unlocked() -> Vec<MountSentinelEntry> {
    fs::read_to_string(sentinel_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_sentinel_unlocked(list: &[MountSentinelEntry]) {
    if let Ok(json) = serde_json::to_string_pretty(list) {
        let _ = atomic_write(&sentinel_file(), &json);
    }
}

pub fn is_crash_guarded_uuid(gpt_uuid: &str) -> bool {
    let key = gpt_uuid.trim().to_ascii_uppercase();
    CRASH_GUARD_UUIDS
        .lock()
        .map(|g| g.contains(&key))
        .unwrap_or(false)
}

pub fn clear_crash_guard_uuid(gpt_uuid: &str) {
    let key = gpt_uuid.trim().to_ascii_uppercase();
    if let Ok(mut g) = CRASH_GUARD_UUIDS.lock() {
        g.remove(&key);
    }
}

fn record_mount_sentinel(part: &PartitionInfo, mount_point: &str, mode: &str) {
    let _g = SENTINEL_MUTEX.lock();
    let mut list = load_sentinel_unlocked();
    list.retain(|e| !e.gpt_uuid.eq_ignore_ascii_case(&part.gpt_uuid));
    list.push(MountSentinelEntry {
        gpt_uuid: part.gpt_uuid.clone(),
        bsd_name: part.bsd_name.clone(),
        disk_number: part.disk_number,
        partition_number: part.partition_number,
        filesystem: part.filesystem.clone(),
        mode: mode.to_string(),
        mount_point: mount_point.to_string(),
        volume_guid_path: part.volume_guid_path.clone(),
        started_at: chrono::Utc::now().to_rfc3339(),
    });
    save_sentinel_unlocked(&list);
}

fn clear_mount_sentinel(gpt_uuid: &str) {
    let _g = SENTINEL_MUTEX.lock();
    let mut list = load_sentinel_unlocked();
    let prev = list.len();
    list.retain(|e| !e.gpt_uuid.eq_ignore_ascii_case(gpt_uuid));
    if list.len() != prev {
        save_sentinel_unlocked(&list);
    }
}

fn clear_all_mount_sentinels() {
    let _g = SENTINEL_MUTEX.lock();
    save_sentinel_unlocked(&[]);
}

/// Sudden Power-Loss / Blackout Crash Recovery Guard (runs at service startup before boot auto-mount).
/// Detects mounts left open by an abrupt power cut/BSOD, cleans dead FUSE/QEMU/TMP handles,
/// replays ext3/ext4 journals when safe, and places crash-interrupted RW volumes under Dirty Guard.
pub fn recover_from_unclean_shutdown() {
    // 1. Prune stale WinFsp user-mode mount records left from a crash
    {
        let _g = WINFSP_MOUNTS_MUTEX.lock();
        let list = load_winfsp_mounts_unlocked();
        let alive: Vec<_> = list
            .into_iter()
            .filter(|m| m.pid > 4 && crate::engines::is_process_running_pid(m.pid))
            .collect();
        save_winfsp_mounts_unlocked(&alive);
    }

    // 2. Inspect Write-Ahead Mount Sentinel (`mounted_sentinel.json`)
    let leftover = {
        let _g = SENTINEL_MUTEX.lock();
        let list = load_sentinel_unlocked();
        if !list.is_empty() {
            save_sentinel_unlocked(&[]);
        }
        list
    };

    if leftover.is_empty() {
        return;
    }

    log(
        "WARN",
        &format!(
            "[CRASH-RECOVERY-GUARD] Terdeteksi {} mount aktif yang terputus mendadak (mati listrik/crash) pada sesi sebelumnya!",
            leftover.len()
        ),
    );

    let cfg = load_config();
    let forensic = cfg.global_settings.mount_profile.eq_ignore_ascii_case("forensic");
    let e2fsck = detect_engines(false)
        .pointer("/ext4_engine/fsck_binary")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    for entry in leftover {
        if entry.mode.eq_ignore_ascii_case("rw") {
            if let Ok(mut guard) = CRASH_GUARD_UUIDS.lock() {
                guard.insert(entry.gpt_uuid.trim().to_ascii_uppercase());
            }
            log(
                "WARN",
                &format!(
                    "[CRASH-RECOVERY-GUARD] {} ({}, R/W) belum ter-unmount bersih sebelum PC mati; diaktifkan proteksi safe-RO sampai journal/chkdsk terverifikasi.",
                    entry.bsd_name,
                    entry.filesystem.to_uppercase()
                ),
            );
            if !forensic
                && matches!(entry.filesystem.as_str(), "ext4" | "ext3")
                && entry.partition_number > 0
            {
                if let Some(ref fsck) = e2fsck {
                    let dev = format!(
                        r"\\.\Harddisk{}Partition{}",
                        entry.disk_number, entry.partition_number
                    );
                    let ok = hidden_command(fsck)
                        .args(["-p", "-E", "journal_only", &dev])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if ok {
                        clear_crash_guard_uuid(&entry.gpt_uuid);
                        log(
                            "INFO",
                            &format!(
                                "[CRASH-RECOVERY-GUARD] Journal replay {} ({}) selesai dengan aman.",
                                entry.bsd_name, entry.filesystem.to_uppercase()
                            ),
                        );
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WinFspMountRecord {
    gpt_uuid: String,
    bsd_name: String,
    drive_letter: String,
    pid: u32,
    engine: String,
    #[serde(default = "default_winfsp_mode")]
    mode: String,
}

fn default_winfsp_mode() -> String {
    "ro".to_string()
}

fn winfsp_mounts_file() -> PathBuf {
    system_data_dir().join("winfsp_mounts.json")
}

fn native_mounts_file() -> PathBuf {
    system_data_dir().join("unimount_native_mounts.json")
}

fn load_native_mounts_unlocked() -> Vec<String> {
    fs::read_to_string(native_mounts_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn record_native_mount(gpt_uuid: &str) {
    let _g = NATIVE_MOUNTS_MUTEX.lock();
    let mut list = load_native_mounts_unlocked();
    if !list.iter().any(|x| x.eq_ignore_ascii_case(gpt_uuid)) {
        list.push(gpt_uuid.to_string());
        if let Ok(json) = serde_json::to_string_pretty(&list) {
            let _ = atomic_write(&native_mounts_file(), &json);
        }
    }
}

fn remove_native_mount(gpt_uuid: &str) {
    let _g = NATIVE_MOUNTS_MUTEX.lock();
    let mut list = load_native_mounts_unlocked();
    let prev = list.len();
    list.retain(|x| !x.eq_ignore_ascii_case(gpt_uuid));
    if list.len() != prev {
        if let Ok(json) = serde_json::to_string_pretty(&list) {
            let _ = atomic_write(&native_mounts_file(), &json);
        }
    }
}

fn is_tracked_native_mount(gpt_uuid: &str) -> bool {
    let _g = NATIVE_MOUNTS_MUTEX.lock();
    load_native_mounts_unlocked()
        .iter()
        .any(|x| x.eq_ignore_ascii_case(gpt_uuid))
}

fn load_winfsp_mounts_unlocked() -> Vec<WinFspMountRecord> {
    fs::read_to_string(winfsp_mounts_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_winfsp_mounts_unlocked(list: &[WinFspMountRecord]) {
    if let Ok(json) = serde_json::to_string_pretty(list) {
        let _ = atomic_write(&winfsp_mounts_file(), &json);
    }
}

pub(crate) fn register_winfsp_mount(
    part: &PartitionInfo,
    drive_letter: &str,
    pid: u32,
    engine: &str,
    mode: &str,
) {
    let _g = WINFSP_MOUNTS_MUTEX.lock();
    let mut list = load_winfsp_mounts_unlocked();
    list.retain(|m| !m.gpt_uuid.eq_ignore_ascii_case(&part.gpt_uuid));
    list.push(WinFspMountRecord {
        gpt_uuid: part.gpt_uuid.clone(),
        bsd_name: part.bsd_name.clone(),
        drive_letter: drive_letter.to_string(),
        pid,
        engine: engine.to_string(),
        mode: mode.to_string(),
    });
    save_winfsp_mounts_unlocked(&list);
}

fn has_tracked_winfsp_mount(part: &PartitionInfo) -> bool {
    let _g = WINFSP_MOUNTS_MUTEX.lock();
    load_winfsp_mounts_unlocked().iter().any(|m| {
        m.gpt_uuid.eq_ignore_ascii_case(&part.gpt_uuid)
            || (!part.bsd_name.is_empty() && m.bsd_name.eq_ignore_ascii_case(&part.bsd_name))
    })
}

fn has_tracked_whpx_mount(part: &PartitionInfo) -> bool {
    let tracking = system_data_dir().join("whpx_mounts.json");
    let Ok(raw) = fs::read_to_string(tracking) else {
        return false;
    };
    let clean_mp = part.mount_point.trim().trim_end_matches('\\').to_uppercase();
    (!clean_mp.is_empty() && raw.to_uppercase().contains(&clean_mp))
        || (!part.device_node.is_empty() && raw.to_uppercase().contains(&part.device_node.to_uppercase()))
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
    hidden_command("powershell.exe")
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
        let _ = hidden_command("powershell.exe")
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
    let _g = WINFSP_MOUNTS_MUTEX.lock();
    let mut list = load_winfsp_mounts_unlocked();
    let Some(pos) = list.iter().position(|m| {
        m.gpt_uuid.eq_ignore_ascii_case(&part.gpt_uuid)
            || (!part.bsd_name.is_empty() && m.bsd_name.eq_ignore_ascii_case(&part.bsd_name))
    }) else {
        return false;
    };
    let rec = list.remove(pos);

    // Flush Windows VFS cache before signalling the FUSE daemon so dirty superblock/journal writes land cleanly
    flush_and_dismount_volume(&rec.drive_letter, "", true);

    #[cfg(windows)]
    if rec.pid > 4 {
        let pid_s = rec.pid.to_string();
        // Send graceful shutdown first and wait up to 4 seconds before force-killing
        let _ = hidden_command("taskkill.exe").args(["/PID", &pid_s, "/T"]).output();
        for _ in 0..25 {
            if !crate::engines::is_process_running_pid(rec.pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(160));
        }
        if crate::engines::is_process_running_pid(rec.pid) {
            let _ = hidden_command("taskkill.exe")
                .args(["/PID", &pid_s, "/T", "/F"])
                .output();
        }
    }
    save_winfsp_mounts_unlocked(&list);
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
        let online_out = hidden_command("powershell.exe")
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
    let out = hidden_command("powershell.exe")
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
    if let Some(letter) = extract_drive_root_letter(mount_point) {
        apply_explorer_drive_icon(letter, rule, filesystem, mount_point);
    }

    // 2. Custom Symlink / Directory Junction Pin (validated against Windows/UNC/root traversal)
    let sym = rule.symlink_path.trim();
    if !sym.is_empty() {
        let expanded = expand_user_path(sym);
        if let Err(e) = validate_symlink_pin_path(sym, &expanded) {
            log("WARN", &e);
        } else {
            if let Some(parent) = expanded.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let can_link = if fs::symlink_metadata(&expanded).is_ok() {
                remove_junction_or_symlink(&expanded).is_ok()
            } else {
                true
            };
            if can_link {
                let _ = create_directory_junction(&expanded, Path::new(mount_point));
            }
        }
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
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE,
            REG_OPTION_NON_VOLATILE, REG_SZ,
        };

        let subkey = format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{}\DefaultIcon",
            letter.to_ascii_uppercase()
        );
        let to_w = |s: &OsStr| -> Vec<u16> {
            let mut v: Vec<u16> = s.encode_wide().collect();
            v.push(0);
            v
        };
        let key_w = to_w(OsStr::new(&subkey));
        let val_w = to_w(icon_path.as_os_str());
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            ) == ERROR_SUCCESS
            {
                let _ = RegSetValueExW(
                    hkey,
                    std::ptr::null(),
                    0,
                    REG_SZ,
                    val_w.as_ptr() as *const u8,
                    (val_w.len() * 2) as u32,
                );
                RegCloseKey(hkey);
            }
        }
    }
}

fn remove_explorer_drive_icon(letter: char) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE};

        let subkey = format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{}",
            letter.to_ascii_uppercase()
        );
        let mut key_w: Vec<u16> = OsStr::new(&subkey).encode_wide().collect();
        key_w.push(0);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_w.as_ptr());
        }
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
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_file() && !meta.file_type().is_symlink() {
                let _ = fs::remove_file(p);
            }
        }
    }
    // Immediate 1-level child sweep (strictly skip reparse points / symlinks!)
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    let thumb = p.join("Thumbs.db");
                    if let Ok(tm) = fs::symlink_metadata(&thumb) {
                        if tm.is_file() && !tm.file_type().is_symlink() {
                            let _ = fs::remove_file(thumb);
                        }
                    }
                }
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
    let meta = fs::symlink_metadata(link_path).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let is_reparse = meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if !is_reparse {
            return Err(format!(
                "Refused deleting non-symlink real path: {}",
                link_path.display()
            ));
        }
        // Native Win32 RemoveDirectoryW / DeleteFileW removes symlink/junction without touching target contents
        fs::remove_dir(link_path)
            .or_else(|_| fs::remove_file(link_path))
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        if !meta.file_type().is_symlink() {
            return Err(format!(
                "Refused deleting non-symlink real path: {}",
                link_path.display()
            ));
        }
        fs::remove_file(link_path).map_err(|e| e.to_string())
    }
}

/// Flush Windows kernel filesystem cache (`FlushFileBuffers`) and optionally lock + dismount
/// (`FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME`) so metadata/journals hit physical storage cleanly.
pub fn flush_and_dismount_volume(mount_point: &str, volume_guid: &str, lock_and_dismount: bool) {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FlushFileBuffers, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;

        const GENERIC_RW: u32 = 0x8000_0000 | 0x4000_0000;
        const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
        const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;

        let target = if let Some(letter) = extract_drive_root_letter(mount_point) {
            Some(format!(r"\\.\{}:", letter))
        } else {
            let vg = volume_guid.trim().trim_end_matches('\\');
            if vg.starts_with(r"\\?\Volume{") {
                Some(vg.to_string())
            } else {
                None
            }
        };

        if let Some(vol_path) = target {
            let vol_w: Vec<u16> = OsStr::new(&vol_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let h = CreateFileW(
                    vol_w.as_ptr(),
                    GENERIC_RW,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if h != INVALID_HANDLE_VALUE {
                    let _ = FlushFileBuffers(h);
                    if lock_and_dismount {
                        let mut ret: u32 = 0;
                        for _ in 0..3 {
                            if DeviceIoControl(
                                h,
                                FSCTL_LOCK_VOLUME,
                                std::ptr::null(),
                                0,
                                std::ptr::null_mut(),
                                0,
                                &mut ret,
                                std::ptr::null_mut(),
                            ) != 0
                            {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(40));
                        }
                        let _ = DeviceIoControl(
                            h,
                            FSCTL_DISMOUNT_VOLUME,
                            std::ptr::null(),
                            0,
                            std::ptr::null_mut(),
                            0,
                            &mut ret,
                            std::ptr::null_mut(),
                        );
                    }
                    CloseHandle(h);
                }
            }
        }
    }
    let _ = (mount_point, volume_guid, lock_and_dismount);
}

/// Flush volume filesystem buffers before unmount (`FlushFileBuffers`)
pub fn flush_volume(mount_point: &str) {
    flush_and_dismount_volume(mount_point, "", false);
}

/// Background anti-power-loss watchdog: periodically flushes dirty OS buffers ONLY on active R/W
/// UniMount-managed partitions & virtual disks (never touches R/O, Write-Blocked, Forensic, or C:\).
pub fn flush_active_rw_volumes() {
    let cfg = load_config();
    if cfg.global_settings.mount_profile.eq_ignore_ascii_case("forensic") {
        return;
    }
    for part in scan_partitions(false) {
        if is_protected_from_bulk_ops(&part)
            || !part.mounted
            || !part.read_write
            || part.rule.write_blocker
        {
            continue;
        }
        let is_foreign_fs = !matches!(
            part.filesystem.as_str(),
            "ntfs" | "refs" | "exfat" | "fat32" | "fat16" | "fat12"
        );
        let managed = is_tracked_native_mount(&part.gpt_uuid)
            || has_tracked_winfsp_mount(&part)
            || has_tracked_whpx_mount(&part)
            || is_foreign_fs;
        if managed {
            flush_and_dismount_volume(&part.mount_point, &part.volume_guid_path, false);
        }
    }
    for img in crate::images::load_mounted_images() {
        if img.mode.eq_ignore_ascii_case("rw") || img.mode.eq_ignore_ascii_case("cow") {
            flush_and_dismount_volume(&img.mount_point, "", false);
        }
    }
}

fn try_journal_replay_if_needed(part: &PartitionInfo, engines: &Value) -> bool {
    if matches!(part.filesystem.as_str(), "ext4" | "ext3") {
        if let Some(fsck) = engines
            .pointer("/ext4_engine/fsck_binary")
            .and_then(|v| v.as_str())
        {
            let dev = format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number);
            let ok = hidden_command(fsck)
                .args(["-p", "-E", "journal_only", &dev])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                clear_crash_guard_uuid(&part.gpt_uuid);
                log(
                    "INFO",
                    &format!(
                        "[DIRTY-GUARD] Pre-mount journal replay pada {} berhasil.",
                        part.bsd_name
                    ),
                );
                return true;
            }
        }
    }
    false
}

fn finalize_mount_bookkeeping(part: &PartitionInfo, target_mp: &str, mode: &str, track_native: bool) {
    if track_native {
        record_native_mount(&part.gpt_uuid);
    }
    record_mount_sentinel(part, target_mp, mode);
    apply_windows_hygiene(target_mp, &part.rule, &part.filesystem);
    invalidate_status_cache();
}

pub fn mount_partition(identifier: &str, requested_mode: Option<&str>) -> Value {
    let Some(part) = find_partition(identifier, true) else {
        return json!({
            "success": false,
            "message": format!("Partisi '{}' tidak ditemukan.", identifier)
        });
    };

    if part.is_host_os_drive || extract_drive_root_letter(&part.mount_point) == Some('C') {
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

    let engines = detect_engines(false);
    let mut mode = if write_blocker {
        "ro".to_string()
    } else {
        requested_mode
            .unwrap_or(&part.rule.mount_mode)
            .to_lowercase()
    };

    // Crash / Dirty Filesystem Safety Guard: prevent silent RW corruption on unclean/crash-interrupted filesystems
    let mut dirty_ro_downgraded = false;
    if mode == "rw" {
        let native_dirty = {
            #[cfg(windows)]
            {
                crate::doctor::is_volume_dirty_native(&part).unwrap_or(false)
            }
            #[cfg(not(windows))]
            {
                false
            }
        };
        let sb_dirty = matches!(
            part.superblock_state.as_str(),
            "dirty" | "needs_journal_replay"
        );
        let crash_dirty = is_crash_guarded_uuid(&part.gpt_uuid);

        if native_dirty || sb_dirty || crash_dirty {
            let replayed = if !native_dirty && (sb_dirty || crash_dirty) && part.rule.run_fsck_premount {
                try_journal_replay_if_needed(&part, &engines)
            } else {
                false
            };
            if !replayed
                && (part.rule.safe_ro_fallback || cfg.global_settings.safe_ro_fallback_on_dirty)
            {
                mode = "ro".to_string();
                dirty_ro_downgraded = true;
                log(
                    "WARN",
                    &format!(
                        "[DIRTY-GUARD] {} ({}) terdeteksi dirty/unclean shutdown — otomatis dialihkan ke Read-Only aman untuk mencegah corrupt.",
                        part.bsd_name,
                        part.filesystem.to_uppercase()
                    ),
                );
            }
        }
    }

    let used = used_drive_letters();
    let target_mp = if !part.mount_point.is_empty() {
        part.mount_point.clone()
    } else {
        pick_available_drive_letter(&used, part.rule.drive_letter.as_deref())
    };
    let Some(letter) = extract_drive_root_letter(&target_mp) else {
        return json!({
            "success": false,
            "message": "Semua huruf drive Windows (D:–Z:) sedang terpakai. Lepaskan satu drive sebelum mount baru."
        });
    };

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

    let ro_notice = if dirty_ro_downgraded {
        " [DIRTY-GUARD: Otomatis dialihkan ke R/O aman karena unclean shutdown/dirty bit]"
    } else {
        ""
    };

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

            // Apply Read-Only kernel attribute only when enforcing RO/Write-Blocker or clearing an active RO state
            if mode != "rw" || part.read_only || part.rule.write_blocker {
                if let Err(e) = set_partition_readonly_attr(&part, mode != "rw") {
                    if write_blocker {
                        return json!({
                            "success": false,
                            "write_blocked": true,
                            "message": format!("DITOLAK (Write-Blocker/Forensic): Gagal mengunci atribut Read-Only kernel pada {}: {}", part.bsd_name, e)
                        });
                    }
                }
            }

            if !part.mounted {
                if let Err(err) = assign_native_drive_letter(&part, letter) {
                    log("ERROR", &format!("Gagal mount {} -> {}: {}", part.bsd_name, target_mp, err));
                    return json!({
                        "success": false,
                        "message": format!("Gagal mount {} ke {}: {}", part.bsd_name, target_mp, err)
                    });
                }
            }

            finalize_mount_bookkeeping(&part, &target_mp, &mode, true);
            log(
                "INFO",
                &format!(
                    "SUKSES mount {} {} ({}) di {}{}",
                    part.filesystem.to_uppercase(),
                    part.bsd_name,
                    mode.to_uppercase(),
                    target_mp,
                    ro_notice
                ),
            );
            json!({
                "success": true,
                "mount_point": target_mp,
                "mode": mode,
                "ro_fallback": dirty_ro_downgraded,
                "message": format!("Berhasil mount {} {} ({}) di {}{}", part.filesystem.to_uppercase(), part.resolved_name, mode.to_uppercase(), target_mp, ro_notice)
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
                if let Err(e) = set_partition_readonly_attr(&part, mode != "rw") {
                    if write_blocker {
                        return json!({
                            "success": false,
                            "write_blocked": true,
                            "message": format!("DITOLAK (Write-Blocker/Forensic): Gagal set RO pada {}: {}", part.bsd_name, e)
                        });
                    }
                }
                let ps = format!(
                    "Set-Partition -DiskNumber {} -PartitionNumber {} -NewDriveLetter '{}' -ErrorAction Stop",
                    part.disk_number, part.partition_number, letter
                );
                if let Ok(o) = hidden_command("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                    .output()
                {
                    if o.status.success() {
                        finalize_mount_bookkeeping(&part, &target_mp, &mode, true);
                        return json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": mode,
                            "ro_fallback": dirty_ro_downgraded,
                            "message": format!("Berhasil mount {} {} ({}) via Ext2Fsd di {}{}", part.filesystem.to_uppercase(), part.resolved_name, mode.to_uppercase(), target_mp, ro_notice)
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
                let safe_vol = sanitize_mount_option_value(&part.resolved_name);
                let opts = format!("{},volname={}", if mode == "rw" { "rw" } else { "ro" }, safe_vol);
                if let Ok(mut child) = hidden_command(&bin)
                    .args([&dev_arg, &format!("{}:", letter), "-o", &opts])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    if !matches!(child.try_wait(), Ok(Some(_))) {
                        register_winfsp_mount(&part, &target_mp, child.id(), "fuse2fs", &mode);
                        finalize_mount_bookkeeping(&part, &target_mp, &mode, false);
                        return json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": mode,
                            "ro_fallback": dirty_ro_downgraded,
                            "message": format!("Berhasil mount {} {} ({}) via WinFsp fuse2fs di {}{}", part.filesystem.to_uppercase(), part.resolved_name, mode.to_uppercase(), target_mp, ro_notice)
                        });
                    }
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
            let pool_target = part.fs_label.trim();
            if pool_target.is_empty()
                || !pool_target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return json!({
                    "success": false,
                    "message": format!(
                        "Nama ZFS pool pada {} tidak valid atau tidak terdeteksi ('{}'). Tolak blind `zpool import -a` demi keamanan pool lain.",
                        part.bsd_name, pool_target
                    )
                });
            }
            let mut args = vec!["import", "-f"];
            if mode != "rw" {
                args.push("-o");
                args.push("readonly=on");
            }
            args.push(pool_target);

            match hidden_command(zpool).args(&args).output() {
                Ok(o) if o.status.success() => {
                    record_native_mount(&part.gpt_uuid);
                    record_mount_sentinel(&part, pool_target, &mode);
                    invalidate_status_cache();
                    log("INFO", &format!("SUKSES import ZFS pool ({})", pool_target));
                    json!({
                        "success": true,
                        "mode": mode,
                        "ro_fallback": dirty_ro_downgraded,
                        "message": format!("Berhasil import ZFS pool {}{}", pool_target, ro_notice)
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
                let safe_vol = sanitize_mount_option_value(&part.resolved_name);
                let opts = format!("{},volname={}", if mode == "rw" { "rw" } else { "ro" }, safe_vol);
                if let Ok(mut child) = hidden_command(bin)
                    .args([&dev_arg, &format!("{}:", letter), "-o", &opts])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    if !matches!(child.try_wait(), Ok(Some(_))) {
                        register_winfsp_mount(&part, &target_mp, child.id(), "fuse-ufs", &mode);
                        finalize_mount_bookkeeping(&part, &target_mp, &mode, false);
                        return json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": mode,
                            "ro_fallback": dirty_ro_downgraded,
                            "message": format!("Berhasil mount UFS2 {} ({}) via WinFsp di {}{}", part.resolved_name, mode.to_uppercase(), target_mp, ro_notice)
                        });
                    }
                }
            }
            mount_via_whpx_bridge(&part, &target_mp, &mode)
        }

        // 5. Apple APFS (Strict Non-WSL: Paragon APFS / MacDrive R/W -> WinFsp apfs-fuse R/O -> QEMU WHPX Bridge)
        "apfs" => {
            let apfs_native_rw = engines
                .pointer("/apfs_engine/native_rw_capable")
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

            if apfs_native_rw {
                if let Err(e) = set_partition_readonly_attr(&part, mode != "rw") {
                    if write_blocker {
                        return json!({
                            "success": false,
                            "write_blocked": true,
                            "message": format!("DITOLAK (Write-Blocker/Forensic): Gagal set RO pada APFS {}: {}", part.bsd_name, e)
                        });
                    }
                }
                if !part.mounted {
                    if let Err(err) = assign_native_drive_letter(&part, letter) {
                        return json!({
                            "success": false,
                            "message": format!("Gagal mount APFS {} ke {}: {}", part.bsd_name, target_mp, err)
                        });
                    }
                }
                finalize_mount_bookkeeping(&part, &target_mp, &mode, true);
                return json!({
                    "success": true,
                    "mount_point": target_mp,
                    "mode": mode,
                    "ro_fallback": dirty_ro_downgraded,
                    "message": format!("Berhasil mount Apple APFS {} ({}) via Native Kernel Driver di {}{}", part.resolved_name, mode.to_uppercase(), target_mp, ro_notice)
                });
            }

            if let (Some(bin), true) = (apfs_fuse, winfsp) {
                if mode == "rw" {
                    log("WARN", "[APFS] apfs-fuse berjalan Strict Read-Only; mount dialihkan ke R/O demi keamanan metadata APFS.");
                }
                let dev_arg = format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number);
                let safe_vol = sanitize_mount_option_value(&part.resolved_name);
                let opts = format!("allow_other,volname={}", safe_vol);
                if let Ok(mut child) = hidden_command(&bin)
                    .args(["-o", &opts, &dev_arg, &format!("{}:", letter)])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    if !matches!(child.try_wait(), Ok(Some(_))) {
                        register_winfsp_mount(&part, &target_mp, child.id(), "apfs-fuse", "ro");
                        finalize_mount_bookkeeping(&part, &target_mp, "ro", false);
                        return json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": "ro",
                            "message": format!("Berhasil mount Apple APFS {} (RO) via WinFsp apfs-fuse di {}", part.resolved_name, target_mp)
                        });
                    }
                }
            }

            mount_via_whpx_bridge(&part, &target_mp, &mode)
        }

        // 6. Apple HFS+ / HFSX (Strict Non-WSL: Paragon/MacDrive Native R/W -> WHPX Bridge Open-Source R/W -> Apple Boot Camp AppleHFS.sys R/O)
        "hfs+" | "hfs" | "hfsx" => {
            let hfs_native_rw = engines
                .pointer("/hfs_engine/native_rw_capable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let apple_bootcamp = engines
                .pointer("/hfs_engine/apple_bootcamp_driver")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if hfs_native_rw || (apple_bootcamp && mode != "rw") {
                let effective_mode = if hfs_native_rw { mode.as_str() } else { "ro" };
                if let Err(e) = set_partition_readonly_attr(&part, effective_mode != "rw") {
                    if write_blocker {
                        return json!({
                            "success": false,
                            "write_blocked": true,
                            "message": format!("DITOLAK (Write-Blocker/Forensic): Gagal set RO pada HFS+ {}: {}", part.bsd_name, e)
                        });
                    }
                }
                if !part.mounted {
                    if let Err(err) = assign_native_drive_letter(&part, letter) {
                        return json!({
                            "success": false,
                            "message": format!("Gagal mount Apple HFS+ {} ke {}: {}", part.bsd_name, target_mp, err)
                        });
                    }
                }
                finalize_mount_bookkeeping(&part, &target_mp, effective_mode, true);
                return json!({
                    "success": true,
                    "mount_point": target_mp,
                    "mode": effective_mode,
                    "ro_fallback": dirty_ro_downgraded,
                    "message": format!(
                        "Berhasil mount Apple HFS+ {} ({}) via {} di {}{}",
                        part.resolved_name,
                        effective_mode.to_uppercase(),
                        if hfs_native_rw { "Native HFS+ Kernel Driver" } else { "Apple Boot Camp (AppleHFS.sys)" },
                        target_mp,
                        ro_notice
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
        let out = hidden_command("powershell.exe")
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
                finalize_mount_bookkeeping(part, target_mp, mode, false);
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

    if part.is_host_os_drive || extract_drive_root_letter(&part.mount_point) == Some('C') {
        return json!({
            "success": false,
            "message": format!("DILINDUNGI: Partisi sistem aktif Windows ({}) tidak boleh di-unmount.", part.mount_point)
        });
    }

    let tracked_winfsp = has_tracked_winfsp_mount(&part);
    let tracked_whpx = has_tracked_whpx_mount(&part);
    if !part.mounted && !tracked_winfsp && !tracked_whpx {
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

    // 1. Pre-unmount junk cleanup (strictly skipped if Write-Blocker, Forensic Profile, Read-Only, or global toggle OFF)
    let cfg = load_config();
    let forensic_profile = cfg
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    if (cfg.global_settings.anti_windows_junk && cfg.global_settings.anti_macos_junk)
        && !part.rule.write_blocker
        && !forensic_profile
        && part.read_write
    {
        clean_windows_junk(&mp);
    }

    // 2. Flush filesystem cache buffers (plus kernel lock & dismount when forcing/native eject)
    flush_and_dismount_volume(&mp, &part.volume_guid_path, force || (!tracked_winfsp && !tracked_whpx));

    // 3. Check locks first if not forcing (native mounts only; WinFsp/WHPX teardown handles processes)
    if !force && !tracked_winfsp && !tracked_whpx && !mp.is_empty() {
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
            let pool_name = part.fs_label.trim();
            if !pool_name.is_empty()
                && pool_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                let _ = hidden_command(zpool).args(["export", pool_name]).output();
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
    if !ok && !mp.is_empty() {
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
    if !ok && !mp.is_empty() {
        let quoted_mp = ps_single_quote(&mp).unwrap_or_else(|_| "''".to_string());
        let ps = format!(
            "Remove-PartitionAccessPath -DiskNumber {} -PartitionNumber {} -AccessPath {} -ErrorAction Stop",
            part.disk_number, part.partition_number, quoted_mp
        );
        let out = hidden_command("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output();
        ok = match out {
            Ok(ref o) if o.status.success() => true,
            _ if force && extract_drive_root_letter(&mp).is_some() => hidden_command("mountvol.exe")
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
        remove_native_mount(&part.gpt_uuid);
        clear_mount_sentinel(&part.gpt_uuid);
        clear_crash_guard_uuid(&part.gpt_uuid);
        let sym = part.rule.symlink_path.trim();
        if !sym.is_empty() {
            let exp = expand_user_path(sym);
            let _ = remove_junction_or_symlink(&exp);
        }
        if let Some(letter) = extract_drive_root_letter(&mp) {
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

fn is_protected_from_bulk_ops(part: &PartitionInfo) -> bool {
    part.is_host_os_drive
        || part.is_system_partition
        || extract_drive_root_letter(&part.mount_point) == Some('C')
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
        if is_protected_from_bulk_ops(&part) {
            continue;
        }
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

    // 0. Flush all dirty R/W buffers across managed partitions & mounted virtual disks first
    flush_active_rw_volumes();

    let parts = scan_partitions(true);
    let mut results = Vec::new();

    // Cleanly stop & flush all active WHPX Micro-Linux Bridge VMs (QMP ACPI powerdown -> sync + umount)
    unmount_all_whpx_bridges();

    // Unmount all active mounted virtual disks / archives / CoW overlays safely
    let image_results = crate::images::unmount_all_mounted_images(shutdown_mode);

    // Export OpenZFS pools belonging to scanned non-system ZFS partitions if installed
    if let Some(zpool) = detect_engines(false)
        .pointer("/zfs_engine/binary")
        .and_then(|v| v.as_str())
    {
        for zp in parts.iter().filter(|p| p.filesystem == "zfs") {
            let pool_name = zp.fs_label.trim();
            if !pool_name.is_empty()
                && pool_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                let _ = hidden_command(zpool).args(["export", pool_name]).output();
            }
        }
    }

    for part in parts {
        if is_protected_from_bulk_ops(&part) {
            continue;
        }
        let is_foreign_fs = !matches!(
            part.filesystem.as_str(),
            "ntfs" | "refs" | "exfat" | "fat32" | "fat16" | "fat12"
        );
        let managed = is_tracked_native_mount(&part.gpt_uuid)
            || has_tracked_winfsp_mount(&part)
            || has_tracked_whpx_mount(&part)
            || is_foreign_fs;
        if !part.mounted && !has_tracked_winfsp_mount(&part) && !has_tracked_whpx_mount(&part) {
            continue;
        }
        // Only dismount volumes explicitly managed by UniMount or foreign OS partitions (never unmount unrelated Windows D:\ data drives!)
        if !managed {
            continue;
        }
        let res = unmount_partition(&part.gpt_uuid, shutdown_mode);
        results.push(json!({
            "bsd_name": part.bsd_name,
            "mount_point": part.mount_point,
            "result": res
        }));
    }

    clear_all_mount_sentinels();

    log(
        "INFO",
        if shutdown_mode {
            "[PRESHUTDOWN-GUARD] Semua partisi & image non-OS telah di-flush & unmount bersih. Windows aman untuk shutdown/restart."
        } else {
            "Semua partisi & image yang dikelola selesai di-unmount."
        },
    );

    json!({
        "success": true,
        "results": results,
        "image_results": image_results,
        "message": format!("Berhasil melepas {} partisi & {} image dengan aman.", results.len(), image_results.len())
    })
}

pub fn set_symlink_pin(uuid: &str, symlink_path: &str) -> Value {
    let Some(part) = find_partition(uuid, false) else {
        return json!({ "success": false, "message": format!("Partisi '{}' tidak ditemukan.", uuid) });
    };

    let new_sym = symlink_path.trim().to_string();
    if !new_sym.is_empty() {
        let exp_check = expand_user_path(&new_sym);
        if let Err(e) = validate_symlink_pin_path(&new_sym, &exp_check) {
            return json!({ "success": false, "message": e });
        }
    }

    let old_sym = part.rule.symlink_path.trim().to_string();
    if !old_sym.is_empty() && old_sym != new_sym {
        let _ = remove_junction_or_symlink(&expand_user_path(&old_sym));
    }

    let part_uuid = part.gpt_uuid.clone();
    let part_fs = part.filesystem.clone();
    let new_sym_clone = new_sym.clone();
    if let Err(e) = crate::config::update_config(|cfg| {
        let mut rule = cfg
            .partition_rules
            .get(&part_uuid)
            .cloned()
            .unwrap_or_else(|| part.rule.clone());
        rule.gpt_uuid = part_uuid.clone();
        rule.filesystem = part_fs.clone();
        rule.symlink_path = new_sym_clone.clone();
        cfg.partition_rules.insert(part_uuid.clone(), rule);
    }) {
        return json!({ "success": false, "message": e });
    }
    invalidate_status_cache();

    if !new_sym.is_empty() && part.mounted && !part.mount_point.is_empty() {
        let exp = expand_user_path(&new_sym);
        if let Some(parent) = exp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::symlink_metadata(&exp).is_ok() {
            if let Err(e) = remove_junction_or_symlink(&exp) {
                return json!({
                    "success": false,
                    "message": format!("Symlink pin disimpan, tapi path tujuan sudah ada dan bukan symlink: {}", e)
                });
            }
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

#[cfg(test)]
mod tests {
    use super::is_protected_from_bulk_ops;
    use crate::models::{PartitionInfo, PartitionRule};

    fn dummy_part(system: bool, host_os: bool, mp: &str) -> PartitionInfo {
        PartitionInfo {
            bsd_name: "disk0p1".to_string(),
            device_node: String::new(),
            disk_number: 0,
            partition_number: 1,
            gpt_uuid: "TEST-UUID".to_string(),
            volume_uuid: String::new(),
            volume_guid_path: String::new(),
            content_type: String::new(),
            gpt_name: String::new(),
            fs_label: String::new(),
            filesystem: "ntfs".to_string(),
            resolved_name: "TEST".to_string(),
            naming_source: String::new(),
            size_bytes: 1024,
            free_bytes: 512,
            mounted: !mp.is_empty(),
            mount_point: mp.to_string(),
            target_mount_point: String::new(),
            read_only: false,
            read_write: true,
            is_system_partition: system,
            is_host_os_drive: host_os,
            internal: true,
            encrypted: false,
            encryption_type: None,
            superblock_state: "clean".to_string(),
            smart_health: None,
            smart_temp_c: None,
            driver: None,
            engine_label: "Native".to_string(),
            apple_ro_trap: false,
            rule: PartitionRule::default(),
        }
    }

    #[test]
    fn bulk_ops_skip_system_and_host_os_partitions() {
        assert!(is_protected_from_bulk_ops(&dummy_part(true, false, "")));
        assert!(is_protected_from_bulk_ops(&dummy_part(false, true, "C:\\")));
        assert!(is_protected_from_bulk_ops(&dummy_part(false, false, "C:\\")));
        assert!(!is_protected_from_bulk_ops(&dummy_part(false, false, "D:\\")));
        assert!(!is_protected_from_bulk_ops(&dummy_part(false, false, "")));
    }

    #[test]
    fn unclean_shutdown_sentinel_triggers_crash_guard_for_rw_mounts() {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("UNIMOUNT_DATA_DIR", dir.path());

        let mut p_rw = dummy_part(false, false, "E:\\");
        p_rw.gpt_uuid = "CRASH-TEST-RW-UUID".to_string();
        super::record_mount_sentinel(&p_rw, "E:\\", "rw");

        let mut p_ro = dummy_part(false, false, "F:\\");
        p_ro.gpt_uuid = "CRASH-TEST-RO-UUID".to_string();
        super::record_mount_sentinel(&p_ro, "F:\\", "ro");

        super::recover_from_unclean_shutdown();
        assert!(super::is_crash_guarded_uuid("CRASH-TEST-RW-UUID"));
        assert!(!super::is_crash_guarded_uuid("CRASH-TEST-RO-UUID"));
        assert!(super::load_sentinel_unlocked().is_empty());

        super::clear_crash_guard_uuid("CRASH-TEST-RW-UUID");
        assert!(!super::is_crash_guarded_uuid("CRASH-TEST-RW-UUID"));
    }
}

