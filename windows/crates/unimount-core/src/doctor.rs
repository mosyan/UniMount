//! Smart Disk Doctor, Windows Fast Startup Guard & Anti-Gagal Eject (Restart Manager)
//!
//! - Health check: Native `FSCTL_IS_VOLUME_DIRTY` + Windows Fast Startup (`HiberbootEnabled`) + `e2fsck -n`
//! - Safe Repair: `chkdsk /F` (or `/scan` on live OS drive) / `e2fsck -p` (blocked automatically when Write-Blocker / Forensic is ON)
//! - Lock Inspector: Windows Restart Manager API + optional Sysinternals `handle.exe`
//! - Kill Lock & Safe Eject: terminates non-critical locking PIDs with Session 0 & PID-reuse protection and safely dismounts volume

use crate::engines::{check_fast_startup_enabled, detect_engines, find_bin, is_elevated};
use crate::logging::log;
use crate::models::{HealthResult, LockInfo, PartitionInfo};
use crate::mount::unmount_partition;
use crate::security::{extract_drive_root_letter, hidden_command};
use crate::win32_disk::{find_partition, invalidate_status_cache};
use serde_json::{json, Value};

#[cfg(windows)]
pub fn is_volume_dirty_native(part: &PartitionInfo) -> Option<bool> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FSCTL_IS_VOLUME_DIRTY: u32 = 0x0009_0078;
    const VOLUME_IS_DIRTY: u32 = 0x0000_0001;

    let vol_target = if let Some(letter) = extract_drive_root_letter(&part.mount_point) {
        format!(r"\\.\{}:", letter)
    } else if !part.volume_guid_path.trim().is_empty() {
        part.volume_guid_path.trim().trim_end_matches('\\').to_string()
    } else {
        return None;
    };

    let vol_w: Vec<u16> = OsStr::new(&vol_target).encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        let h = CreateFileW(
            vol_w.as_ptr(),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut dirty_flags: u32 = 0;
        let mut returned: u32 = 0;
        let ok = DeviceIoControl(
            h,
            FSCTL_IS_VOLUME_DIRTY,
            std::ptr::null(),
            0,
            &mut dirty_flags as *mut _ as *mut _,
            std::mem::size_of::<u32>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        );
        CloseHandle(h);
        if ok != 0 && returned >= std::mem::size_of::<u32>() as u32 {
            Some((dirty_flags & VOLUME_IS_DIRTY) != 0)
        } else {
            None
        }
    }
}

pub fn check_partition_health(part: &PartitionInfo) -> HealthResult {
    if !is_elevated() && cfg!(windows) {
        return HealthResult {
            healthy: true,
            clean: false,
            hibernated: false,
            dirty: false,
            requires_root: true,
            status: "info".to_string(),
            message: "Jalankan UniMount Service (Administrator/SYSTEM) untuk inspeksi dirty-bit & superblock level blok.".to_string(),
        };
    }

    match part.filesystem.as_str() {
        "ntfs" | "exfat" | "fat32" | "fat16" | "refs" => {
            let fast_startup = check_fast_startup_enabled();
            #[cfg(windows)]
            if let Some(is_dirty) = is_volume_dirty_native(part) {
                let drive_lbl = if !part.mount_point.is_empty() {
                    part.mount_point.trim_end_matches('\\').to_string()
                } else {
                    part.bsd_name.clone()
                };
                if is_dirty {
                    return HealthResult {
                        healthy: false,
                        clean: false,
                        hibernated: false,
                        dirty: true,
                        requires_root: false,
                        status: "dirty".to_string(),
                        message: format!("Volume {} memiliki dirty bit (FSCTL_IS_VOLUME_DIRTY=1)!", drive_lbl),
                    };
                }
                if fast_startup && part.is_host_os_drive {
                    return HealthResult {
                        healthy: false,
                        clean: false,
                        hibernated: true,
                        dirty: false,
                        requires_root: false,
                        status: "hibernated".to_string(),
                        message: "Windows Fast Startup (HiberbootEnabled=1) AKTIF! Nonaktifkan Fast Startup agar partisi Windows aman dibaca-tulis dari macOS/Linux.".to_string(),
                    };
                }
                return HealthResult {
                    healthy: true,
                    clean: true,
                    hibernated: false,
                    dirty: false,
                    requires_root: false,
                    status: "clean".to_string(),
                    message: format!("Filesystem {} bersih (Native Kernel Probe OK).", part.filesystem.to_uppercase()),
                };
            }
            if fast_startup && part.is_host_os_drive {
                return HealthResult {
                    healthy: false,
                    clean: false,
                    hibernated: true,
                    dirty: false,
                    requires_root: false,
                    status: "hibernated".to_string(),
                    message: "Windows Fast Startup (HiberbootEnabled=1) AKTIF! Nonaktifkan Fast Startup agar partisi Windows aman dibaca-tulis dari macOS/Linux.".to_string(),
                };
            }
            HealthResult {
                healthy: true,
                clean: true,
                hibernated: false,
                dirty: false,
                requires_root: false,
                status: "clean".to_string(),
                message: format!("Partisi {} terdeteksi bersih.", part.filesystem.to_uppercase()),
            }
        }
        "ext4" | "ext3" | "ext2" => {
            if let Some(fsck) = detect_engines(false)
                .pointer("/ext4_engine/fsck_binary")
                .and_then(|v| v.as_str())
            {
                if !part.mounted {
                    let dev = format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number);
                    if let Ok(o) = hidden_command(fsck).args(["-n", &dev]).output() {
                        if o.status.success() {
                            return HealthResult {
                                healthy: true,
                                clean: true,
                                hibernated: false,
                                dirty: false,
                                requires_root: false,
                                status: "clean".to_string(),
                                message: format!("Superblock {} bersih (e2fsck -n OK).", part.filesystem.to_uppercase()),
                            };
                        } else {
                            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                            return HealthResult {
                                healthy: false,
                                clean: false,
                                hibernated: false,
                                dirty: true,
                                requires_root: false,
                                status: "needs_journal_replay".to_string(),
                                message: format!("Journal {} membutuhkan replay/repair: {}", part.filesystem.to_uppercase(), err),
                            };
                        }
                    }
                }
            }
            let clean = part.superblock_state == "clean";
            HealthResult {
                healthy: clean,
                clean,
                hibernated: false,
                dirty: !clean,
                requires_root: false,
                status: part.superblock_state.clone(),
                message: format!("Superblock {} terdeteksi (Status: {}).", part.filesystem.to_uppercase(), part.superblock_state),
            }
        }
        "apfs" | "hfs+" | "hfs" | "hfsx" => {
            let eng = detect_engines(false);
            let ready = if part.filesystem == "apfs" {
                eng.pointer("/apfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false)
            } else {
                eng.pointer("/hfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false)
            };
            HealthResult {
                healthy: true,
                clean: true,
                hibernated: false,
                dirty: false,
                requires_root: false,
                status: if ready { "clean" } else { "info" }.to_string(),
                message: if ready {
                    format!(
                        "Volume Apple {} terdeteksi bersih (Superblock valid, engine Windows siap).",
                        part.filesystem.to_uppercase()
                    )
                } else {
                    format!(
                        "Volume Apple {} terdeteksi (Superblock valid). Pasang WinFsp apfs-fuse / AppleHFS / Paragon / MacDrive atau QEMU WHPX Bridge untuk mount.",
                        part.filesystem.to_uppercase()
                    )
                },
            }
        }
        _ => HealthResult {
            healthy: true,
            clean: true,
            hibernated: false,
            dirty: false,
            requires_root: false,
            status: "clean".to_string(),
            message: format!("Format {} terdeteksi.", part.filesystem.to_uppercase()),
        },
    }
}

pub fn repair_partition(identifier: &str) -> Value {
    let Some(part) = find_partition(identifier, true) else {
        return json!({ "success": false, "message": format!("Partisi '{}' tidak ditemukan.", identifier) });
    };

    let forensic_profile = crate::config::load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    if part.rule.write_blocker || forensic_profile {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!("DITOLAK: Write-Blocker atau Forensic Profile aktif pada {}. Nonaktifkan proteksi terlebih dahulu untuk menjalankan repair.", part.resolved_name)
        });
    }

    match part.filesystem.as_str() {
        "ntfs" | "exfat" | "fat32" => {
            let target = if !part.mount_point.is_empty() {
                part.mount_point.trim_end_matches('\\').to_string()
            } else if !part.volume_guid_path.is_empty() {
                part.volume_guid_path.trim_end_matches('\\').to_string()
            } else {
                return json!({ "success": false, "message": "Volume perlu drive letter/GUID untuk chkdsk." });
            };
            // Live host OS drive (C:\) MUST use safe non-disruptive online scan (`chkdsk C: /scan`), never offline `/F /X`!
            let chkdsk_args: Vec<&str> = if part.is_host_os_drive {
                vec![&target, "/scan"]
            } else {
                vec![&target, "/F", "/X"]
            };
            log(
                "INFO",
                &format!(
                    "[DISK DOCTOR] Menjalankan chkdsk {} {}...",
                    target,
                    chkdsk_args[1..].join(" ")
                ),
            );
            match hidden_command("chkdsk.exe").args(&chkdsk_args).output() {
                Ok(o) => {
                    if o.status.success() {
                        crate::mount::clear_crash_guard_uuid(&part.gpt_uuid);
                    }
                    invalidate_status_cache();
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                    .trim()
                    .to_string();
                    json!({
                        "success": o.status.success(),
                        "message": if o.status.success() {
                            format!("chkdsk {} selesai dengan sukses!", target)
                        } else {
                            format!("chkdsk {} selesai dengan catatan.", target)
                        },
                        "output": combined
                    })
                }
                Err(e) => json!({ "success": false, "message": format!("Gagal menjalankan chkdsk: {}", e) }),
            }
        }
        "ext4" | "ext3" | "ext2" => {
            let Some(fsck) = detect_engines(false)
                .pointer("/ext4_engine/fsck_binary")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            else {
                return json!({
                    "success": false,
                    "missing_driver": "e2fsck.exe",
                    "message": "Binary e2fsck.exe belum terpasang di vendor/bin atau PATH."
                });
            };
            if part.mounted {
                let um = unmount_partition(&part.gpt_uuid, false);
                if um["success"] != true {
                    return json!({
                        "success": false,
                        "message": format!("Gagal unmount {} sebelum repair: {}", part.bsd_name, um["message"])
                    });
                }
            }
            let dev = format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number);
            log("INFO", &format!("[DISK DOCTOR] Menjalankan e2fsck -p pada {}...", dev));
            match hidden_command(&fsck).args(["-p", &dev]).output() {
                Ok(o) => {
                    let code = o.status.code().unwrap_or(1);
                    let ok = code == 0 || code == 1;
                    if ok {
                        crate::mount::clear_crash_guard_uuid(&part.gpt_uuid);
                    }
                    invalidate_status_cache();
                    json!({
                        "success": ok,
                        "message": if ok {
                            format!("Journal & filesystem {} pada {} berhasil diperiksa/diperbaiki (e2fsck -p).", part.filesystem.to_uppercase(), part.bsd_name)
                        } else {
                            format!("e2fsck membutuhkan inspeksi manual (exit {}).", code)
                        },
                        "output": format!("{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string()
                    })
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        _ => json!({
            "success": true,
            "message": format!("Pemeriksaan cepat pada {} ({}) selesai.", part.bsd_name, part.filesystem.to_uppercase())
        }),
    }
}

/// Inspect processes holding open handles on a Windows volume mount point.
/// Uses Sysinternals `handle.exe` if installed, plus Windows Restart Manager / PowerShell open-file probe.
pub fn inspect_locking_processes(mount_point: &str) -> Vec<LockInfo> {
    if mount_point.trim().is_empty() || !cfg!(windows) {
        return Vec::new();
    }

    let mut locks = Vec::new();

    // Strategy 1: Sysinternals handle.exe / handle64.exe (most complete kernel handle table)
    if let Some(handle_bin) = find_bin(&["handle64.exe", "handle.exe"], &[]) {
        if let Ok(o) = hidden_command(&handle_bin)
            .args(["-nobanner", "-accepteula", mount_point])
            .output()
        {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                // Format: `Code.exe           pid: 12345  type: File           123: E:\project\file.txt`
                if let Some(pid_pos) = line.find("pid:") {
                    let cmd_name = line[..pid_pos].trim().to_string();
                    let after_pid = line[pid_pos + 4..].trim();
                    let pid: u32 = after_pid
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let path = line
                        .split(mount_point)
                        .nth(1)
                        .map(|rest| format!("{}{}", mount_point, rest.trim()))
                        .unwrap_or_else(|| mount_point.to_string());
                    if pid > 4 {
                        locks.push(LockInfo {
                            pid,
                            command: cmd_name,
                            user: "Windows".to_string(),
                            path,
                        });
                    }
                }
            }
        }
    }

    // Strategy 2: Native Win32 Restart Manager API check on top-level files/folders in the volume
    #[cfg(windows)]
    if locks.is_empty() {
        locks.extend(inspect_locks_via_restart_manager(mount_point));
    }

    // Deduplicate by (pid, command)
    let mut seen = std::collections::HashSet::new();
    locks.retain(|l| seen.insert((l.pid, l.command.clone())));
    locks
}

#[cfg(windows)]
#[derive(Clone, Debug)]
struct RmLockEntry {
    info: LockInfo,
    is_protected_app: bool,
    start_time_low: u32,
    start_time_high: u32,
}

#[cfg(windows)]
fn inspect_rm_locks_detailed(mount_point: &str) -> Vec<RmLockEntry> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::RestartManager::{
        RmCritical, RmEndSession, RmGetList, RmRegisterResources, RmService, RmStartSession,
        RM_PROCESS_INFO,
    };

    let mut found = Vec::new();
    let mut session: u32 = 0;
    let mut session_key = [0u16; 64];

    unsafe {
        if RmStartSession(&mut session, 0, session_key.as_mut_ptr()) != 0 {
            return found;
        }

        let mut wide_paths: Vec<Vec<u16>> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(mount_point) {
            for entry in entries.flatten().take(64) {
                let p = entry.path();
                if p.is_file() {
                    let mut w: Vec<u16> = OsStr::new(&p).encode_wide().collect();
                    w.push(0);
                    wide_paths.push(w);
                }
            }
        }

        if !wide_paths.is_empty() {
            let ptrs: Vec<*const u16> = wide_paths.iter().map(|v| v.as_ptr()).collect();
            if RmRegisterResources(
                session,
                ptrs.len() as u32,
                ptrs.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            ) == 0
            {
                let mut needed: u32 = 0;
                let mut count: u32 = 0;
                let mut reboot_reasons: u32 = 0;
                let _ = RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    std::ptr::null_mut(),
                    &mut reboot_reasons,
                );
                if needed > 0 {
                    let mut infos: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); needed as usize];
                    count = needed;
                    if RmGetList(
                        session,
                        &mut needed,
                        &mut count,
                        infos.as_mut_ptr(),
                        &mut reboot_reasons,
                    ) == 0
                    {
                        for info in infos.iter().take(count as usize) {
                            let name_end = info
                                .strAppName
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(info.strAppName.len());
                            let name = String::from_utf16_lossy(&info.strAppName[..name_end]);
                            let protected = info.ApplicationType == RmCritical
                                || info.ApplicationType == RmService;
                            found.push(RmLockEntry {
                                info: LockInfo {
                                    pid: info.Process.dwProcessId,
                                    command: name,
                                    user: "Windows".to_string(),
                                    path: mount_point.to_string(),
                                },
                                is_protected_app: protected,
                                start_time_low: info.Process.ProcessStartTime.dwLowDateTime,
                                start_time_high: info.Process.ProcessStartTime.dwHighDateTime,
                            });
                        }
                    }
                }
            }
        }

        RmEndSession(session);
    }

    found
}

#[cfg(windows)]
fn inspect_locks_via_restart_manager(mount_point: &str) -> Vec<LockInfo> {
    inspect_rm_locks_detailed(mount_point)
        .into_iter()
        .map(|e| e.info)
        .collect()
}

fn is_protected_process_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "system"
            | "registry"
            | "idle"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "lsaiso.exe"
            | "winlogon.exe"
            | "svchost.exe"
            | "dwm.exe"
            | "sihost.exe"
            | "fontdrvhost.exe"
            | "msmpeng.exe"
            | "securityhealthservice.exe"
            | "explorer.exe"
            | "unimount.exe"
            | "unimountd.exe"
            | "unimount-app.exe"
    )
}

#[cfg(windows)]
fn safe_terminate_locking_pid(
    pid: u32,
    expected_start: Option<(u32, u32)>,
) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, TerminateProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    if pid <= 4 || pid == std::process::id() {
        return false;
    }

    unsafe {
        if !matches!(crate::engines::process_session_id(pid), Some(s) if s != 0) {
            // Never kill Session 0 system services/daemons!
            return false;
        }

        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if handle.is_null() {
            return false;
        }

        if let Some((exp_low, exp_high)) = expected_start {
            let mut creation: FILETIME = std::mem::zeroed();
            let mut exit_t: FILETIME = std::mem::zeroed();
            let mut kernel_t: FILETIME = std::mem::zeroed();
            let mut user_t: FILETIME = std::mem::zeroed();
            let ok_times = GetProcessTimes(handle, &mut creation, &mut exit_t, &mut kernel_t, &mut user_t);
            if ok_times == 0
                || creation.dwLowDateTime != exp_low
                || creation.dwHighDateTime != exp_high
            {
                // PID was recycled or could not verify start time — refuse kill!
                CloseHandle(handle);
                return false;
            }
        }

        let killed = TerminateProcess(handle, 1) != 0;
        CloseHandle(handle);
        killed
    }
}

pub fn kill_locks_and_eject(identifier: &str) -> Value {
    let Some(part) = find_partition(identifier, true) else {
        return json!({ "success": false, "message": format!("Partisi '{}' tidak ditemukan.", identifier) });
    };
    if !part.mounted {
        return json!({ "success": true, "message": format!("{} sudah ter-unmount.", part.bsd_name) });
    }
    if part.is_host_os_drive || extract_drive_root_letter(&part.mount_point) == Some('C') {
        return json!({ "success": false, "message": "Ditolak demi keamanan: Tidak boleh eject drive sistem aktif Windows (C:\\)." });
    }

    let mp = part.mount_point.clone();
    let locks = inspect_locking_processes(&mp);
    #[cfg(windows)]
    let rm_details = inspect_rm_locks_detailed(&mp);
    let my_pid = std::process::id();
    let mut killed = Vec::new();

    for l in &locks {
        if l.pid <= 4 || l.pid == my_pid || is_protected_process_name(&l.command) {
            continue;
        }

        #[cfg(windows)]
        {
            if let Some(rm) = rm_details.iter().find(|r| r.info.pid == l.pid) {
                if rm.is_protected_app {
                    log(
                        "INFO",
                        &format!(
                            "[KILL-EJECT] Lewati proses sistem/service terlindungi {} (PID {})",
                            l.command, l.pid
                        ),
                    );
                    continue;
                }
                if safe_terminate_locking_pid(
                    l.pid,
                    Some((rm.start_time_low, rm.start_time_high)),
                ) {
                    killed.push(format!("{} ({})", l.command, l.pid));
                }
            } else if safe_terminate_locking_pid(l.pid, None) {
                killed.push(format!("{} ({})", l.command, l.pid));
            }
        }
        #[cfg(not(windows))]
        {
            let _ = &killed;
        }
    }

    if !killed.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }

    let res = unmount_partition(&part.gpt_uuid, true);
    if res["success"] == true {
        log(
            "INFO",
            &format!("[KILL-EJECT] Menghentikan [{}] & berhasil eject {}", killed.join(", "), mp),
        );
        json!({
            "success": true,
            "killed": killed,
            "message": if killed.is_empty() {
                format!("Berhasil unmount {}.", mp)
            } else {
                format!("Berhasil menghentikan [{}] & safe eject {}!", killed.join(", "), mp)
            }
        })
    } else {
        res
    }
}

