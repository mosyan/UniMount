//! Strict Non-WSL Windows Engine & Driver Availability Detector
//!
//! Zero WSL2 dependency: detects WinFsp, Ext2Fsd/fuse2fs, WinBtrfs, fuse-ufs,
//! OpenZFS on Windows, QEMU WHPX Micro-Linux Bridge, VeraCrypt, native BitLocker,
//! VirtDisk, ImDisk/Arsenal Image Mounter, built-in tar.exe (bsdtar), 7-Zip, DISM/wimlib,
//! and forensic tools (libewf, afflib, chdman).

use crate::config::daemon_pid_path;
use once_cell::sync::Lazy;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ENGINES_CACHE: Lazy<Mutex<Option<(Instant, Value)>>> = Lazy::new(|| Mutex::new(None));
static IMG_ENGINES_CACHE: Lazy<Mutex<Option<(Instant, Value)>>> = Lazy::new(|| Mutex::new(None));
static SERVICE_STATUS_CACHE: Lazy<Mutex<Option<(Instant, (bool, bool))>>> =
    Lazy::new(|| Mutex::new(None));

pub fn system_root_dir() -> PathBuf {
    std::env::var("SystemRoot")
        .or_else(|_| std::env::var("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows"))
}

pub fn program_files_dir() -> PathBuf {
    std::env::var("ProgramW6432")
        .or_else(|_| std::env::var("ProgramFiles"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Program Files"))
}

pub fn program_files_x86_dir() -> PathBuf {
    std::env::var("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Program Files (x86)"))
}

pub fn system32_dir() -> PathBuf {
    let sysroot = system_root_dir();
    let sysnative = sysroot.join("Sysnative");
    if sysnative.is_dir() {
        sysnative
    } else {
        sysroot.join("System32")
    }
}

pub fn sys_driver_path(driver_file: &str) -> PathBuf {
    system32_dir().join("drivers").join(driver_file)
}

pub fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
        };
        let to_w = |s: &str| -> Vec<u16> {
            let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
            v.push(0);
            v
        };
        let key_w = to_w(subkey);
        let val_w = to_w(value_name);
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                &mut data as *mut _ as *mut _,
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            return Some(data);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey, value_name);
    }
    None
}

pub fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
        };
        let to_w = |s: &str| -> Vec<u16> {
            let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
            v.push(0);
            v
        };
        let key_w = to_w(subkey);
        let val_w = to_w(value_name);
        let mut buf = vec![0u16; 1024];
        let mut size: u32 = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS && size >= 2 {
            let chars = (size as usize / 2).saturating_sub(1);
            let s = String::from_utf16_lossy(&buf[..chars.min(buf.len())])
                .trim_end_matches('\0')
                .to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey, value_name);
    }
    None
}

pub fn is_process_running_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE
        }
    }
    #[cfg(not(windows))]
    {
        std::path::Path::new(&format!("/proc/{}", pid)).exists()
    }
}

pub fn process_session_id(pid: u32) -> Option<u32> {
    #[cfg(windows)]
    {
        extern "system" {
            fn ProcessIdToSessionId(dwprocessid: u32, psessionid: *mut u32) -> i32;
        }
        let mut session_id: u32 = 0;
        let ok = unsafe { ProcessIdToSessionId(pid, &mut session_id) };
        if ok != 0 {
            return Some(session_id);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
    }
    None
}

pub fn running_in_session_zero() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;
        let pid = unsafe { GetCurrentProcessId() };
        return process_session_id(pid) == Some(0);
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn project_root() -> PathBuf {
    if !running_in_session_zero() {
        if let Ok(root) = std::env::var("UNIMOUNT_ROOT") {
            if !root.trim().is_empty() && Path::new(root.trim()).is_dir() {
                return PathBuf::from(root.trim());
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // CLI lives in `<INSTALLFOLDER>\bin\unimount.exe` while scripts/icons sit in `<INSTALLFOLDER>\`
            if dir.file_name().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("bin")).unwrap_or(false) {
                if let Some(parent) = dir.parent() {
                    if parent.join("scripts").is_dir() || parent.join("UniMount.exe").is_file() {
                        return parent.to_path_buf();
                    }
                }
            }
            if dir.join("scripts").is_dir() || dir.join("icons").is_dir() {
                return dir.to_path_buf();
            }
            if let Some(reg_path) = read_hklm_string(r"SOFTWARE\Mosyans\UniMount", "InstallPath") {
                let rp = PathBuf::from(reg_path.trim().trim_end_matches('\\'));
                if rp.is_dir() {
                    return rp;
                }
            }
            return dir.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn find_bin(names: &[&str], extra_dirs: &[&str]) -> Option<String> {
    let root = project_root();
    let pf = program_files_dir();
    let pf86 = program_files_x86_dir();
    let sys32 = system32_dir();
    let as_system = running_in_session_zero();

    let mut dirs: Vec<PathBuf> = Vec::new();
    for d in extra_dirs {
        dirs.push(PathBuf::from(d));
    }

    dirs.extend([
        root.join("vendor").join("bin"),
        root.join("bin"),
        pf.join("UniMount").join("vendor").join("bin"),
        pf.join("UniMount").join("bin"),
        pf86.join("WinFsp").join("bin"),
        pf.join("WinFsp").join("bin"),
        pf.join("qemu"),
        pf.join("7-Zip"),
        pf86.join("7-Zip"),
        pf.join("VeraCrypt"),
        pf.join("OpenZFS On Windows"),
        pf.join("Arsenal-Image-Mounter-CLI"),
        pf.join("ImDisk"),
        pf.join("smartmontools").join("bin"),
        pf.join("wimlib"),
        pf.join("e2fsprogs").join("sbin"),
        pf.join("e2fsprogs").join("bin"),
        sys32.clone(),
    ]);

    if let Ok(path_var) = std::env::var("PATH") {
        let sys_low = system_root_dir().to_string_lossy().to_lowercase();
        let pf_low = pf.to_string_lossy().to_lowercase();
        let pf86_low = pf86.to_string_lossy().to_lowercase();
        for p in std::env::split_paths(&path_var) {
            if as_system {
                let p_low = p.to_string_lossy().to_lowercase();
                // Running as LocalSystem: only search PATH entries under trusted root-owned dirs
                let trusted = p_low.starts_with(&sys_low)
                    || p_low.starts_with(&pf_low)
                    || p_low.starts_with(&pf86_low);
                if !trusted {
                    continue;
                }
            }
            dirs.push(p);
        }
    }

    for name in names {
        for dir in &dirs {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().to_string());
            }
            if cfg!(windows) && !name.to_lowercase().ends_with(".exe") {
                let with_exe = dir.join(format!("{}.exe", name));
                if with_exe.is_file() {
                    return Some(with_exe.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn check_windows_service_installed_and_running() -> (bool, bool) {
    if let Ok(guard) = SERVICE_STATUS_CACHE.lock() {
        if let Some((at, res)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(5) {
                return *res;
            }
        }
    }
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
        };
        let mut res = (false, false);
        let svc_w: Vec<u16> = OsStr::new(crate::SERVICE_NAME)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if !scm.is_null() {
                let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS);
                if !svc.is_null() {
                    let mut status: SERVICE_STATUS = std::mem::zeroed();
                    let running = QueryServiceStatus(svc, &mut status) != 0
                        && status.dwCurrentState == SERVICE_RUNNING;
                    res = (true, running);
                    CloseServiceHandle(svc);
                }
                CloseServiceHandle(scm);
            }
        }
        if let Ok(mut guard) = SERVICE_STATUS_CACHE.lock() {
            *guard = Some((Instant::now(), res));
        }
        return res;
    }
    #[cfg(not(windows))]
    {
        (false, false)
    }
}

pub fn detect_daemon_status() -> Value {
    let (service_installed, service_running) = check_windows_service_installed_and_running();
    let elevated = is_elevated();

    let mut pid: Option<u32> = None;
    let mut is_system = elevated;

    if let Ok(raw) = std::fs::read_to_string(daemon_pid_path()) {
        let mut lines = raw.lines();
        if let Some(p_str) = lines.next() {
            if let Ok(parsed) = p_str.trim().parse::<u32>() {
                if is_process_running_pid(parsed) {
                    pid = Some(parsed);
                }
            }
        }
        if let Some(role) = lines.next() {
            if role.trim().eq_ignore_ascii_case("system") || role.trim().eq_ignore_ascii_case("root") {
                is_system = true;
            }
        }
    }

    let running = service_running || pid.is_some();
    json!({
        "service_installed": service_installed,
        "plist_installed": service_installed,
        "running": running,
        "running_as_root": (running && is_system) || elevated,
        "daemon_pid": pid.unwrap_or_else(std::process::id)
    })
}

/// Fast <1ms WHPX detection via WinHvPlatform.dll `WHvGetCapability(WHvCapabilityCodeHypervisorPresent)`
/// (replaces 2,000-4,000ms PowerShell DISM call!).
pub fn check_whpx_available() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        type WhvGetCapabilityFn = unsafe extern "system" fn(
            capability_code: i32,
            capability_buffer: *mut u32,
            capability_buffer_size_in_bytes: u32,
            written_size_in_bytes: *mut u32,
        ) -> i32;

        let dll_w: Vec<u16> = OsStr::new("WinHvPlatform.dll")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let hmod = LoadLibraryExW(dll_w.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if hmod.is_null() {
                return false;
            }
            let proc = GetProcAddress(hmod, b"WHvGetCapability\0".as_ptr());
            let mut present: u32 = 0;
            if let Some(func_ptr) = proc {
                let func: WhvGetCapabilityFn = std::mem::transmute(func_ptr);
                let mut written: u32 = 0;
                // WHvCapabilityCodeHypervisorPresent = 0
                let hr = func(0, &mut present, std::mem::size_of::<u32>() as u32, &mut written);
                if hr < 0 {
                    present = 0;
                }
            }
            FreeLibrary(hmod);
            return present != 0;
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn check_fast_startup_enabled() -> bool {
    read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "HiberbootEnabled",
    ) == Some(1)
}

pub fn invalidate_engine_caches() {
    if let Ok(mut c) = ENGINES_CACHE.lock() {
        *c = None;
    }
    if let Ok(mut c) = IMG_ENGINES_CACHE.lock() {
        *c = None;
    }
    if let Ok(mut c) = SERVICE_STATUS_CACHE.lock() {
        *c = None;
    }
}

pub fn detect_engines(force_refresh: bool) -> Value {
    if !force_refresh {
        if let Ok(guard) = ENGINES_CACHE.lock() {
            if let Some((at, val)) = guard.as_ref() {
                if at.elapsed() < Duration::from_secs(45) {
                    return val.clone();
                }
            }
        }
    }

    let pf = program_files_dir();
    let pf86 = program_files_x86_dir();
    let winfsp_candidates = [
        pf86.join("WinFsp").join("bin").join("winfsp-x64.dll"),
        pf.join("WinFsp").join("bin").join("winfsp-x64.dll"),
        pf86.join("WinFsp").join("bin").join("winfsp-x86.dll"),
        pf.join("WinFsp").join("bin").join("winfsp-x86.dll"),
        pf86.join("WinFsp").join("bin").join("winfsp-a64.dll"),
    ];
    let winfsp_dll = winfsp_candidates.iter().any(|p| p.exists());
    let winfsp_path = [pf86.join("WinFsp"), pf.join("WinFsp")]
        .into_iter()
        .find(|p| p.exists())
        .map(|p| p.to_string_lossy().to_string());

    let ext2fsd_p = sys_driver_path("ext2fsd.sys");
    let ext2fsd_sys = ext2fsd_p.exists();
    let fuse2fs = find_bin(&["fuse2fs.exe", "ext4fuse.exe"], &[]);
    let e2fsck = find_bin(&["e2fsck.exe", "fsck.ext4.exe"], &[]);
    let ext4_installed = ext2fsd_sys || (fuse2fs.is_some() && winfsp_dll);

    let winbtrfs_p = sys_driver_path("btrfs.sys");
    let winbtrfs_sys = winbtrfs_p.exists();
    let ufs_fuse = find_bin(&["fuse-ufs.exe"], &[]);
    let ufs_probe = find_bin(&["fuse-ufs.probe.exe"], &[]);

    let zfs_dir = pf.join("OpenZFS On Windows").to_string_lossy().to_string();
    let zpool = find_bin(&["zpool.exe"], &[&zfs_dir]);
    let zfs_bin = find_bin(&["zfs.exe"], &[&zfs_dir]);
    let zfs_sys = sys_driver_path("OpenZFS.sys").exists();
    let zfs_installed = zpool.is_some() || zfs_sys;

    // First-class Apple macOS Filesystems on Windows (Strict Non-WSL): APFS & HFS+/HFSX
    let paragon_apfs_p = sys_driver_path("apfs.sys");
    let paragon_apfs_sys = paragon_apfs_p.exists()
        || pf.join("Paragon Software").join("APFS for Windows").exists();
    let mdapfs_p = sys_driver_path("MDAPFS.sys");
    let macdrive_apfs = mdapfs_p.exists()
        || pf.join("Mediafour").join("MacDrive 11").exists()
        || pf.join("Mediafour").join("MacDrive 10").exists();
    let apfs_fuse = find_bin(&["apfs-fuse.exe"], &[]);
    let apfs_rw = paragon_apfs_sys || macdrive_apfs;
    let apfs_installed = apfs_rw || (apfs_fuse.is_some() && winfsp_dll);

    let apple_hfs_p = sys_driver_path("AppleHFS.sys");
    let apple_hfs_sys = apple_hfs_p.exists();
    let paragon_hfs_p = sys_driver_path("hfsplus.sys");
    let paragon_hfs_sys = paragon_hfs_p.exists()
        || pf.join("Paragon Software").join("HFS+ for Windows").exists();
    let mdhfs_p = sys_driver_path("MDHFS.sys");
    let macdrive_hfs = mdhfs_p.exists() || macdrive_apfs;
    let hfs_fsck = find_bin(&["fsck.hfsplus.exe", "fsck_hfs.exe"], &[]);
    let hfs_rw = paragon_hfs_sys || macdrive_hfs;
    let hfs_installed = hfs_rw || apple_hfs_sys;

    let qemu_dir = pf.join("qemu").to_string_lossy().to_string();
    let qemu = find_bin(&["qemu-system-x86_64.exe"], &[&qemu_dir]);
    let whpx_ready = check_whpx_available();
    let vm_dir = crate::logging::system_data_dir().join("whpx-vm");
    let app_vm_dir = project_root().join("whpx-vm");
    let has_vm_pair = |d: &std::path::Path| {
        d.join("vmlinuz").is_file()
            && (d.join("initramfs.cpio.zst").is_file() || d.join("initramfs.cpio.gz").is_file())
    };
    let whpx_vm_assets = has_vm_pair(&vm_dir) || has_vm_pair(&app_vm_dir);
    let whpx_bridge_ready = qemu.is_some() && whpx_vm_assets;
    let vc_dir = pf.join("VeraCrypt").to_string_lossy().to_string();
    let veracrypt = find_bin(&["VeraCrypt.exe"], &[&vc_dir]);
    let sys32_str = system32_dir().to_string_lossy().to_string();
    let manage_bde = find_bin(&["manage-bde.exe"], &[&sys32_str]);
    let fast_startup = check_fast_startup_enabled();
    let daemon_status = detect_daemon_status();

    let val = json!({
        "platform": "windows",
        "strict_non_wsl": true,
        "fast_startup_enabled": fast_startup,
        "winfsp": {
            "installed": winfsp_dll,
            "path": winfsp_path,
            "description": if winfsp_dll {
                "WinFsp User-Mode Filesystem Framework Aktif (0% WSL2)"
            } else {
                "Install WinFsp (winget install WinFsp.WinFsp) untuk FUSE filesystems & archive mounts"
            }
        },
        // Compatibility key so shared UI pills work smoothly
        "macfuse": {
            "installed": winfsp_dll,
            "kext_loaded": winfsp_dll,
            "needs_reboot": false,
            "path": winfsp_path,
            "description": if winfsp_dll {
                "WinFsp Kernel/User-Mode Filesystem Layer Aktif"
            } else {
                "WinFsp belum terpasang (winget install WinFsp.WinFsp)"
            }
        },
        "ntfs_engine": {
            "installed": true,
            "rw_capable": true,
            "binary": sys_driver_path("ntfs.sys").to_string_lossy().to_string(),
            "probe_binary": find_bin(&["fsutil.exe"], &[&sys32_str]),
            "fix_binary": find_bin(&["chkdsk.exe"], &[&sys32_str]),
            "description": "Windows Native Kernel NTFS / exFAT / FAT32 / ReFS Engine (Full R/W)"
        },
        "apfs_engine": {
            "installed": apfs_installed || whpx_bridge_ready,
            "rw_capable": apfs_rw,
            "native_rw_capable": apfs_rw,
            "ro_only": (apfs_installed || whpx_bridge_ready) && !apfs_rw,
            "paragon_driver": paragon_apfs_sys,
            "macdrive_driver": macdrive_apfs,
            "apfs_fuse_binary": apfs_fuse,
            "whpx_bridge_ready": whpx_bridge_ready,
            "binary": if paragon_apfs_sys {
                Some(paragon_apfs_p.to_string_lossy().to_string())
            } else if macdrive_apfs {
                Some(mdapfs_p.to_string_lossy().to_string())
            } else if apfs_fuse.is_some() {
                apfs_fuse.clone()
            } else if whpx_bridge_ready {
                Some(vm_dir.to_string_lossy().to_string())
            } else {
                None
            },
            "description": if paragon_apfs_sys {
                "Paragon APFS Native Kernel Driver Aktif (Full Apple APFS R/W di Explorer)"
            } else if macdrive_apfs {
                "MacDrive APFS Native Kernel Driver Aktif (Full Apple APFS R/W di Explorer)"
            } else if apfs_fuse.is_some() && winfsp_dll {
                "WinFsp apfs-fuse Open-Source Engine Aktif (Apple APFS + FileVault R/O, Non-WSL)"
            } else if whpx_bridge_ready {
                "QEMU WHPX Micro-Linux Bridge Siap (100% Open-Source APFS & FileVault via Alpine VM)"
            } else {
                "Mount partisi macOS APFS di Windows via QEMU WHPX Micro-Linux Bridge (Open-Source), WinFsp apfs-fuse, atau Paragon/MacDrive"
            }
        },
        "hfs_engine": {
            "installed": hfs_installed || whpx_bridge_ready,
            "rw_capable": hfs_rw || whpx_bridge_ready,
            "native_rw_capable": hfs_rw,
            "ro_only": apple_hfs_sys && !hfs_rw && !whpx_bridge_ready,
            "apple_bootcamp_driver": apple_hfs_sys,
            "paragon_driver": paragon_hfs_sys,
            "macdrive_driver": macdrive_hfs,
            "whpx_bridge_ready": whpx_bridge_ready,
            "fsck_binary": hfs_fsck,
            "binary": if paragon_hfs_sys {
                Some(paragon_hfs_p.to_string_lossy().to_string())
            } else if macdrive_hfs {
                Some(mdhfs_p.to_string_lossy().to_string())
            } else if apple_hfs_sys {
                Some(apple_hfs_p.to_string_lossy().to_string())
            } else if whpx_bridge_ready {
                Some(vm_dir.to_string_lossy().to_string())
            } else {
                None
            },
            "description": if paragon_hfs_sys {
                "Paragon HFS+ Kernel Driver Aktif (Full Apple HFS+/HFSX R/W di Explorer)"
            } else if macdrive_hfs {
                "MacDrive HFS+ Kernel Driver Aktif (Full Apple HFS+/HFSX R/W di Explorer)"
            } else if whpx_bridge_ready {
                "QEMU WHPX Micro-Linux Bridge Aktif — Linux Mainline hfsplus (GPLv2) Full R/W & R/O tanpa WSL2!"
            } else if apple_hfs_sys {
                "Apple Boot Camp Signed Driver (AppleHFS.sys) Aktif — Native HFS+ Read-Only; gunakan WHPX Bridge untuk R/W"
            } else {
                "Mount partisi macOS HFS+/HFSX di Windows via QEMU WHPX Bridge (Open-Source R/W), Apple Boot Camp (AppleHFS.sys), atau Paragon/MacDrive"
            }
        },
        "ext4_engine": {
            "installed": ext4_installed,
            "rw_capable": ext2fsd_sys || (fuse2fs.is_some() && winfsp_dll),
            "ro_only": false,
            "binary": if ext2fsd_sys {
                Some(ext2fsd_p.to_string_lossy().to_string())
            } else {
                fuse2fs.clone()
            },
            "fuse2fs_binary": fuse2fs,
            "ext2fsd_driver": ext2fsd_sys,
            "fsck_binary": e2fsck,
            "description": if ext2fsd_sys {
                "Ext2Fsd Native Windows Kernel Driver Aktif (EXT2/3/4 R/W, Non-WSL)"
            } else if fuse2fs.is_some() {
                "WinFsp fuse2fs / ext4fuse Driver Siap (Non-WSL)"
            } else {
                "Pasang Ext2Fsd / WinFsp fuse2fs atau aktifkan QEMU WHPX Bridge untuk EXT2/3/4 R/W"
            }
        },
        "btrfs_engine": {
            "installed": winbtrfs_sys,
            "rw_capable": winbtrfs_sys,
            "binary": if winbtrfs_sys { Some(winbtrfs_p.to_string_lossy().to_string()) } else { None },
            "description": if winbtrfs_sys {
                "WinBtrfs Signed Kernel Driver Aktif (Full Native Btrfs R/W di Explorer)"
            } else {
                "Opsional: Pasang WinBtrfs (maharmstone/btrfs) untuk Native Btrfs R/W di Windows"
            }
        },
        "ufs_engine": {
            "installed": ufs_fuse.is_some(),
            "rw_capable": ufs_fuse.is_some() && winfsp_dll,
            "binary": ufs_fuse,
            "probe_binary": ufs_probe,
            "description": if ufs_fuse.is_some() {
                "WinFsp fuse-ufs FreeBSD UFS1/UFS2 Engine Siap"
            } else {
                "Opsional: WinFsp fuse-ufs atau QEMU WHPX Bridge untuk FreeBSD UFS2"
            }
        },
        "zfs_engine": {
            "installed": zfs_installed,
            "rw_capable": zfs_installed,
            "binary": zpool,
            "zfs_binary": zfs_bin,
            "description": if zfs_installed {
                "OpenZFS on Windows Native Kernel Pool Engine Siap (zpool import/export)"
            } else {
                "Opsional: OpenZFS on Windows (openzfsonwindows) untuk ZFS pools native"
            }
        },
        "hvf_bridge_engine": {
            "installed": whpx_bridge_ready,
            "qemu_installed": qemu.is_some(),
            "vm_assets_ready": whpx_vm_assets,
            "hv_hardware_ready": whpx_ready,
            "hvf_available": whpx_ready,
            "whpx_available": whpx_ready,
            "qemu_binary": qemu,
            "bitlocker_native": manage_bde.is_some(),
            "dislocker_binary": manage_bde,
            "veracrypt_binary": veracrypt,
            "description": format!(
                "Native BitLocker + VeraCrypt + QEMU WHPX Micro-Linux Bridge (WHPX: {}, VM Image: {}, Strict Non-WSL)",
                if whpx_ready { "Aktif" } else { "Nonaktif" },
                if whpx_vm_assets { "Siap" } else { "Belum Terpasang" }
            )
        },
        "system_daemon": daemon_status
    });

    if let Ok(mut guard) = ENGINES_CACHE.lock() {
        *guard = Some((Instant::now(), val.clone()));
    }
    val
}

pub fn detect_image_engines() -> Value {
    if let Ok(guard) = IMG_ENGINES_CACHE.lock() {
        if let Some((at, val)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(45) {
                return val.clone();
            }
        }
    }

    let sys32_str = system32_dir().to_string_lossy().to_string();
    let pf = program_files_dir();
    let pf86 = program_files_x86_dir();
    let qemu_dir = pf.join("qemu").to_string_lossy().to_string();
    let sz_dir = pf.join("7-Zip").to_string_lossy().to_string();
    let sz86_dir = pf86.join("7-Zip").to_string_lossy().to_string();
    let imdisk_dir = pf.join("ImDisk").to_string_lossy().to_string();
    let aim_dir = pf.join("Arsenal-Image-Mounter-CLI").to_string_lossy().to_string();
    let wimlib_dir = pf.join("wimlib").to_string_lossy().to_string();

    let tar_exe = find_bin(&["tar.exe"], &[&sys32_str]);
    let dism_exe = find_bin(&["dism.exe"], &[&sys32_str]);
    let qemu_img = find_bin(&["qemu-img.exe"], &[&qemu_dir]);
    let sevenzip = find_bin(&["7z.exe"], &[&sz_dir, &sz86_dir]);
    let imdisk = find_bin(&["imdisk.exe"], &[&sys32_str, &imdisk_dir]);
    let aim_cli = find_bin(&["aim_cli.exe"], &[&aim_dir]);
    let wimlib = find_bin(&["wimlib-imagex.exe"], &[&wimlib_dir]);
    let ewfmount = find_bin(&["ewfmount.exe"], &[]);
    let affuse = find_bin(&["affuse.exe"], &[]);
    let chdman = find_bin(&["chdman.exe"], &[]);
    let optical = find_bin(&["bchunk.exe", "iat.exe", "mdf2iso.exe", "nrg2iso.exe"], &[]);
    let squashfuse = find_bin(&["squashfuse.exe", "unsquashfs.exe"], &[]);
    let erofs_fuse = find_bin(&["erofsfuse.exe", "extract.erofs.exe"], &[]);

    let val = json!({
        "virtdisk": cfg!(windows),
        "hdiutil": cfg!(windows), // UI compatibility indicator for native disk image API
        "bsdtar": tar_exe.is_some(),
        "tar_binary": tar_exe,
        "dism": dism_exe.is_some(),
        "qemu_img": qemu_img,
        "imdisk": imdisk,
        "aim_cli": aim_cli,
        "fuse_archive": find_bin(&["fuse-archive.exe"], &[]),
        "squashfuse": squashfuse,
        "erofs_fuse": erofs_fuse,
        "wimlib": wimlib.or(dism_exe),
        "optical": optical,
        "chdman": chdman,
        "ewfmount": ewfmount.or_else(|| aim_cli.clone()),
        "affuse": affuse,
        "sevenzip": sevenzip
    });

    if let Ok(mut guard) = IMG_ENGINES_CACHE.lock() {
        *guard = Some((Instant::now(), val.clone()));
    }
    val
}

