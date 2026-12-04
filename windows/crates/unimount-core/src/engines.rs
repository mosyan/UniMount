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
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ENGINES_CACHE: Lazy<Mutex<Option<(Instant, Value)>>> = Lazy::new(|| Mutex::new(None));
static IMG_ENGINES_CACHE: Lazy<Mutex<Option<(Instant, Value)>>> = Lazy::new(|| Mutex::new(None));

pub fn project_root() -> PathBuf {
    if let Ok(root) = std::env::var("UNIMOUNT_ROOT") {
        if !root.trim().is_empty() {
            return PathBuf::from(root);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn find_bin(names: &[&str], extra_dirs: &[&str]) -> Option<String> {
    let root = project_root();
    let mut dirs: Vec<PathBuf> = extra_dirs.iter().map(PathBuf::from).collect();

    dirs.extend([
        root.join("vendor").join("bin"),
        root.join("bin"),
        PathBuf::from(r"C:\Program Files\UniMount\vendor\bin"),
        PathBuf::from(r"C:\Program Files\UniMount\bin"),
        PathBuf::from(r"C:\Program Files (x86)\WinFsp\bin"),
        PathBuf::from(r"C:\Program Files\WinFsp\bin"),
        PathBuf::from(r"C:\Program Files\qemu"),
        PathBuf::from(r"C:\Program Files\7-Zip"),
        PathBuf::from(r"C:\Program Files (x86)\7-Zip"),
        PathBuf::from(r"C:\Program Files\VeraCrypt"),
        PathBuf::from(r"C:\Program Files\OpenZFS On Windows"),
        PathBuf::from(r"C:\Program Files\Arsenal-Image-Mounter-CLI"),
        PathBuf::from(r"C:\Program Files\ImDisk"),
        PathBuf::from(r"C:\Program Files\smartmontools\bin"),
        PathBuf::from(r"C:\Program Files\wimlib"),
        PathBuf::from(r"C:\Program Files\e2fsprogs\sbin"),
        PathBuf::from(r"C:\Program Files\e2fsprogs\bin"),
        PathBuf::from(r"C:\Windows\System32"),
    ]);

    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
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
    #[cfg(windows)]
    {
        let out = Command::new("sc.exe")
            .args(["query", crate::SERVICE_NAME])
            .output();
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout);
            let installed = o.status.success() && txt.contains(crate::SERVICE_NAME);
            let running = installed && txt.contains("RUNNING");
            return (installed, running);
        }
    }
    (false, false)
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
                pid = Some(parsed);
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

pub fn check_whpx_available() -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -ErrorAction SilentlyContinue).State -eq 'Enabled'",
            ])
            .output();
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout).trim().to_lowercase();
            if txt == "true" {
                return true;
            }
        }
        // Fallback: check WinHvPlatform.dll presence
        return Path::new(r"C:\Windows\System32\WinHvPlatform.dll").exists();
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn check_fast_startup_enabled() -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("reg.exe")
            .args([
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                "/v",
                "HiberbootEnabled",
            ])
            .output();
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout);
            return txt.contains("0x1");
        }
    }
    false
}

pub fn invalidate_engine_caches() {
    if let Ok(mut c) = ENGINES_CACHE.lock() {
        *c = None;
    }
    if let Ok(mut c) = IMG_ENGINES_CACHE.lock() {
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

    let winfsp_dll = Path::new(r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll").exists()
        || Path::new(r"C:\Program Files\WinFsp\bin\winfsp-x64.dll").exists()
        || Path::new(r"C:\Program Files (x86)\WinFsp\bin\winfsp-a64.dll").exists();
    let winfsp_path = if Path::new(r"C:\Program Files (x86)\WinFsp").exists() {
        Some(r"C:\Program Files (x86)\WinFsp".to_string())
    } else if Path::new(r"C:\Program Files\WinFsp").exists() {
        Some(r"C:\Program Files\WinFsp".to_string())
    } else {
        None
    };

    let ext2fsd_sys = Path::new(r"C:\Windows\System32\drivers\ext2fsd.sys").exists();
    let fuse2fs = find_bin(&["fuse2fs.exe", "ext4fuse.exe"], &[]);
    let e2fsck = find_bin(&["e2fsck.exe", "fsck.ext4.exe"], &[]);
    let ext4_installed = ext2fsd_sys || fuse2fs.is_some();

    let winbtrfs_sys = Path::new(r"C:\Windows\System32\drivers\btrfs.sys").exists();
    let ufs_fuse = find_bin(&["fuse-ufs.exe"], &[]);
    let ufs_probe = find_bin(&["fuse-ufs.probe.exe"], &[]);

    let zpool = find_bin(&["zpool.exe"], &[r"C:\Program Files\OpenZFS On Windows"]);
    let zfs_bin = find_bin(&["zfs.exe"], &[r"C:\Program Files\OpenZFS On Windows"]);
    let zfs_sys = Path::new(r"C:\Windows\System32\drivers\OpenZFS.sys").exists();
    let zfs_installed = zpool.is_some() || zfs_sys;

    // First-class Apple macOS Filesystems on Windows (Strict Non-WSL): APFS & HFS+/HFSX
    let paragon_apfs_sys = Path::new(r"C:\Windows\System32\drivers\apfs.sys").exists()
        || Path::new(r"C:\Program Files\Paragon Software\APFS for Windows").exists();
    let macdrive_apfs = Path::new(r"C:\Windows\System32\drivers\MDAPFS.sys").exists()
        || Path::new(r"C:\Program Files\Mediafour\MacDrive 11").exists()
        || Path::new(r"C:\Program Files\Mediafour\MacDrive 10").exists();
    let apfs_fuse = find_bin(&["apfs-fuse.exe"], &[]);
    let apfs_rw = paragon_apfs_sys || macdrive_apfs;
    let apfs_installed = apfs_rw || (apfs_fuse.is_some() && winfsp_dll);

    let apple_hfs_sys = Path::new(r"C:\Windows\System32\drivers\AppleHFS.sys").exists();
    let paragon_hfs_sys = Path::new(r"C:\Windows\System32\drivers\hfsplus.sys").exists()
        || Path::new(r"C:\Program Files\Paragon Software\HFS+ for Windows").exists();
    let macdrive_hfs = Path::new(r"C:\Windows\System32\drivers\MDHFS.sys").exists() || macdrive_apfs;
    let hfs_fsck = find_bin(&["fsck.hfsplus.exe", "fsck_hfs.exe"], &[]);
    let hfs_rw = paragon_hfs_sys || macdrive_hfs;
    let hfs_installed = hfs_rw || apple_hfs_sys;

    let qemu = find_bin(&["qemu-system-x86_64.exe"], &[r"C:\Program Files\qemu"]);
    let whpx_ready = check_whpx_available();
    let vm_dir = crate::logging::system_data_dir().join("whpx-vm");
    let whpx_vm_assets = vm_dir.join("vmlinuz").is_file() && vm_dir.join("initramfs.cpio.gz").is_file();
    let whpx_bridge_ready = qemu.is_some() && whpx_vm_assets;
    let veracrypt = find_bin(&["VeraCrypt.exe"], &[r"C:\Program Files\VeraCrypt"]);
    let manage_bde = find_bin(&["manage-bde.exe"], &[r"C:\Windows\System32"]);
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
            "binary": r"C:\Windows\System32\drivers\ntfs.sys",
            "probe_binary": find_bin(&["fsutil.exe"], &[r"C:\Windows\System32"]),
            "fix_binary": find_bin(&["chkdsk.exe"], &[r"C:\Windows\System32"]),
            "description": "Windows Native Kernel NTFS / exFAT / FAT32 / ReFS Engine (Full R/W)"
        },
        "apfs_engine": {
            "installed": apfs_installed || whpx_bridge_ready,
            "rw_capable": apfs_rw,
            "ro_only": (apfs_installed || whpx_bridge_ready) && !apfs_rw,
            "paragon_driver": paragon_apfs_sys,
            "macdrive_driver": macdrive_apfs,
            "apfs_fuse_binary": apfs_fuse,
            "whpx_bridge_ready": whpx_bridge_ready,
            "binary": if paragon_apfs_sys {
                Some(r"C:\Windows\System32\drivers\apfs.sys".to_string())
            } else if macdrive_apfs {
                Some(r"C:\Windows\System32\drivers\MDAPFS.sys".to_string())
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
            "ro_only": apple_hfs_sys && !hfs_rw && !whpx_bridge_ready,
            "apple_bootcamp_driver": apple_hfs_sys,
            "paragon_driver": paragon_hfs_sys,
            "macdrive_driver": macdrive_hfs,
            "whpx_bridge_ready": whpx_bridge_ready,
            "fsck_binary": hfs_fsck,
            "binary": if paragon_hfs_sys {
                Some(r"C:\Windows\System32\drivers\hfsplus.sys".to_string())
            } else if macdrive_hfs {
                Some(r"C:\Windows\System32\drivers\MDHFS.sys".to_string())
            } else if apple_hfs_sys {
                Some(r"C:\Windows\System32\drivers\AppleHFS.sys".to_string())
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
                Some(r"C:\Windows\System32\drivers\ext2fsd.sys".to_string())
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
            "binary": if winbtrfs_sys { Some(r"C:\Windows\System32\drivers\btrfs.sys".to_string()) } else { None },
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

    let tar_exe = find_bin(&["tar.exe"], &[r"C:\Windows\System32"]);
    let dism_exe = find_bin(&["dism.exe"], &[r"C:\Windows\System32"]);
    let qemu_img = find_bin(&["qemu-img.exe"], &[r"C:\Program Files\qemu"]);
    let sevenzip = find_bin(&["7z.exe"], &[r"C:\Program Files\7-Zip", r"C:\Program Files (x86)\7-Zip"]);
    let imdisk = find_bin(&["imdisk.exe"], &[r"C:\Windows\System32", r"C:\Program Files\ImDisk"]);
    let aim_cli = find_bin(&["aim_cli.exe"], &[r"C:\Program Files\Arsenal-Image-Mounter-CLI"]);
    let wimlib = find_bin(&["wimlib-imagex.exe"], &[r"C:\Program Files\wimlib"]);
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

