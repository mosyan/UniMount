//! Linux Kernel Filesystem Modules, FUSE3, Crypto, Image Tools & Init System Prober
//!
//! Caches probe results for 45 seconds (parity with macOS/Windows) with explicit invalidation.

use once_cell::sync::Lazy;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const ENGINE_CACHE_TTL: Duration = Duration::from_secs(45);

struct CachedValue {
    fetched_at: Instant,
    value: Value,
}

static ENGINES_CACHE: Lazy<Mutex<Option<CachedValue>>> = Lazy::new(|| Mutex::new(None));
static IMAGE_ENGINES_CACHE: Lazy<Mutex<Option<CachedValue>>> = Lazy::new(|| Mutex::new(None));

pub fn invalidate_engine_caches() {
    if let Ok(mut g) = ENGINES_CACHE.lock() {
        *g = None;
    }
    if let Ok(mut g) = IMAGE_ENGINES_CACHE.lock() {
        *g = None;
    }
}

/// Search standard PATH + sbin directories for a Linux binary.
pub fn find_binary(name: &str) -> Option<String> {
    let search_dirs = [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':') {
            let p = Path::new(dir).join(name);
            if p.is_file() {
                return Some(p.to_string_lossy().to_string());
            }
        }
    }
    for dir in search_dirs {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p.to_string_lossy().to_string());
        }
    }
    None
}

/// Check if a filesystem driver is loaded in `/proc/filesystems` or available as a kernel module.
pub fn kernel_fs_available(fs_name: &str) -> bool {
    if let Ok(proc_fs) = fs::read_to_string("/proc/filesystems") {
        if proc_fs
            .lines()
            .any(|l| l.split_whitespace().last() == Some(fs_name))
        {
            return true;
        }
    }
    if let Some(modinfo) = find_binary("modinfo") {
        if let Ok(out) = Command::new(modinfo).args(["-n", fs_name]).output() {
            if out.status.success() {
                return true;
            }
        }
    }
    false
}

/// Detect the Linux init system (`systemd` | `openrc` | `runit` | `sysvinit` | `unknown`).
pub fn detect_init_system() -> &'static str {
    if Path::new("/run/systemd/system").is_dir() {
        "systemd"
    } else if Path::new("/run/openrc").is_dir() || find_binary("rc-service").is_some() {
        "openrc"
    } else if Path::new("/run/runit").is_dir() || find_binary("sv").is_some() {
        "runit"
    } else if Path::new("/etc/init.d").is_dir()
        && (find_binary("update-rc.d").is_some()
            || find_binary("chkconfig").is_some()
            || find_binary("service").is_some())
    {
        "sysvinit"
    } else {
        "unknown"
    }
}

/// Detect installed Linux distro ID from `/etc/os-release`.
pub fn detect_distro_id() -> (String, String) {
    let Ok(raw) = fs::read_to_string("/etc/os-release") else {
        return ("linux".to_string(), "Linux".to_string());
    };
    let mut id = "linux".to_string();
    let mut pretty = "Linux".to_string();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_lowercase();
        } else if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            pretty = v.trim_matches('"').to_string();
        }
    }
    (id, pretty)
}

/// Check if `unimountd` service unit is installed and whether daemon process is alive.
pub fn detect_daemon_status() -> Value {
    let init = detect_init_system();
    let systemd_installed = Path::new("/etc/systemd/system/unimountd.service").exists()
        || Path::new("/usr/lib/systemd/system/unimountd.service").exists()
        || Path::new("/lib/systemd/system/unimountd.service").exists();
    let openrc_installed = Path::new("/etc/init.d/unimountd").exists() && init == "openrc";
    let sysvinit_installed = Path::new("/etc/init.d/unimountd").exists() && init != "openrc";
    let runit_installed = Path::new("/etc/sv/unimountd/run").exists();
    let service_installed = systemd_installed || openrc_installed || sysvinit_installed || runit_installed;

    let mut running = false;
    let mut running_as_root = crate::security::is_root();
    let pid_path = crate::config::daemon_pid_path();
    if let Ok(raw) = fs::read_to_string(&pid_path) {
        if let Some(pid_str) = raw.lines().next() {
            if let Ok(pid) = pid_str.trim().parse::<i32>() {
                if pid > 1 {
                    let alive = unsafe { libc::kill(pid, 0) == 0 }
                        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
                    if alive {
                        running = true;
                        let meta_path = crate::logging::runtime_dir().join("daemon.meta");
                        if let Ok(meta) = fs::read_to_string(meta_path) {
                            for line in meta.lines() {
                                if let Some(m) = line.strip_prefix("mode=") {
                                    running_as_root = m.trim() == "root" || m.trim() == "system";
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Also treat current process as active daemon when invoked inside `unimountd`
    if std::env::var("UNIMOUNT_DAEMON_ACTIVE").as_deref() == Ok("1") {
        running = true;
        running_as_root = crate::security::is_root();
    }

    let polkit_installed = Path::new("/usr/share/polkit-1/actions/com.mosyans.unimount.policy").exists();

    json!({
        "running": running,
        "running_as_root": running_as_root,
        "init_system": init,
        "systemd_installed": systemd_installed,
        "openrc_installed": openrc_installed,
        "sysvinit_installed": sysvinit_installed,
        "runit_installed": runit_installed,
        "plist_installed": service_installed,
        "service_installed": service_installed,
        "polkit_installed": polkit_installed,
        "pkexec_available": find_binary("pkexec").is_some(),
    })
}

pub fn probe_engines(force_refresh: bool) -> Value {
    if !force_refresh {
        if let Ok(guard) = ENGINES_CACHE.lock() {
            if let Some(c) = guard.as_ref() {
                if c.fetched_at.elapsed() < ENGINE_CACHE_TTL {
                    return c.value.clone();
                }
            }
        }
    }

    let fuse3_bin = find_binary("fusermount3").or_else(|| find_binary("fusermount"));
    let fuse_dev = Path::new("/dev/fuse").exists();

    let ntfs3_kernel = kernel_fs_available("ntfs3");
    let ntfs3g_bin = find_binary("ntfs-3g");
    let ntfsfix_bin = find_binary("ntfsfix");
    let exfat_kernel = kernel_fs_available("exfat");

    let ext4_kernel = kernel_fs_available("ext4");
    let e2fsck_bin = find_binary("e2fsck");
    let btrfs_kernel = kernel_fs_available("btrfs");
    let xfs_kernel = kernel_fs_available("xfs");
    let f2fs_kernel = kernel_fs_available("f2fs");

    let apfs_fuse_bin = find_binary("apfs-fuse");
    let apfs_kernel = kernel_fs_available("apfs");
    let hfs_kernel = kernel_fs_available("hfsplus");
    let fsck_hfs_bin = find_binary("fsck.hfsplus");

    let ufs_kernel = kernel_fs_available("ufs");
    let fuse_ufs_bin = find_binary("fuse-ufs");
    let befs_kernel = kernel_fs_available("befs");
    let zpool_bin = find_binary("zpool");
    let zfs_kernel = kernel_fs_available("zfs");

    let cryptsetup_bin = find_binary("cryptsetup");
    let dislocker_bin = find_binary("dislocker");
    let veracrypt_bin = find_binary("veracrypt");
    let losetup_bin = find_binary("losetup");
    let qemu_nbd_bin = find_binary("qemu-nbd");
    let qemu_img_bin = find_binary("qemu-img");
    let kvm_ready = Path::new("/dev/kvm").exists();

    let (distro_id, distro_name) = detect_distro_id();

    let val = json!({
        "system_daemon": detect_daemon_status(),
        "distro": {
            "id": distro_id,
            "name": distro_name,
            "init_system": detect_init_system(),
        },
        "fuse3": {
            "installed": fuse_dev && fuse3_bin.is_some(),
            "dev_fuse": fuse_dev,
            "binary": fuse3_bin.unwrap_or_default(),
            "description": "Linux FUSE3 Userspace Filesystem Layer (/dev/fuse + fusermount3)"
        },
        "kernel_fs": {
            "installed": ext4_kernel,
            "ext4": ext4_kernel,
            "btrfs": btrfs_kernel,
            "xfs": xfs_kernel,
            "f2fs": f2fs_kernel,
            "ntfs3": ntfs3_kernel,
            "exfat": exfat_kernel,
            "hfsplus": hfs_kernel,
            "ufs": ufs_kernel,
            "befs": befs_kernel,
            "description": "Native Linux Kernel Filesystem Drivers (Zero Micro-VM Overhead)"
        },
        "ntfs_engine": {
            "installed": ntfs3_kernel || ntfs3g_bin.is_some(),
            "kernel_ntfs3": ntfs3_kernel,
            "binary": ntfs3g_bin.clone().unwrap_or_else(|| if ntfs3_kernel { "kernel:ntfs3".to_string() } else { String::new() }),
            "ntfsfix_binary": ntfsfix_bin.unwrap_or_default(),
            "description": "Windows NTFS (Kernel ntfs3 + ntfs-3g fallback) & exFAT"
        },
        "ext4_engine": {
            "installed": ext4_kernel,
            "binary": e2fsck_bin.clone().unwrap_or_else(|| "kernel:ext4".to_string()),
            "e2fsck_binary": e2fsck_bin.unwrap_or_default(),
            "description": "Native Linux EXT2/3/4, Btrfs, XFS & F2FS"
        },
        "btrfs_engine": {
            "installed": btrfs_kernel,
            "binary": find_binary("btrfs").unwrap_or_else(|| if btrfs_kernel { "kernel:btrfs".to_string() } else { String::new() }),
            "description": "Native Linux Kernel Btrfs"
        },
        "apfs_engine": {
            "installed": apfs_kernel || apfs_fuse_bin.is_some(),
            "rw_capable": apfs_kernel,
            "binary": apfs_fuse_bin.unwrap_or_else(|| if apfs_kernel { "kernel:apfs".to_string() } else { String::new() }),
            "description": "Apple APFS (apfs-fuse R/O or linux-apfs-rw kernel module)"
        },
        "hfs_engine": {
            "installed": hfs_kernel,
            "rw_capable": hfs_kernel,
            "binary": fsck_hfs_bin.unwrap_or_else(|| if hfs_kernel { "kernel:hfsplus".to_string() } else { String::new() }),
            "description": "Apple HFS+/HFSX (Kernel hfsplus + hfsprogs)"
        },
        "ufs_engine": {
            "installed": ufs_kernel || fuse_ufs_bin.is_some(),
            "rw_capable": fuse_ufs_bin.is_some(),
            "binary": fuse_ufs_bin.unwrap_or_else(|| if ufs_kernel { "kernel:ufs (R/O)".to_string() } else { String::new() }),
            "befs_kernel": befs_kernel,
            "description": "FreeBSD UFS2 (kernel ufs / fuse-ufs) & Haiku BeFS"
        },
        "zfs_engine": {
            "installed": zpool_bin.is_some() && zfs_kernel,
            "binary": zpool_bin.unwrap_or_default(),
            "description": "OpenZFS on Linux (zpool / zfs)"
        },
        "crypto_engine": {
            "installed": cryptsetup_bin.is_some() || dislocker_bin.is_some() || veracrypt_bin.is_some(),
            "cryptsetup_binary": cryptsetup_bin.clone().unwrap_or_default(),
            "dislocker_binary": dislocker_bin.clone().unwrap_or_default(),
            "veracrypt_binary": veracrypt_bin.clone().unwrap_or_default(),
            "bitlocker_native": cryptsetup_bin.is_some(),
            "description": "Unified Native Crypto: cryptsetup (LUKS2/BitLocker/VeraCrypt) + dislocker/veracrypt"
        },
        "hvf_bridge_engine": {
            "installed": losetup_bin.is_some() || qemu_nbd_bin.is_some(),
            "hv_hardware_ready": kvm_ready,
            "qemu_installed": qemu_img_bin.is_some() || qemu_nbd_bin.is_some(),
            "qemu_binary": qemu_nbd_bin.or(qemu_img_bin).unwrap_or_default(),
            "losetup_binary": losetup_bin.unwrap_or_default(),
            "dislocker_binary": dislocker_bin.unwrap_or_default(),
            "veracrypt_binary": veracrypt_bin.unwrap_or_default(),
            "bitlocker_native": cryptsetup_bin.is_some(),
            "description": "Zero-Copy Virtual Disks (losetup + qemu-nbd + KVM)"
        }
    });

    if let Ok(mut guard) = ENGINES_CACHE.lock() {
        *guard = Some(CachedValue {
            fetched_at: Instant::now(),
            value: val.clone(),
        });
    }
    val
}

pub fn probe_image_engines(force_refresh: bool) -> Value {
    if !force_refresh {
        if let Ok(guard) = IMAGE_ENGINES_CACHE.lock() {
            if let Some(c) = guard.as_ref() {
                if c.fetched_at.elapsed() < ENGINE_CACHE_TTL {
                    return c.value.clone();
                }
            }
        }
    }

    let losetup = find_binary("losetup");
    let qemu_nbd = find_binary("qemu-nbd");
    let qemu_img = find_binary("qemu-img");
    let bsdtar = find_binary("bsdtar").or_else(|| find_binary("tar"));
    let sevenzip = find_binary("7z").or_else(|| find_binary("7zz"));
    let fuse_archive = find_binary("fuse-archive")
        .or_else(|| find_binary("ratarmount"))
        .or_else(|| find_binary("archivemount"));
    let squashfuse = find_binary("squashfuse").or_else(|| {
        if kernel_fs_available("squashfs") {
            Some("kernel:squashfs".to_string())
        } else {
            None
        }
    });
    let erofsfuse = find_binary("erofsfuse").or_else(|| {
        if kernel_fs_available("erofs") {
            Some("kernel:erofs".to_string())
        } else {
            None
        }
    });
    let wimlib = find_binary("wimlib-imagex");
    let bchunk = find_binary("bchunk").or_else(|| find_binary("iat"));
    let chdman = find_binary("chdman");
    let ewfmount = find_binary("ewfmount");
    let affuse = find_binary("affuse");
    let dmg2img = find_binary("dmg2img");
    let simg2img = find_binary("simg2img");

    let val = json!({
        "losetup": losetup.is_some(),
        "qemu_nbd": qemu_nbd.is_some(),
        "qemu_img": qemu_img.unwrap_or_default(),
        "bsdtar": bsdtar.is_some(),
        "sevenzip": sevenzip.unwrap_or_default(),
        "fuse_archive": fuse_archive.is_some(),
        "squashfuse": squashfuse.is_some(),
        "erofsfuse": erofsfuse.is_some(),
        "wimlib": wimlib.is_some(),
        "optical": bchunk.is_some(),
        "chdman": chdman.is_some(),
        "ewfmount": ewfmount.is_some(),
        "affuse": affuse.is_some(),
        "dmg2img": dmg2img.is_some(),
        "simg2img": simg2img.is_some(),
        "overlayfs": kernel_fs_available("overlay"),
    });

    if let Ok(mut guard) = IMAGE_ENGINES_CACHE.lock() {
        *guard = Some(CachedValue {
            fetched_at: Instant::now(),
            value: val.clone(),
        });
    }
    val
}

pub fn staging_base_dir(sub: &str) -> PathBuf {
    crate::logging::system_data_dir().join(sub)
}
