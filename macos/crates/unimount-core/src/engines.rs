//! macOS Filesystem & Image Engine Detector (Mach-O & Hardware-Aware)
//!
//! Detects: Apple FSKit (macOS 15.4+), FUSE-T (kextless), macFUSE (kext & FSKit),
//! Apple NFSv4 loopback, NTFS-3G, FUSE2FS/ext4fuse, FUSE-UFS, OpenZFS,
//! Virtualization.framework (`unimount-vm-helper`), QEMU HVF/TCG (AMD safe!),
//! plus 14 image/archive engines (incl. AppleArchive `aa`, `ditto`, pure-Rust `zip`, `bsdtar`).

use crate::macho_guard::{find_safe_dylib, find_trusted_binary};
use crate::platform_probe::get_platform_capabilities;
use crate::security::is_root;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub fn macfuse_installed() -> bool {
    Path::new("/Library/Filesystems/macfuse.fs").exists()
        || Path::new("/Library/Filesystems/osxfuse.fs").exists()
}

pub fn macfuse_loaded() -> bool {
    if Path::new("/dev/macfuse0").exists() {
        return true;
    }
    // macFUSE 5.x FSKit backend (macOS 15.4+) runs without a kext
    if Path::new("/Library/Filesystems/macfuse.fs/Contents/Extensions").is_dir() {
        if let Ok(entries) = std::fs::read_dir("/Library/Filesystems/macfuse.fs/Contents/Extensions")
        {
            if entries
                .flatten()
                .any(|e| e.file_name().to_string_lossy().ends_with(".appex"))
            {
                return true;
            }
        }
    }
    Command::new("/usr/sbin/kextstat")
        .output()
        .ok()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).to_lowercase();
            s.contains("macfuse") || s.contains("osxfuse")
        })
        .unwrap_or(false)
}

pub fn fuse_t_installed() -> bool {
    Path::new("/Library/Application Support/fuse-t").exists()
        || find_safe_dylib("libfuse-t.dylib").is_some()
        || find_trusted_binary("go-nfsv4").is_some()
}

pub fn fskit_extension_ready() -> bool {
    let caps = get_platform_capabilities(false);
    caps.fskit_supported && find_trusted_binary("unimount-fskit-ext").is_some()
}

/// True only when an actual FUSE runtime (FUSE-T or loaded macFUSE) is ready to execute
/// FUSE filesystem binaries (`ntfs-3g`, `fuse2fs`, `fuse-ufs`, `fuse-archive`, `squashfuse`).
pub fn any_fuse_ready() -> bool {
    fuse_t_installed() || (macfuse_installed() && macfuse_loaded())
}

pub fn vm_helper_path() -> Option<std::path::PathBuf> {
    find_trusted_binary("unimount-vm-helper")
}

pub fn detect_engines() -> Value {
    let caps = get_platform_capabilities(false);

    let mf_inst = macfuse_installed();
    let mf_load = macfuse_loaded();
    let ft_inst = fuse_t_installed();
    let fuse_ok = any_fuse_ready();
    let fskit_ext = fskit_extension_ready();
    let nfs_bin = find_trusted_binary("mount_nfs");

    let ntfs3g = find_trusted_binary("ntfs-3g");
    let ntfs_probe = find_trusted_binary("ntfs-3g.probe");
    let ntfsfix = find_trusted_binary("ntfsfix");

    let fuse2fs = find_trusted_binary("fuse2fs").or_else(|| find_trusted_binary("fuse-ext2"));
    let ext4fuse = find_trusted_binary("ext4fuse");
    let ext2fuse = find_trusted_binary("ext2fuse");
    let e2fsck = find_trusted_binary("e2fsck");

    let fuse_ufs = find_trusted_binary("fuse-ufs");
    let fuse_ufs_probe = find_trusted_binary("fuse-ufs.probe");

    let zpool = find_trusted_binary("zpool");
    let zfs = find_trusted_binary("zfs");

    let vm_helper = vm_helper_path();
    let qemu_arm = find_trusted_binary("qemu-system-aarch64");
    let qemu_x86 = find_trusted_binary("qemu-system-x86_64");
    let qemu_bin = if caps.is_apple_silicon {
        qemu_arm.clone().or(qemu_x86.clone())
    } else {
        qemu_x86.clone().or(qemu_arm.clone())
    };
    let lklfuse = find_trusted_binary("lklfuse");
    let dislocker =
        find_trusted_binary("dislocker").or_else(|| find_trusted_binary("dislocker-fuse"));
    let veracrypt = find_trusted_binary("veracrypt").or_else(|| {
        let p = Path::new("/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt");
        p.is_file().then(|| p.to_path_buf())
    });

    let vm_mode = if vm_helper.is_some() && caps.virtualization_framework_supported {
        "virtualization_framework_virtiofs"
    } else if qemu_bin.is_some() && caps.hv_support && !caps.is_amd_hackintosh {
        "qemu_hvf"
    } else if qemu_bin.is_some() {
        "qemu_tcg_amd_safe"
    } else if lklfuse.is_some() {
        "lklfuse_userspace"
    } else {
        "unavailable"
    };

    let plist_installed = Path::new("/Library/LaunchDaemons/com.mosyans.unimountd.plist").exists();
    let root_now = is_root();

    let pstr =
        |p: &Option<std::path::PathBuf>| p.as_ref().map(|x| x.to_string_lossy().to_string());

    let mf_desc = if !mf_inst {
        if ft_inst {
            "Kext-less FUSE-T active (0% Kext). Optional macFUSE not installed."
        } else {
            "Optional VFS Kext (brew install --cask macfuse) or Kext-less FUSE-T (brew install --cask macos-fuse-t/homebrew-cask/fuse-t)"
        }
    } else if mf_load {
        "macFUSE Kernel/FSKit Runtime Active"
    } else {
        "macFUSE Installed (Approval/Reboot Required)"
    };

    let ext_any = fuse2fs.is_some() || ext4fuse.is_some() || ext2fuse.is_some();
    let ext_desc = if fuse2fs.is_some() {
        "EXT2/3/4 Full Read-Write (fuse2fs + e2fsck)"
    } else if ext4fuse.is_some() {
        "EXT2/3/4 Read-Only (ext4fuse — install e2fsprogs/fuse2fs for R/W)"
    } else {
        "Missing EXT2/3/4 FUSE driver (install fuse2fs / e2fsprogs)"
    };

    let ntfs_ok = ntfs3g.is_some() && fuse_ok;
    let ext_ok = ext_any && fuse_ok;
    let ufs_ok = fuse_ufs.is_some() && fuse_ok;
    let zfs_ok = zpool.is_some() && zfs.is_some();
    let hvf_ok = vm_mode != "unavailable" || dislocker.is_some() || veracrypt.is_some();

    json!({
        "platform": "macos",
        "hardware_class": caps.hardware_class,
        "recommended_fuse": caps.recommended_fuse_backend,
        "system_daemon": {
            "running": true,
            "running_as_root": root_now,
            "plist_installed": plist_installed,
            "edition": "rust-v2"
        },
        "fskit": {
            "supported": caps.fskit_supported,
            "available": fskit_ext,
            "installed": fskit_ext,
            "kextless": true,
            "min_macos": "15.4"
        },
        "fuse_t": {
            "installed": ft_inst,
            "available": ft_inst,
            "kextless": true,
            "dylib": pstr(&find_safe_dylib("libfuse-t.dylib")),
            "description": if ft_inst { "FUSE-T Kext-less NFSv4 FUSE Bridge Active (0% Kext)" } else { "Optional Kext-less FUSE (brew install --cask macos-fuse-t/homebrew-cask/fuse-t)" }
        },
        "macfuse": {
            "installed": mf_inst,
            "loaded": mf_load,
            "kext_loaded": mf_load,
            "available": mf_inst && mf_load,
            "needs_reboot": mf_inst && !mf_load,
            "path": if mf_inst { Some("/Library/Filesystems/macfuse.fs") } else { None },
            "description": mf_desc
        },
        "nfs_loopback": {
            "available": nfs_bin.is_some(),
            "binary": pstr(&nfs_bin)
        },
        // Shared UI (`app/ui/app.js`) canonical keys + v2 shorthand keys
        "ntfs_engine": {
            "installed": ntfs_ok,
            "available": ntfs_ok,
            "binary": pstr(&ntfs3g),
            "probe_binary": pstr(&ntfs_probe),
            "repair_binary": pstr(&ntfsfix),
            "rw": ntfs_ok,
            "description": if ntfs_ok { "NTFS Full Read-Write (ntfs-3g + ntfsfix)" } else if ntfs3g.is_some() { "ntfs-3g found, waiting for FUSE-T or macFUSE runtime" } else { "ntfs-3g not found" }
        },
        "ntfs": {
            "available": ntfs_ok,
            "installed": ntfs_ok,
            "binary": pstr(&ntfs3g),
            "probe_binary": pstr(&ntfs_probe),
            "repair_binary": pstr(&ntfsfix),
            "rw": ntfs_ok
        },
        "ext4_engine": {
            "installed": ext_ok,
            "available": ext_ok,
            "rw": fuse2fs.is_some() && fuse_ok,
            "binary": pstr(&fuse2fs.clone().or(ext4fuse.clone()).or(ext2fuse.clone())),
            "fuse2fs_binary": pstr(&fuse2fs),
            "fuse2fs": pstr(&fuse2fs),
            "ext4fuse": pstr(&ext4fuse),
            "ext2fuse": pstr(&ext2fuse),
            "e2fsck": pstr(&e2fsck),
            "description": ext_desc
        },
        "ext": {
            "available": ext_ok,
            "installed": ext_ok,
            "rw": fuse2fs.is_some() && fuse_ok,
            "fuse2fs": pstr(&fuse2fs),
            "ext4fuse": pstr(&ext4fuse),
            "ext2fuse": pstr(&ext2fuse),
            "e2fsck": pstr(&e2fsck)
        },
        "ufs_engine": {
            "installed": ufs_ok,
            "available": ufs_ok,
            "rw": ufs_ok,
            "rw_capable": ufs_ok,
            "binary": pstr(&fuse_ufs),
            "probe_binary": pstr(&fuse_ufs_probe),
            "description": if ufs_ok { "FreeBSD UFS2 Full Read-Write (bundled fuse-ufs)" } else if fuse_ufs.is_some() { "fuse-ufs found, waiting for FUSE-T or macFUSE runtime" } else { "fuse-ufs not found" }
        },
        "ufs": {
            "available": ufs_ok,
            "installed": ufs_ok,
            "rw": ufs_ok,
            "binary": pstr(&fuse_ufs),
            "probe_binary": pstr(&fuse_ufs_probe)
        },
        "zfs_engine": {
            "installed": zfs_ok,
            "available": zfs_ok,
            "binary": pstr(&zpool),
            "zpool": pstr(&zpool),
            "zfs": pstr(&zfs),
            "description": if zfs_ok { "OpenZFS on macOS Active (zpool + zfs)" } else { "Optional OpenZFS (install OpenZFS on macOS)" }
        },
        "zfs": {
            "available": zfs_ok,
            "installed": zfs_ok,
            "zpool": pstr(&zpool),
            "zfs": pstr(&zfs)
        },
        "hvf_bridge_engine": {
            "installed": hvf_ok,
            "available": vm_mode != "unavailable",
            "hvf_available": caps.hv_support && !caps.is_amd_hackintosh,
            "hv_hardware_ready": caps.hv_support && !caps.is_amd_hackintosh,
            "amd_safe_fallback": caps.is_amd_hackintosh,
            "mode": vm_mode,
            "vm_helper": pstr(&vm_helper),
            "qemu": pstr(&qemu_bin),
            "qemu_binary": pstr(&qemu_bin),
            "dislocker_binary": pstr(&dislocker),
            "veracrypt_binary": pstr(&veracrypt),
            "lklfuse": pstr(&lklfuse)
        },
        "crypto": {
            "bitlocker": dislocker.is_some() || vm_mode != "unavailable",
            "luks": vm_mode != "unavailable",
            "veracrypt": veracrypt.is_some() || vm_mode != "unavailable",
            "dislocker": pstr(&dislocker),
            "veracrypt_binary": pstr(&veracrypt),
            "keychain_touchid": true
        }
    })
}

/// Flat boolean / nullable-path map matching `app/ui/app.js` `renderImageEnginesStatus()`
/// (avoids JS truthy-object bug where `{ available: false }` evaluates to `true`).
pub fn detect_image_engines() -> Value {
    let chk = |names: &[&str]| -> Option<String> {
        for n in names {
            if let Some(p) = find_trusted_binary(n) {
                return Some(p.to_string_lossy().to_string());
            }
        }
        None
    };

    let hdiutil = chk(&["hdiutil"]);
    let bsdtar = chk(&["bsdtar", "tar"]);
    let ditto = chk(&["ditto"]);
    let aa = chk(&["aa"]);
    let qemu_img = chk(&["qemu-img"]);
    let fuse_archive = chk(&["fuse-archive", "ratarmount", "archivemount"]);
    let squashfuse = chk(&["squashfuse"]);
    let erofsfuse = chk(&["erofsfuse", "erofs-fuse"]);
    let wimlib = chk(&["wimlib-imagex", "wimmount"]);
    let optical = chk(&["bchunk", "iat", "mdf2iso", "nrg2iso", "ccd2iso"]);
    let chdman = chk(&["chdman"]);
    let ewfmount = chk(&["ewfmount"]);
    let affuse = chk(&["affuse"]);
    let sevenzip = chk(&["7zz", "7z", "unar", "unrar"]);

    json!({
        "hdiutil": hdiutil.is_some(),
        "bsdtar": bsdtar.is_some(),
        "ditto": ditto.is_some(),
        "native_zip": true,
        "apple_archive": aa,
        "qemu_img": qemu_img,
        "fuse_archive": fuse_archive,
        "squashfuse": squashfuse,
        "erofs_fuse": erofsfuse,
        "erofsfuse": erofsfuse,
        "wimlib": wimlib,
        "optical": optical,
        "chdman": chdman,
        "ewfmount": ewfmount,
        "affuse": affuse,
        "sevenzip": sevenzip
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_detection_returns_consistent_hvf_and_ui_keys() {
        let eng = detect_engines();
        assert_eq!(
            eng["hvf_bridge_engine"]["hvf_available"],
            eng["hvf_bridge_engine"]["hv_hardware_ready"]
        );
        assert!(eng["system_daemon"]["running"].as_bool().unwrap_or(false));
        assert!(eng["ntfs_engine"].is_object());
        assert!(eng["ext4_engine"].is_object());
        assert!(eng["ufs_engine"].is_object());
        assert!(eng["zfs_engine"].is_object());
        let img = detect_image_engines();
        assert_eq!(img["hdiutil"], json!(true));
        assert_eq!(img["bsdtar"], json!(true));
        assert_eq!(img["native_zip"], json!(true));
    }
}
