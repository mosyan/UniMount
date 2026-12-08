//! macOS Filesystem & Image Engine Detector (Mach-O & Hardware-Aware)
//!
//! Detects: Apple FSKit (macOS 15.4+), FUSE-T (kextless), macFUSE (kext),
//! Apple NFSv4 loopback, NTFS-3G, FUSE2FS/ext4fuse, FUSE-UFS, OpenZFS,
//! Virtualization.framework (`unimount-vm-helper`), QEMU HVF/TCG (AMD safe!),
//! plus 13 image/archive engines (incl. AppleArchive `aa` / LZFSE).

use crate::macho_guard::{find_safe_dylib, find_trusted_binary};
use crate::platform_probe::get_platform_capabilities;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub fn macfuse_installed() -> bool {
    Path::new("/Library/Filesystems/macfuse.fs").exists()
}

pub fn macfuse_loaded() -> bool {
    if Path::new("/dev/macfuse0").exists() {
        return true;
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

pub fn any_fuse_ready() -> bool {
    let caps = get_platform_capabilities(false);
    caps.fskit_supported || fuse_t_installed() || (macfuse_installed() && macfuse_loaded())
}

pub fn vm_helper_path() -> Option<std::path::PathBuf> {
    find_trusted_binary("unimount-vm-helper")
}

pub fn detect_engines() -> Value {
    let caps = get_platform_capabilities(false);

    let mf_inst = macfuse_installed();
    let mf_load = macfuse_loaded();
    let ft_inst = fuse_t_installed();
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
    let dislocker = find_trusted_binary("dislocker").or_else(|| find_trusted_binary("dislocker-fuse"));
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

    let pstr = |p: &Option<std::path::PathBuf>| p.as_ref().map(|x| x.to_string_lossy().to_string());

    json!({
        "platform": "macos",
        "hardware_class": caps.hardware_class,
        "recommended_fuse": caps.recommended_fuse_backend,
        "fskit": {
            "supported": caps.fskit_supported,
            "available": caps.fskit_supported && find_trusted_binary("unimount-fskit-ext").is_some(),
            "kextless": true,
            "min_macos": "15.4"
        },
        "fuse_t": {
            "installed": ft_inst,
            "available": ft_inst,
            "kextless": true,
            "dylib": pstr(&find_safe_dylib("libfuse-t.dylib"))
        },
        "macfuse": {
            "installed": mf_inst,
            "loaded": mf_load,
            "available": mf_inst && mf_load,
            "needs_reboot": mf_inst && !mf_load
        },
        "nfs_loopback": {
            "available": nfs_bin.is_some(),
            "binary": pstr(&nfs_bin)
        },
        "ntfs": {
            "available": ntfs3g.is_some() && any_fuse_ready(),
            "binary": pstr(&ntfs3g),
            "probe_binary": pstr(&ntfs_probe),
            "repair_binary": pstr(&ntfsfix),
            "rw": ntfs3g.is_some()
        },
        "ext": {
            "available": (fuse2fs.is_some() || ext4fuse.is_some() || ext2fuse.is_some()) && any_fuse_ready(),
            "rw": fuse2fs.is_some(),
            "fuse2fs": pstr(&fuse2fs),
            "ext4fuse": pstr(&ext4fuse),
            "ext2fuse": pstr(&ext2fuse),
            "e2fsck": pstr(&e2fsck)
        },
        "ufs": {
            "available": fuse_ufs.is_some() && any_fuse_ready(),
            "rw": fuse_ufs.is_some(),
            "binary": pstr(&fuse_ufs),
            "probe_binary": pstr(&fuse_ufs_probe)
        },
        "zfs": {
            "available": zpool.is_some() && zfs.is_some(),
            "zpool": pstr(&zpool),
            "zfs": pstr(&zfs)
        },
        "hvf_bridge_engine": {
            "available": vm_mode != "unavailable",
            "hvf_available": caps.hv_support && !caps.is_amd_hackintosh,
            "hv_hardware_ready": caps.hv_support && !caps.is_amd_hackintosh,
            "amd_safe_fallback": caps.is_amd_hackintosh,
            "mode": vm_mode,
            "vm_helper": pstr(&vm_helper),
            "qemu": pstr(&qemu_bin),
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
    let aa = chk(&["aa"]);
    let qemu_img = chk(&["qemu-img"]);
    let fuse_archive = chk(&["fuse-archive", "ratarmount", "archivemount"]);
    let squashfuse = chk(&["squashfuse"]);
    let erofsfuse = chk(&["erofsfuse"]);
    let wimlib = chk(&["wimlib-imagex"]);
    let optical = chk(&["bchunk", "iat", "mdf2iso", "nrg2iso", "ccd2iso"]);
    let chdman = chk(&["chdman"]);
    let ewfmount = chk(&["ewfmount"]);
    let affuse = chk(&["affuse"]);
    let sevenzip = chk(&["7zz", "7z", "unar"]);

    json!({
        "hdiutil": { "available": hdiutil.is_some(), "binary": hdiutil },
        "apple_archive": { "available": aa.is_some(), "binary": aa },
        "bsdtar": { "available": bsdtar.is_some(), "binary": bsdtar },
        "qemu_img": { "available": qemu_img.is_some(), "binary": qemu_img },
        "fuse_archive": { "available": fuse_archive.is_some(), "binary": fuse_archive },
        "squashfuse": { "available": squashfuse.is_some(), "binary": squashfuse },
        "erofsfuse": { "available": erofsfuse.is_some(), "binary": erofsfuse },
        "wimlib": { "available": wimlib.is_some(), "binary": wimlib },
        "optical": { "available": optical.is_some(), "binary": optical },
        "chdman": { "available": chdman.is_some(), "binary": chdman },
        "ewfmount": { "available": ewfmount.is_some(), "binary": ewfmount },
        "affuse": { "available": affuse.is_some(), "binary": affuse },
        "sevenzip": { "available": sevenzip.is_some(), "binary": sevenzip }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_detection_returns_consistent_hvf_keys() {
        let eng = detect_engines();
        // Regression test for Ruby v1.0 key mismatch bug: both keys must match!
        assert_eq!(
            eng["hvf_bridge_engine"]["hvf_available"],
            eng["hvf_bridge_engine"]["hv_hardware_ready"]
        );
        let img = detect_image_engines();
        assert_eq!(img["hdiutil"]["available"], true);
    }
}

