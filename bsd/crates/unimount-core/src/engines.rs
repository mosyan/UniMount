//! Trusted Binary & Engine Detection for BSD Family (FreeBSD, NetBSD, OpenBSD, DragonFly)

use crate::{detect_bsd_flavor, BsdFlavor};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const TRUSTED_DIRS: &[&str] = &[
    "/sbin",
    "/usr/sbin",
    "/bin",
    "/usr/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/pkg/sbin",
    "/usr/pkg/bin",
];

pub fn find_trusted_binary(name: &str) -> Option<PathBuf> {
    for dir in TRUSTED_DIRS {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn detect_engines() -> Value {
    let flavor = detect_bsd_flavor();
    let has_ntfs3g = find_trusted_binary("ntfs-3g").is_some();
    let has_fuse_ext2 =
        find_trusted_binary("fuse-ext2").is_some() || find_trusted_binary("fuse2fs").is_some();
    let has_exfat = find_trusted_binary("mount.exfat-fuse").is_some()
        || find_trusted_binary("mount.exfat").is_some();
    let has_hfsfuse = find_trusted_binary("hfsfuse").is_some();
    let has_apfs_fuse = find_trusted_binary("apfs-fuse").is_some();
    let has_fsapfsmount = find_trusted_binary("fsapfsmount").is_some();
    let has_apfs = has_apfs_fuse || has_fsapfsmount;
    let has_zfs = find_trusted_binary("zfs").is_some() && find_trusted_binary("zpool").is_some();
    let has_geli = find_trusted_binary("geli").is_some();
    let has_cgd = find_trusted_binary("cgdconfig").is_some();
    let has_bioctl = find_trusted_binary("bioctl").is_some();
    let has_bhyve = find_trusted_binary("bhyve").is_some();
    let has_vmctl = find_trusted_binary("vmctl").is_some();
    let has_qemu = find_trusted_binary("qemu-system-x86_64").is_some()
        || find_trusted_binary("qemu-system-aarch64").is_some();
    let has_smartctl = find_trusted_binary("smartctl").is_some();
    let has_ddrescue = find_trusted_binary("ddrescue").is_some();
    let has_fstat = find_trusted_binary("fstat").is_some();
    let has_bindfs = find_trusted_binary("bindfs").is_some();
    let has_mdconfig = find_trusted_binary("mdconfig").is_some();
    let has_vndconfig =
        find_trusted_binary("vndconfig").is_some() || find_trusted_binary("vnconfig").is_some();

    let pkg_install_hint = match flavor {
        BsdFlavor::OpenBsd => "pkg_add ntfs_3g exfat-fuse e2fsprogs smartmontools",
        BsdFlavor::NetBsd => "pkgin install fuse-ntfs-3g fuse-exfat e2fsprogs smartmontools",
        BsdFlavor::DragonFlyBsd => "pkg install fusefs-ntfs fusefs-exfat fusefs-ext2 smartmontools",
        _ => "pkg install fusefs-ntfs fusefs-ext2 fusefs-exfat fusefs-hfsfuse fusefs-bindfs smartmontools",
    };

    json!({
        "platform": "bsd",
        "bsd_flavor": flavor.as_str(),
        "ufs_native": true,
        "zfs_native": has_zfs,
        "ntfs_3g": has_ntfs3g,
        "fuse_ext2": has_fuse_ext2,
        "fuse_exfat": has_exfat,
        "fuse_hfs": has_hfsfuse,
        "fuse_apfs": has_apfs,
        "apfs_fuse_native": has_apfs_fuse,
        "fsapfsmount": has_fsapfsmount,
        "geli": has_geli,
        "cgd": has_cgd,
        "softraid_bioctl": has_bioctl,
        "bhyve": has_bhyve,
        "openbsd_vmm": has_vmctl,
        "qemu": has_qemu,
        "smartctl": has_smartctl,
        "ddrescue": has_ddrescue,
        "fstat": has_fstat,
        "bindfs": has_bindfs,
        "image_loop": has_mdconfig || has_vndconfig,
        "pkg_install_hint": pkg_install_hint
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_engines_reports_bsd_platform() {
        let eng = detect_engines();
        assert_eq!(eng["platform"], "bsd");
        assert_eq!(eng["ufs_native"], true);
        assert!(find_trusted_binary("sh").is_some());
    }
}
