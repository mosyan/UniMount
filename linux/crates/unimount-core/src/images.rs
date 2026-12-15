//! Linux Zero-Copy Disk Image, Virtual Disk (`losetup -P`, `qemu-nbd`), Native CoW Overlay,
//! SquashFS/EROFS, Forensic (`ewfmount`, `affuse`), Archive (`fuse-archive`, `bsdtar`, `7z`),
//! Image Inspector & Converter Engine

use crate::config::{
    load_config, load_mounted_images_raw, record_recent_image, save_mounted_images,
    update_mounted_images,
};
use crate::engines::{find_binary, kernel_fs_available, staging_base_dir};
use crate::logging::log;
use crate::magic::detect_image_magic;
use crate::models::MountedImage;
use crate::mount::syncfs_path;
use crate::naming::sanitize_volume_name;
use crate::security::{is_root, safe_remove_managed_dir};
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn list_mounted_images() -> Vec<MountedImage> {
    let mut items = load_mounted_images_raw();
    let before = items.len();
    let active_mps: std::collections::HashSet<String> = crate::linux_disk::read_active_mounts()
        .into_iter()
        .map(|m| m.mount_point)
        .collect();
    // Retain if either directory exists OR still present in /proc/self/mountinfo (e.g. ENOTCONN zombie FUSE)
    items.retain(|i| Path::new(&i.mount_point).exists() || active_mps.contains(&i.mount_point));
    if items.len() != before {
        save_mounted_images(&items);
    }
    items
}

fn next_free_nbd_device() -> Option<String> {
    let _ = Command::new("modprobe")
        .args(["nbd", "max_part=16"])
        .status();
    for idx in 0..16 {
        let dev = format!("/dev/nbd{}", idx);
        let pid_file = format!("/sys/block/nbd{}/pid", idx);
        if Path::new(&dev).exists() && !Path::new(&pid_file).exists() {
            return Some(dev);
        }
    }
    None
}

fn try_mount_single_block_dev(dev: &str, target_dir: &Path, readonly: bool) -> bool {
    let mp = target_dir.to_string_lossy();
    let opts = if readonly { "ro,noatime" } else { "rw" };
    if Command::new("mount")
        .args(["-o", opts, dev, &mp])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return true;
    }
    let (uid, gid, _, _) = crate::security::resolve_desktop_user();
    // Try NTFS (kernel ntfs3 -> ntfs-3g)
    let ntfs_opts = format!("{},uid={},gid={},iocharset=utf8", opts, uid, gid);
    if Command::new("mount")
        .args(["-t", "ntfs3", "-o", &ntfs_opts, dev, &mp])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(ntfs3g) = find_binary("ntfs-3g") {
        let n3_opts = format!("{},uid={},gid={}", opts, uid, gid);
        if Command::new(ntfs3g)
            .args(["-o", &n3_opts, dev, &mp])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return true;
        }
    }
    // Try APFS (`apfs-fuse` strict R/O)
    if let Some(apfs) = find_binary("apfs-fuse") {
        let apfs_opts = format!("allow_other,uid={},gid={}", uid, gid);
        if Command::new(apfs)
            .args(["-o", &apfs_opts, dev, &mp])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn settle_block_partitions(dev_node: &str) {
    if let Some(pp) = find_binary("partprobe") {
        let _ = Command::new(pp).arg(dev_node).output();
    }
    if let Some(udev) = find_binary("udevadm") {
        let _ = Command::new(udev).args(["settle", "--timeout=3"]).output();
    } else {
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

fn mount_block_or_partitions(
    dev_node: &str,
    mount_root: &Path,
    readonly: bool,
) -> Result<(String, Vec<String>), String> {
    fs::create_dir_all(mount_root).map_err(|e| e.to_string())?;

    // Direct mount attempt (unpartitioned ISO / ext4 / fat / ntfs / apfs / squashfs image)
    if try_mount_single_block_dev(dev_node, mount_root, readonly) {
        return Ok((mount_root.to_string_lossy().to_string(), Vec::new()));
    }

    // Multi-partition image: mount every partition node (e.g. `/dev/loop0p1`, `/dev/nbd0p2`)
    let mut sub_mounts = Vec::new();
    for p in 1..=16 {
        let part_dev = format!("{}p{}", dev_node, p);
        if !Path::new(&part_dev).exists() {
            continue;
        }
        let sub_dir = mount_root.join(format!("part_{}", p));
        let _ = fs::create_dir_all(&sub_dir);
        if try_mount_single_block_dev(&part_dev, &sub_dir, readonly) {
            sub_mounts.push(sub_dir.to_string_lossy().to_string());
        } else {
            let _ = fs::remove_dir(&sub_dir);
        }
    }

    if !sub_mounts.is_empty() {
        Ok((mount_root.to_string_lossy().to_string(), sub_mounts))
    } else {
        Err(format!(
            "Attached {} but no mountable filesystem or partition could be mounted.",
            dev_node
        ))
    }
}

pub fn mount_image(file_path: &str, requested_mode: &str) -> Value {
    let path = Path::new(file_path);
    if !path.is_file() {
        return json!({ "success": false, "message": format!("File not found: {}", file_path) });
    }

    let cfg = load_config();
    let forensic = cfg.global_settings.mount_profile == "forensic";
    let mode = if forensic || requested_mode.eq_ignore_ascii_case("ro") {
        "ro"
    } else {
        "rw"
    };
    let readonly = mode == "ro";

    let magic = detect_image_magic(path);
    let fmt = magic.format.as_str();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image")
        .to_string();

    if matches!(fmt, "luks" | "bitlocker" | "hc" | "tc") {
        return json!({
            "success": false,
            "requires_password": true,
            "encryption_type": if matches!(fmt, "hc" | "tc") { "veracrypt" } else { fmt },
            "message": format!("{} is an encrypted container ({}). Unlock with passphrase.", file_name, fmt.to_uppercase())
        });
    }

    let id = format!("img_{}_{}", sanitize_volume_name(&file_name), rand::random::<u16>());
    let mount_dir = staging_base_dir("mounts").join(&id);
    let _ = fs::create_dir_all(&mount_dir);

    // 1. Raw / ISO / IMG / DD -> Native kernel `losetup --partscan`
    if matches!(fmt, "iso" | "raw" | "img" | "dd") {
        if !is_root() {
            return json!({ "success": false, "requires_root": true, "message": "Root privileges required for losetup loop mount." });
        }
        let mut args = vec!["--find", "--show", "--partscan"];
        if readonly {
            args.push("--read-only");
        }
        args.push(file_path);
        let out = match Command::new("losetup").args(&args).output() {
            Ok(o) if o.status.success() => o,
            Ok(o) => {
                return json!({ "success": false, "message": format!("losetup failed: {}", String::from_utf8_lossy(&o.stderr).trim()) });
            }
            Err(e) => return json!({ "success": false, "message": e.to_string() }),
        };
        let loop_dev = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !readonly {
            let _ = crate::mount::set_block_device_readonly(&loop_dev, false);
        }
        settle_block_partitions(&loop_dev);
        match mount_block_or_partitions(&loop_dev, &mount_dir, readonly) {
            Ok((mp, subs)) => {
                return register_mounted_image(MountedImage {
                    id,
                    file_path: file_path.to_string(),
                    file_name,
                    format: fmt.to_string(),
                    engine: "kernel:losetup".to_string(),
                    mount_point: mp,
                    dev_node: Some(loop_dev),
                    staging_dir: None,
                    pid: None,
                    mode: mode.to_string(),
                    overlay: false,
                    overlay_path: None,
                    sub_mounts: subs,
                    mounted_at: Utc::now().to_rfc3339(),
                });
            }
            Err(e) => {
                let _ = Command::new("losetup").args(["-d", &loop_dev]).status();
                let _ = safe_remove_managed_dir(&mount_dir);
                return json!({ "success": false, "message": e });
            }
        }
    }

    // 2. VM Virtual Disks (.qcow2, .vmdk, .vdi, .vhd, .vhdx) -> Zero-Copy `qemu-nbd`
    if matches!(fmt, "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx") {
        if !is_root() {
            return json!({ "success": false, "requires_root": true, "message": "Root privileges required for qemu-nbd mount." });
        }
        let Some(qemu_nbd) = find_binary("qemu-nbd") else {
            return json!({
                "success": false,
                "missing_engine": true,
                "message": "qemu-nbd not installed. Install `qemu-utils` for zero-copy VM disk mounting."
            });
        };
        let Some(nbd_dev) = next_free_nbd_device() else {
            return json!({ "success": false, "message": "No free /dev/nbdX devices available (ensure nbd kernel module is loaded)." });
        };

        let mut args = vec!["--connect", &nbd_dev];
        if readonly {
            args.push("--read-only");
        }
        args.push(file_path);

        let out = match Command::new(&qemu_nbd).args(&args).output() {
            Ok(o) if o.status.success() => o,
            Ok(o) => {
                return json!({ "success": false, "message": format!("qemu-nbd failed: {}", String::from_utf8_lossy(&o.stderr).trim()) });
            }
            Err(e) => return json!({ "success": false, "message": e.to_string() }),
        };
        let _ = out;
        settle_block_partitions(&nbd_dev);
        match mount_block_or_partitions(&nbd_dev, &mount_dir, readonly) {
            Ok((mp, subs)) => {
                return register_mounted_image(MountedImage {
                    id,
                    file_path: file_path.to_string(),
                    file_name,
                    format: fmt.to_string(),
                    engine: "qemu-nbd".to_string(),
                    mount_point: mp,
                    dev_node: Some(nbd_dev),
                    staging_dir: None,
                    pid: None,
                    mode: mode.to_string(),
                    overlay: false,
                    overlay_path: None,
                    sub_mounts: subs,
                    mounted_at: Utc::now().to_rfc3339(),
                });
            }
            Err(e) => {
                let _ = Command::new(&qemu_nbd).args(["--disconnect", &nbd_dev]).status();
                let _ = safe_remove_managed_dir(&mount_dir);
                return json!({ "success": false, "message": e });
            }
        }
    }

    // 3. SquashFS / AppImage / EROFS
    if matches!(fmt, "squashfs" | "appimage" | "erofs") {
        let fuse_tool = if fmt == "erofs" {
            find_binary("erofsfuse")
        } else {
            find_binary("squashfuse")
        };
        if let Some(tool) = fuse_tool {
            let out = Command::new(&tool)
                .args([file_path, &mount_dir.to_string_lossy()])
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    return register_mounted_image(MountedImage {
                        id,
                        file_path: file_path.to_string(),
                        file_name,
                        format: fmt.to_string(),
                        engine: Path::new(&tool)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("fuse")
                            .to_string(),
                        mount_point: mount_dir.to_string_lossy().to_string(),
                        dev_node: None,
                        staging_dir: None,
                        pid: None,
                        mode: "ro".to_string(),
                        overlay: false,
                        overlay_path: None,
                        sub_mounts: Vec::new(),
                        mounted_at: Utc::now().to_rfc3339(),
                    });
                }
            }
        }
        if is_root()
            && fmt != "appimage"
            && kernel_fs_available(fmt)
            && Command::new("mount")
                .args(["-t", fmt, "-o", "loop,ro", file_path, &mount_dir.to_string_lossy()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        {
            return register_mounted_image(MountedImage {
                id,
                file_path: file_path.to_string(),
                file_name,
                format: fmt.to_string(),
                engine: format!("kernel:{}", fmt),
                mount_point: mount_dir.to_string_lossy().to_string(),
                dev_node: None,
                staging_dir: None,
                pid: None,
                mode: "ro".to_string(),
                overlay: false,
                overlay_path: None,
                sub_mounts: Vec::new(),
                mounted_at: Utc::now().to_rfc3339(),
            });
        }
        let _ = safe_remove_managed_dir(&mount_dir);
        return json!({
            "success": false,
            "missing_engine": true,
            "message": format!("Install `squashfuse`/`erofsfuse` or run as root to mount {} images.", fmt)
        });
    }

    // 4. Forensic E01 / Ex01 / AFF (`ewfmount`, `affuse`)
    if matches!(fmt, "e01" | "ex01" | "aff") {
        let tool_name = if fmt == "aff" { "affuse" } else { "ewfmount" };
        let Some(tool) = find_binary(tool_name) else {
            let _ = safe_remove_managed_dir(&mount_dir);
            return json!({
                "success": false,
                "missing_engine": true,
                "message": format!("Install `{}` (ewf-tools / afflib-tools) to mount forensic {} images.", tool_name, fmt.to_uppercase())
            });
        };
        let out = Command::new(&tool)
            .args([file_path, &mount_dir.to_string_lossy()])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                return register_mounted_image(MountedImage {
                    id,
                    file_path: file_path.to_string(),
                    file_name,
                    format: fmt.to_string(),
                    engine: tool_name.to_string(),
                    mount_point: mount_dir.to_string_lossy().to_string(),
                    dev_node: None,
                    staging_dir: None,
                    pid: None,
                    mode: "ro".to_string(),
                    overlay: false,
                    overlay_path: None,
                    sub_mounts: Vec::new(),
                    mounted_at: Utc::now().to_rfc3339(),
                });
            }
        }
        let _ = safe_remove_managed_dir(&mount_dir);
        return json!({ "success": false, "message": format!("{} failed mounting {}", tool_name, file_name) });
    }

    // 4a. Android Sparse Image (`system.img` / `vendor.img` — EROFS/F2FS/EXT4) via `simg2img`
    if fmt == "android_sparse" {
        if !is_root() {
            let _ = safe_remove_managed_dir(&mount_dir);
            return json!({ "success": false, "requires_root": true, "message": "Root privileges required to loop-mount Android sparse images." });
        }
        let Some(simg2img) = find_binary("simg2img") else {
            let _ = safe_remove_managed_dir(&mount_dir);
            return json!({
                "success": false,
                "missing_engine": true,
                "message": "Install `simg2img` (`android-sdk-libsparse-utils` / `android-tools`) to mount Android sparse images."
            });
        };
        let stage_dir = staging_base_dir("staging").join(&id);
        let _ = fs::create_dir_all(&stage_dir);
        let raw_img = stage_dir.join("android_raw.img");
        if Command::new(simg2img)
            .args([file_path, &raw_img.to_string_lossy()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            if let Ok(o) = Command::new("losetup")
                .args(["--find", "--show", "--partscan", "--read-only", &raw_img.to_string_lossy()])
                .output()
            {
                if o.status.success() {
                    let loop_dev = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    settle_block_partitions(&loop_dev);
                    if let Ok((mp, subs)) = mount_block_or_partitions(&loop_dev, &mount_dir, true) {
                        return register_mounted_image(MountedImage {
                            id,
                            file_path: file_path.to_string(),
                            file_name,
                            format: fmt.to_string(),
                            engine: "simg2img+losetup".to_string(),
                            mount_point: mp,
                            dev_node: Some(loop_dev),
                            staging_dir: Some(stage_dir.to_string_lossy().to_string()),
                            pid: None,
                            mode: "ro".to_string(),
                            overlay: false,
                            overlay_path: None,
                            sub_mounts: subs,
                            mounted_at: Utc::now().to_rfc3339(),
                        });
                    }
                    let _ = Command::new("losetup").args(["-d", &loop_dev]).status();
                }
            }
        }
        let _ = safe_remove_managed_dir(&stage_dir);
    }

    // 4b. Specialized formats: Apple DMG (`dmg2img`), Windows WIM (`wimlib-imagex`),
    //     Optical BIN/MDF/NRG/CDI (`iat`), MAME CHD (`chdman`) -> stage/convert & mount
    if fmt == "wim" {
        if let Some(wimlib) = find_binary("wimlib-imagex") {
            let out = Command::new(&wimlib)
                .args(["mount", file_path, "1", &mount_dir.to_string_lossy()])
                .output();
            if out.map(|o| o.status.success()).unwrap_or(false) {
                return register_mounted_image(MountedImage {
                    id,
                    file_path: file_path.to_string(),
                    file_name,
                    format: fmt.to_string(),
                    engine: "wimlib-imagex".to_string(),
                    mount_point: mount_dir.to_string_lossy().to_string(),
                    dev_node: None,
                    staging_dir: None,
                    pid: None,
                    mode: "ro".to_string(),
                    overlay: false,
                    overlay_path: None,
                    sub_mounts: Vec::new(),
                    mounted_at: Utc::now().to_rfc3339(),
                });
            }
        }
    }

    if fmt == "dmg" && is_root() {
        if let Some(dmg2img) = find_binary("dmg2img") {
            let stage_dir = staging_base_dir("staging").join(&id);
            let _ = fs::create_dir_all(&stage_dir);
            let raw_img = stage_dir.join("converted.img");
            if Command::new(dmg2img)
                .args([file_path, &raw_img.to_string_lossy()])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                if let Ok(o) = Command::new("losetup")
                    .args(["--find", "--show", "--partscan", "--read-only", &raw_img.to_string_lossy()])
                    .output()
                {
                    if o.status.success() {
                        let loop_dev = String::from_utf8_lossy(&o.stdout).trim().to_string();
                        settle_block_partitions(&loop_dev);
                        if let Ok((mp, subs)) = mount_block_or_partitions(&loop_dev, &mount_dir, true) {
                            return register_mounted_image(MountedImage {
                                id,
                                file_path: file_path.to_string(),
                                file_name,
                                format: fmt.to_string(),
                                engine: "dmg2img+losetup".to_string(),
                                mount_point: mp,
                                dev_node: Some(loop_dev),
                                staging_dir: Some(stage_dir.to_string_lossy().to_string()),
                                pid: None,
                                mode: "ro".to_string(),
                                overlay: false,
                                overlay_path: None,
                                sub_mounts: subs,
                                mounted_at: Utc::now().to_rfc3339(),
                            });
                        }
                        let _ = Command::new("losetup").args(["-d", &loop_dev]).status();
                    }
                }
            }
            let _ = safe_remove_managed_dir(&stage_dir);
        }
    }

    if matches!(fmt, "bin" | "mdf" | "nrg" | "cdi" | "chd") && is_root() {
        let stage_dir = staging_base_dir("staging").join(&id);
        let _ = fs::create_dir_all(&stage_dir);
        let iso_out = stage_dir.join("converted.iso");
        let converted = if fmt == "chd" {
            find_binary("chdman")
                .map(|bin| {
                    Command::new(bin)
                        .args(["extractraw", "-i", file_path, "-o", &iso_out.to_string_lossy()])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                })
                .unwrap_or(false)
        } else {
            find_binary("iat")
                .map(|bin| {
                    Command::new(bin)
                        .args([file_path, &iso_out.to_string_lossy()])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                })
                .filter(|&ok| ok)
                .unwrap_or_else(|| {
                    // Fallback to `bchunk` when matching `.cue` sheet sits next to `.bin`
                    let cue_path = Path::new(file_path).with_extension("cue");
                    if fmt == "bin" && cue_path.is_file() {
                        if let Some(bc) = find_binary("bchunk") {
                            let prefix = stage_dir.join("track");
                            let ok = Command::new(bc)
                                .args([
                                    file_path,
                                    &cue_path.to_string_lossy(),
                                    &prefix.to_string_lossy(),
                                ])
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false);
                            let track1 = stage_dir.join("track01.iso");
                            if ok && track1.is_file() {
                                let _ = fs::rename(&track1, &iso_out);
                                return true;
                            }
                        }
                    }
                    false
                })
        };
        if converted && iso_out.is_file() {
            if let Ok(o) = Command::new("losetup")
                .args(["--find", "--show", "--read-only", &iso_out.to_string_lossy()])
                .output()
            {
                if o.status.success() {
                    let loop_dev = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if let Ok((mp, subs)) = mount_block_or_partitions(&loop_dev, &mount_dir, true) {
                        return register_mounted_image(MountedImage {
                            id,
                            file_path: file_path.to_string(),
                            file_name,
                            format: fmt.to_string(),
                            engine: if fmt == "chd" { "chdman+losetup" } else { "iat+losetup" }.to_string(),
                            mount_point: mp,
                            dev_node: Some(loop_dev),
                            staging_dir: Some(stage_dir.to_string_lossy().to_string()),
                            pid: None,
                            mode: "ro".to_string(),
                            overlay: false,
                            overlay_path: None,
                            sub_mounts: subs,
                            mounted_at: Utc::now().to_rfc3339(),
                        });
                    }
                    let _ = Command::new("losetup").args(["-d", &loop_dev]).status();
                }
            }
        }
        let _ = safe_remove_managed_dir(&stage_dir);
    }

    // 5. Archives & Compound Packages (zip, tar*, 7z, rar, dmg, ipsw, ova, wim)
    if let Some(fa) = find_binary("fuse-archive")
        .or_else(|| find_binary("ratarmount"))
        .or_else(|| find_binary("archivemount"))
    {
        let out = Command::new(&fa)
            .args([file_path, &mount_dir.to_string_lossy()])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                return register_mounted_image(MountedImage {
                    id,
                    file_path: file_path.to_string(),
                    file_name,
                    format: fmt.to_string(),
                    engine: Path::new(&fa).file_name().and_then(|s| s.to_str()).unwrap_or("fuse-archive").to_string(),
                    mount_point: mount_dir.to_string_lossy().to_string(),
                    dev_node: None,
                    staging_dir: None,
                    pid: None,
                    mode: "ro".to_string(),
                    overlay: false,
                    overlay_path: None,
                    sub_mounts: Vec::new(),
                    mounted_at: Utc::now().to_rfc3339(),
                });
            }
        }
    }

    // Extraction staging fallback via bsdtar / 7z / tar
    let staging_dir = staging_base_dir("staging").join(&id);
    let _ = fs::create_dir_all(&staging_dir);
    let extracted = if let Some(bt) = find_binary("bsdtar") {
        Command::new(bt)
            .args([
                "-xf",
                file_path,
                "-C",
                &staging_dir.to_string_lossy(),
                "--no-same-owner",
                "--no-same-permissions",
                "--secure",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else if let Some(sz) = find_binary("7z").or_else(|| find_binary("7zz")) {
        Command::new(sz)
            .args(["x", "-y", &format!("-o{}", staging_dir.display()), file_path])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else if matches!(fmt, "tar" | "tar.gz" | "tar.xz" | "tar.zst" | "tar.bz2") {
        Command::new("tar")
            .args([
                "-xf",
                file_path,
                "-C",
                &staging_dir.to_string_lossy(),
                "--no-same-owner",
                "--no-same-permissions",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        false
    };

    let _ = safe_remove_managed_dir(&mount_dir);
    if extracted {
        return register_mounted_image(MountedImage {
            id,
            file_path: file_path.to_string(),
            file_name,
            format: fmt.to_string(),
            engine: "staging-extract".to_string(),
            mount_point: staging_dir.to_string_lossy().to_string(),
            dev_node: None,
            staging_dir: Some(staging_dir.to_string_lossy().to_string()),
            pid: None,
            mode: "ro".to_string(),
            overlay: false,
            overlay_path: None,
            sub_mounts: Vec::new(),
            mounted_at: Utc::now().to_rfc3339(),
        });
    }

    let _ = safe_remove_managed_dir(&staging_dir);
    json!({
        "success": false,
        "missing_engine": true,
        "message": format!("Unsupported or missing engine for '{}' ({}). Install `fuse-archive`, `libarchive-tools`, `7zip`, or `qemu-utils`.", file_name, fmt)
    })
}

/// Live ISO & SquashFS RAM-Overlay Mounter (`overlayfs` backed by `tmpfs` in RAM).
/// Mounts the source `.iso` / `.squashfs` / `.erofs` / `.img` strictly Read-Only as `lowerdir`
/// and overlays a writable `tmpfs` (`upperdir` + `workdir`) in RAM so users can edit configs
/// or test packages inside a live image without ever modifying or repacking the original file!
pub fn mount_image_ram_overlay(file_path: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required for Live ISO/SquashFS RAM-Overlay (`overlayfs` + `tmpfs`)."
        });
    }
    let path = Path::new(file_path);
    if !path.is_file() {
        return json!({ "success": false, "message": format!("Image file not found: {}", file_path) });
    }
    if !kernel_fs_available("overlay") {
        return json!({ "success": false, "missing_engine": true, "message": "Kernel `overlay` filesystem module not available." });
    }

    let magic = detect_image_magic(path);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image")
        .to_string();
    let stem = sanitize_volume_name(
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("image"),
    );
    let id = format!("ramov_{}_{}", stem, rand::random::<u16>());
    let stage = staging_base_dir("overlays").join(&id);
    let lower_dir = stage.join("lower");
    let ram_dir = stage.join("ram");
    let mount_dir = crate::linux_disk::default_mount_base().join(format!("{}_RAM_Overlay", stem));

    if let Err(e) = fs::create_dir_all(&lower_dir)
        .and_then(|_| fs::create_dir_all(&ram_dir))
        .and_then(|_| fs::create_dir_all(&mount_dir))
    {
        return json!({ "success": false, "message": e.to_string() });
    }

    let Some(losetup) = find_binary("losetup") else {
        let _ = safe_remove_managed_dir(&stage);
        return json!({ "success": false, "missing_engine": true, "message": "`losetup` not installed." });
    };
    let Ok(lo_out) = Command::new(&losetup)
        .args(["--find", "--show", "--partscan", "--read-only", file_path])
        .output()
    else {
        let _ = safe_remove_managed_dir(&stage);
        return json!({ "success": false, "message": "Failed invoking losetup." });
    };
    if !lo_out.status.success() {
        let _ = safe_remove_managed_dir(&stage);
        return json!({ "success": false, "message": format!("losetup failed: {}", String::from_utf8_lossy(&lo_out.stderr).trim()) });
    }
    let loop_dev = String::from_utf8_lossy(&lo_out.stdout).trim().to_string();
    settle_block_partitions(&loop_dev);
    let lower_str = lower_dir.to_string_lossy().to_string();
    let ram_str = ram_dir.to_string_lossy().to_string();
    let mp_str = mount_dir.to_string_lossy().to_string();

    let lower_ok = try_mount_single_block_dev(&loop_dev, &lower_dir, true)
        || (Path::new(&format!("{}p1", loop_dev)).exists()
            && try_mount_single_block_dev(&format!("{}p1", loop_dev), &lower_dir, true));
    if !lower_ok {
        let _ = Command::new(&losetup).args(["-d", &loop_dev]).status();
        let _ = safe_remove_managed_dir(&stage);
        return json!({ "success": false, "message": format!("Failed mounting {} read-only as overlay lowerdir.", file_name) });
    }

    if !Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=25%", "tmpfs", &ram_str])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        let _ = Command::new("umount").arg(&lower_str).status();
        let _ = Command::new(&losetup).args(["-d", &loop_dev]).status();
        let _ = safe_remove_managed_dir(&stage);
        return json!({ "success": false, "message": "Failed mounting tmpfs RAM layer." });
    }
    let upper_dir = ram_dir.join("upper");
    let work_dir = ram_dir.join("work");
    let _ = fs::create_dir_all(&upper_dir);
    let _ = fs::create_dir_all(&work_dir);
    // Grant desktop user write ownership on the volatile tmpfs upperdir so non-root users
    // can write/modify files inside RAM-Overlay even when lowerdir is a root-owned SquashFS/ISO!
    let (desktop_uid, desktop_gid, _, _) = crate::security::resolve_desktop_user();
    if desktop_uid >= 1000 {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&upper_dir, fs::Permissions::from_mode(0o775));
        if let Ok(cp) = std::ffi::CString::new(upper_dir.to_string_lossy().as_bytes()) {
            unsafe {
                libc::lchown(cp.as_ptr(), desktop_uid, desktop_gid);
            }
        }
        if let Ok(cp) = std::ffi::CString::new(mount_dir.to_string_lossy().as_bytes()) {
            unsafe {
                libc::lchown(cp.as_ptr(), desktop_uid, desktop_gid);
            }
        }
    }

    let ov_opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        lower_str,
        upper_dir.to_string_lossy(),
        work_dir.to_string_lossy()
    );
    match Command::new("mount")
        .args(["-t", "overlay", "overlay", "-o", &ov_opts, &mp_str])
        .output()
    {
        Ok(o) if o.status.success() => register_mounted_image(MountedImage {
            id,
            file_path: file_path.to_string(),
            file_name,
            format: magic.format,
            engine: "overlayfs+tmpfs".to_string(),
            mount_point: mp_str,
            dev_node: Some(loop_dev),
            staging_dir: Some(stage.to_string_lossy().to_string()),
            pid: None,
            mode: "rw (ram-overlay)".to_string(),
            overlay: true,
            overlay_path: None,
            sub_mounts: vec![ram_str, lower_str],
            mounted_at: Utc::now().to_rfc3339(),
        }),
        Ok(o) => {
            let _ = Command::new("umount").arg(&ram_str).status();
            let _ = Command::new("umount").arg(&lower_str).status();
            let _ = Command::new(&losetup).args(["-d", &loop_dev]).status();
            let _ = safe_remove_managed_dir(&stage);
            let _ = fs::remove_dir(&mount_dir);
            json!({
                "success": false,
                "message": format!("overlayfs mount failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            })
        }
        Err(e) => {
            let _ = Command::new("umount").arg(&ram_str).status();
            let _ = Command::new("umount").arg(&lower_str).status();
            let _ = Command::new(&losetup).args(["-d", &loop_dev]).status();
            let _ = safe_remove_managed_dir(&stage);
            let _ = fs::remove_dir(&mount_dir);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

/// Mount any disk image with a temporary Copy-on-Write (`qcow2` backing) overlay via `qemu-nbd`!
/// Keeps the original backing image 100% untouched until user explicitly chooses `commit` or `discard`.
pub fn mount_image_overlay(file_path: &str) -> Value {
    let path = Path::new(file_path);
    if !path.is_file() {
        return json!({ "success": false, "message": format!("File not found: {}", file_path) });
    }
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for CoW Overlay mount." });
    }
    let Some(qemu_img) = find_binary("qemu-img") else {
        return json!({ "success": false, "missing_engine": true, "message": "Install `qemu-utils` (`qemu-img` & `qemu-nbd`) for CoW Overlay mounts." });
    };
    let Some(qemu_nbd) = find_binary("qemu-nbd") else {
        return json!({ "success": false, "missing_engine": true, "message": "Install `qemu-utils` (`qemu-nbd`) for CoW Overlay mounts." });
    };
    let Some(nbd_dev) = next_free_nbd_device() else {
        return json!({ "success": false, "message": "No free /dev/nbdX devices available." });
    };

    let magic = detect_image_magic(path);
    if !matches!(
        magic.format.as_str(),
        "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx" | "raw" | "img" | "dd" | "iso"
    ) {
        return json!({
            "success": false,
            "message": format!(
                "CoW Overlay only supports block disk images (qcow2, vmdk, vdi, vhd, vhdx, raw, img, iso); '{}' detected as '{}'.",
                file_path, magic.format
            )
        });
    }
    let backing_fmt = match magic.format.as_str() {
        "qcow2" | "vmdk" | "vdi" | "vhdx" => magic.format.as_str(),
        "vhd" => "vpc",
        _ => "raw",
    };

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image")
        .to_string();
    let id = format!("cow_{}_{}", sanitize_volume_name(&file_name), rand::random::<u16>());
    let cow_dir = staging_base_dir("cow");
    let _ = fs::create_dir_all(&cow_dir);
    let overlay_file = cow_dir.join(format!("{}.qcow2", id));
    let mount_dir = staging_base_dir("mounts").join(&id);

    let canonical = fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(file_path));
    let create_out = Command::new(&qemu_img)
        .args([
            "create",
            "-f",
            "qcow2",
            "-b",
            &canonical.to_string_lossy(),
            "-F",
            backing_fmt,
            &overlay_file.to_string_lossy(),
        ])
        .output();

    if !create_out.map(|o| o.status.success()).unwrap_or(false) {
        return json!({ "success": false, "message": "Failed creating qcow2 CoW overlay backing file." });
    }

    let nbd_out = Command::new(&qemu_nbd)
        .args(["--connect", &nbd_dev, &overlay_file.to_string_lossy()])
        .output();
    if !nbd_out.map(|o| o.status.success()).unwrap_or(false) {
        let _ = fs::remove_file(&overlay_file);
        return json!({ "success": false, "message": "Failed attaching CoW overlay via qemu-nbd." });
    }

    settle_block_partitions(&nbd_dev);
    match mount_block_or_partitions(&nbd_dev, &mount_dir, false) {
        Ok((mp, subs)) => register_mounted_image(MountedImage {
            id,
            file_path: file_path.to_string(),
            file_name,
            format: magic.format,
            engine: "qemu-nbd (CoW Overlay)".to_string(),
            mount_point: mp,
            dev_node: Some(nbd_dev),
            staging_dir: None,
            pid: None,
            mode: "cow".to_string(),
            overlay: true,
            overlay_path: Some(overlay_file.to_string_lossy().to_string()),
            sub_mounts: subs,
            mounted_at: Utc::now().to_rfc3339(),
        }),
        Err(e) => {
            let _ = Command::new(&qemu_nbd).args(["--disconnect", &nbd_dev]).status();
            let _ = fs::remove_file(&overlay_file);
            let _ = safe_remove_managed_dir(&mount_dir);
            json!({ "success": false, "message": e })
        }
    }
}

fn register_mounted_image(item: MountedImage) -> Value {
    record_recent_image(&item.file_path, &item.format);
    update_mounted_images(|items| {
        items.push(item.clone());
    });
    crate::desktop_integration::sync_all_desktop_presentations();
    log(
        "INFO",
        &format!(
            "[IMAGE] SUKSES: Mounted {} ({}) at {} via {}",
            item.file_name, item.mode, item.mount_point, item.engine
        ),
    );
    json!({
        "success": true,
        "id": item.id,
        "mount_point": item.mount_point,
        "format": item.format,
        "mode": item.mode,
        "engine": item.engine,
        "overlay": item.overlay,
        "message": format!("SUKSES: Mounted {} at {}", item.file_name, item.mount_point)
    })
}

pub fn unmount_image(target: &str, overlay_action: Option<&str>) -> Value {
    unmount_image_inner(target, overlay_action, false)
}

pub fn unmount_image_inner(target: &str, overlay_action: Option<&str>, force_shutdown: bool) -> Value {
    let items = load_mounted_images_raw();
    let Some(item) = items.iter().find(|i| {
        i.id == target || i.mount_point == target || i.file_name == target || i.file_path == target
    }).cloned() else {
        return json!({ "success": false, "message": format!("Mounted image '{}' not found.", target) });
    };

    let cfg = load_config();
    let forensic = cfg.global_settings.mount_profile == "forensic";
    let action = if forensic {
        "discard"
    } else {
        overlay_action.unwrap_or("discard")
    };

    // Guard: volatile RAM overlays (`overlayfs+tmpfs` with `overlay_path == None`) cannot commit to backing source
    if item.overlay && item.overlay_path.is_none() && action == "commit" {
        return json!({
            "success": false,
            "message": "Volatile RAM overlays (tmpfs) cannot be committed to the original source. Choose Discard (changes stay only in RAM)."
        });
    }

    let _ = syncfs_path(&item.mount_point);
    crate::virtiofs::stop_virtiofs_for_path(&item.mount_point);

    let mut busy_mps: Vec<String> = Vec::new();
    let unmount_one = |mp: &str| -> bool {
        let _ = syncfs_path(mp);
        let mut ok = Command::new("umount").arg(mp).status().map(|s| s.success()).unwrap_or(false);
        if !ok {
            if let Some(fm) = find_binary("fusermount3").or_else(|| find_binary("fusermount")) {
                ok = Command::new(fm).args(["-u", mp]).status().map(|s| s.success()).unwrap_or(false);
            }
        }
        if !ok && force_shutdown {
            ok = Command::new("umount").args(["-l", mp]).status().map(|s| s.success()).unwrap_or(false);
        }
        ok || !is_path_mounted(mp)
    };

    let is_pure_extract = matches!(item.engine.as_str(), "staging-extract" | "oci-layer-inspector");
    if item.engine == "dislocker" || item.engine == "overlayfs+tmpfs" {
        if is_path_mounted(&item.mount_point) && !unmount_one(&item.mount_point) {
            busy_mps.push(item.mount_point.clone());
        }
        if busy_mps.is_empty() {
            for sub in &item.sub_mounts {
                if is_path_mounted(sub) && !unmount_one(sub) {
                    busy_mps.push(sub.clone());
                }
            }
        }
    } else {
        for sub in &item.sub_mounts {
            if is_path_mounted(sub) && !unmount_one(sub) {
                busy_mps.push(sub.clone());
            }
        }
        if !is_pure_extract
            && is_path_mounted(&item.mount_point)
            && !unmount_one(&item.mount_point)
        {
            busy_mps.push(item.mount_point.clone());
        }
    }

    // CRITICAL DATA-LOSS GUARD (C2): NEVER delete directories or detach devices while still mounted!
    if !busy_mps.is_empty() {
        let locks = crate::locks::find_mount_locks(&busy_mps[0]);
        return json!({
            "success": false,
            "locked": true,
            "locked_by": locks,
            "message": format!(
                "Image {} is still busy at {} ({} lock(s)). Close open files before unmounting.",
                item.file_name,
                busy_mps[0],
                locks.len()
            )
        });
    }

    // Close VeraCrypt / cryptsetup container if applicable
    if item.engine == "veracrypt" {
        if let Some(vc) = find_binary("veracrypt") {
            let _ = Command::new(vc).args(["-d", &item.mount_point]).status();
        }
    }
    if let Some(dev) = &item.dev_node {
        if dev.starts_with("/dev/loop") {
            let _ = Command::new("losetup").args(["-d", dev]).status();
        } else if dev.starts_with("/dev/nbd") {
            if let Some(qemu_nbd) = find_binary("qemu-nbd") {
                let _ = Command::new(qemu_nbd).args(["--disconnect", dev]).status();
                // Wait briefly for qemu-nbd to release QEMU file lock before potential `qemu-img commit`
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        } else if let Some(mapper) = dev.strip_prefix("/dev/mapper/") {
            if mapper.starts_with("unimount_") {
                if let Some(cs) = find_binary("cryptsetup") {
                    let _ = Command::new(cs).args(["close", mapper]).status();
                }
            }
        }
    }

    // If this was a physical partition CoW Sandbox (`cowpart_*`), restore kernel BLKROSET=0
    // unless global Forensic profile or per-partition write_blocker requires it to remain locked!
    if item.mode == "cow-sandbox" && item.file_path.starts_with("/dev/") && !forensic {
        let keep_ro = crate::linux_disk::resolve_partition(&item.file_path)
            .map(|p| p.rule.write_blocker)
            .unwrap_or(false);
        if !keep_ro {
            let _ = crate::mount::set_block_device_readonly(&item.file_path, false);
        }
    }

    let mut overlay_msg = String::new();
    if item.overlay {
        if let Some(ov_path) = &item.overlay_path {
            if action == "commit" {
                let Some(qemu_img) = find_binary("qemu-img") else {
                    return json!({
                        "success": false,
                        "message": format!("qemu-img missing; preserved uncommitted CoW overlay at {}", ov_path)
                    });
                };
                let mut ok = Command::new(&qemu_img)
                    .args(["commit", ov_path])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !ok {
                    std::thread::sleep(std::time::Duration::from_millis(400));
                    ok = Command::new(&qemu_img)
                        .args(["commit", ov_path])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                }
                if !ok {
                    return json!({
                        "success": false,
                        "overlay_path": ov_path,
                        "message": format!("ERROR: qemu-img commit failed! Uncommitted overlay preserved at {}", ov_path)
                    });
                }
                overlay_msg = " (CoW changes COMMITTED to backing image)".to_string();
                let _ = fs::remove_file(ov_path);
            } else {
                overlay_msg = " (CoW temporary overlay DISCARDED, original untouched)".to_string();
                let _ = fs::remove_file(ov_path);
            }
        }
    }

    for sub in &item.sub_mounts {
        let _ = fs::remove_dir(sub);
    }
    let mp_inside_staging = item
        .staging_dir
        .as_deref()
        .map(|st| Path::new(&item.mount_point).starts_with(Path::new(st)))
        .unwrap_or(false);
    if !mp_inside_staging {
        let _ = fs::remove_dir(&item.mount_point);
    }
    if let Some(st) = &item.staging_dir {
        let _ = safe_remove_managed_dir(Path::new(st));
    }

    let remove_id = item.id.clone();
    update_mounted_images(|list| {
        list.retain(|x| x.id != remove_id);
    });
    crate::desktop_integration::sync_all_desktop_presentations();
    log("INFO", &format!("[IMAGE] Unmounted {}{}", item.file_name, overlay_msg));
    json!({
        "success": true,
        "message": format!("SUKSES: Unmounted {}{}", item.file_name, overlay_msg)
    })
}

fn is_path_mounted(mp: &str) -> bool {
    crate::linux_disk::read_active_mounts()
        .iter()
        .any(|m| m.mount_point == mp)
}

pub fn unmount_all_images(shutdown_mode: bool) -> usize {
    let items = load_mounted_images_raw();
    let mut count = 0;
    for item in items {
        let action = if shutdown_mode { Some("discard") } else { None };
        let res = unmount_image_inner(&item.id, action, shutdown_mode);
        if res["success"].as_bool() == Some(true) {
            count += 1;
        }
    }
    count
}

pub fn inspect_image(file_path: &str) -> Value {
    let path = Path::new(file_path);
    if !path.is_file() {
        return json!({ "success": false, "message": format!("File not found: {}", file_path) });
    }
    let meta = fs::metadata(path).ok();
    let size = meta.map(|m| m.len()).unwrap_or(0);
    let magic = detect_image_magic(path);

    let mut report = format!(
        "=== UniMount Image Inspector (Linux Native) ===\nFile   : {}\nSize   : {} bytes ({:.2} MiB)\nFormat : {} ({})\nSource : {}\n",
        file_path,
        size,
        size as f64 / (1024.0 * 1024.0),
        magic.format.to_uppercase(),
        magic.description,
        magic.source
    );

    if matches!(magic.format.as_str(), "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx" | "raw" | "iso") {
        if let Some(qi) = find_binary("qemu-img") {
            if let Ok(out) = Command::new(qi).args(["info", file_path]).output() {
                if out.status.success() {
                    report.push_str("\n--- qemu-img info ---\n");
                    report.push_str(&String::from_utf8_lossy(&out.stdout));
                }
            }
        }
    } else if matches!(
        magic.format.as_str(),
        "zip" | "tar" | "tar.gz" | "tar.xz" | "tar.zst" | "tar.bz2" | "7z" | "rar" | "ova" | "ipsw"
    ) {
        if let Some(bt) = find_binary("bsdtar") {
            if let Ok(out) = Command::new(bt).args(["-tf", file_path]).output() {
                let text = String::from_utf8_lossy(&out.stdout);
                let preview: Vec<&str> = text.lines().take(50).collect();
                report.push_str("\n--- Archive Contents (first 50 entries) ---\n");
                report.push_str(&preview.join("\n"));
            }
        }
    }

    json!({
        "success": true,
        "format": magic.format,
        "description": magic.description,
        "size_bytes": size,
        "report": report
    })
}

pub fn convert_image(file_path: &str, target_format: &str, output_path: Option<&str>) -> Value {
    let path = Path::new(file_path);
    if !path.is_file() {
        return json!({ "success": false, "message": format!("Source file not found: {}", file_path) });
    }
    let fmt = target_format.trim().to_lowercase();
    let qemu_fmt = match fmt.as_str() {
        "qcow2" => "qcow2",
        "raw" | "img" | "iso" => "raw",
        "vmdk" => "vmdk",
        "vdi" => "vdi",
        "vhdx" => "vhdx",
        "vhd" => "vpc",
        _ => {
            return json!({
                "success": false,
                "message": format!("Unsupported target format '{}'. Supported: qcow2, raw, img, vmdk, vdi, vhdx, vhd, iso.", target_format)
            });
        }
    };

    let Some(qemu_img) = find_binary("qemu-img") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "qemu-img not installed. Install `qemu-utils` to convert disk images."
        });
    };

    let out_file = output_path
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let candidate = path.with_extension(&fmt);
            if candidate == path {
                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("converted");
                path.with_file_name(format!("{}_converted.{}", stem, fmt))
            } else {
                candidate
            }
        });

    if let (Ok(c_src), Ok(c_dst)) = (fs::canonicalize(path), fs::canonicalize(&out_file)) {
        if c_src == c_dst {
            return json!({ "success": false, "message": "Refused converting image in-place over itself; specify a distinct output path." });
        }
    }

    // SECURITY GUARD (C1): Prevent root arbitrary file overwrite via output_path
    if let Err(e) = crate::security::validate_user_output_path(&out_file) {
        return json!({ "success": false, "message": e });
    }

    match Command::new(qemu_img)
        .args([
            "convert",
            "-O",
            qemu_fmt,
            file_path,
            &out_file.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) if o.status.success() => {
            if is_root() {
                let (uid, gid, _, _) = crate::security::resolve_desktop_user();
                if uid >= 1000 {
                    if let Ok(cpath) = std::ffi::CString::new(out_file.to_string_lossy().as_bytes()) {
                        unsafe {
                            libc::lchown(cpath.as_ptr(), uid, gid);
                        }
                    }
                }
            }
            log(
                "INFO",
                &format!("[CONVERT] SUKSES: {} -> {}", file_path, out_file.display()),
            );
            json!({
                "success": true,
                "output_path": out_file.to_string_lossy(),
                "message": format!("SUKSES: Converted image saved to {}", out_file.display())
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("qemu-img convert failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}
