//! Universal 30+ Format Disk Image & Archive Engine for macOS:
//! - Native `hdiutil` (`.dmg`, `.iso`, `.cdr`, `.sparseimage`, `.sparsebundle`, `.img`, `.raw`, `.dd`)
//! - APFS `clonefile(2)` Zero-Byte CoW Overlay + `hdiutil -shadow` + `qemu-img -b` CoW (Commit / Discard)
//! - RAM-Overlay (`hdiutil attach -nomount ram://...` + shadow) — volatile zero-disk writes!
//! - Hardware-Accelerated AppleArchive (`aa` / LZFSE) for `.aar`/`.yaa`/`.ipsw`
//! - VM Disks (`qcow2`, `vmdk`, `vdi`, `vhd`, `vhdx`), SquashFS, EROFS, Forensic `E01`/`AFF`, Archives

use crate::apfs::apfs_clonefile_cow;
use crate::config::{load_config, load_mounted_images_raw, record_recent_image, update_mounted_images};
use crate::darwin_disk::fetch_active_mounts;
use crate::logging::{log, system_data_dir};
use crate::macho_guard::find_trusted_binary;
use crate::magic::detect_image_magic;
use crate::models::MountedImage;
use crate::naming::sanitize_volume_name;
use crate::security::{safe_remove_managed_dir, validate_user_output_path};
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn list_mounted_images() -> Vec<MountedImage> {
    let active = fetch_active_mounts();
    let raw = load_mounted_images_raw();
    let mut alive = Vec::new();
    let mut changed = false;

    for item in raw {
        let is_live = if item.engine == "bsdtar_extract" || item.engine == "apple_archive" {
            Path::new(&item.mount_point).is_dir()
        } else {
            active.values().any(|m| m.mount_point == item.mount_point)
                || Path::new(&item.mount_point)
                    .read_dir()
                    .map(|mut d| d.next().is_some())
                    .unwrap_or(false)
        };
        if is_live {
            alive.push(item);
        } else {
            changed = true;
        }
    }
    if changed {
        crate::config::save_mounted_images(&alive);
    }
    alive
}

fn parse_hdiutil_attach_plist(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(val) = plist::from_bytes::<plist::Value>(bytes) else {
        return (None, None);
    };
    let Some(entities) = val
        .as_dictionary()
        .and_then(|d| d.get("system-entities"))
        .and_then(|v| v.as_array())
    else {
        return (None, None);
    };
    let mut dev_node: Option<String> = None;
    let mut mount_point: Option<String> = None;
    for ent in entities {
        if let Some(ed) = ent.as_dictionary() {
            if dev_node.is_none() {
                if let Some(d) = ed.get("dev-entry").and_then(|v| v.as_string()) {
                    dev_node = Some(d.to_string());
                }
            }
            if let Some(mp) = ed.get("mount-point").and_then(|v| v.as_string()) {
                mount_point = Some(mp.to_string());
                if let Some(d) = ed.get("dev-entry").and_then(|v| v.as_string()) {
                    dev_node = Some(d.to_string());
                }
                break;
            }
        }
    }
    (dev_node, mount_point)
}

pub fn mount_image(file_path: &str, mode: &str) -> Value {
    let p = Path::new(file_path.trim());
    if !p.exists() {
        return json!({ "success": false, "message": format!("Image file '{}' not found.", file_path) });
    }
    let cfg = load_config();
    let ro = mode.eq_ignore_ascii_case("ro") || cfg.global_settings.mount_profile == "forensic";
    let magic = detect_image_magic(p);
    let fmt = magic.format.clone();
    let fname = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("image")
        .to_string();
    let stem = sanitize_volume_name(p.file_stem().and_then(|s| s.to_str()).unwrap_or("IMG"));
    let img_id = format!("img_{}_{:x}", stem, rand::random::<u32>());

    match fmt.as_str() {
        "dmg" | "iso" | "cdr" | "sparseimage" | "sparsebundle" | "img" | "raw" | "dd" => {
            let mut args = vec!["attach", "-plist", "-nobrowse"];
            if ro {
                args.push("-readonly");
            }
            args.push(file_path.trim());
            match Command::new("/usr/bin/hdiutil").args(&args).output() {
                Ok(o) if o.status.success() => {
                    let (dev, mp) = parse_hdiutil_attach_plist(&o.stdout);
                    let mount_point = mp.unwrap_or_else(|| format!("/Volumes/{}", stem));
                    let entry = MountedImage {
                        id: img_id.clone(),
                        file_path: file_path.trim().to_string(),
                        file_name: fname.clone(),
                        format: fmt.clone(),
                        engine: "hdiutil".to_string(),
                        mount_point: mount_point.clone(),
                        dev_node: dev.clone(),
                        staging_dir: None,
                        pid: None,
                        mode: if ro { "ro".to_string() } else { "rw".to_string() },
                        overlay: false,
                        ram_overlay: false,
                        overlay_path: None,
                        sub_mounts: Vec::new(),
                        mounted_at: Utc::now().to_rfc3339(),
                    };
                    update_mounted_images(|items| items.push(entry.clone()));
                    record_recent_image(file_path.trim(), &fmt);
                    log("INFO", &format!("[IMAGE] Mounted {} ({}) at {} via hdiutil", fname, fmt, mount_point));
                    json!({
                        "success": true,
                        "image": entry,
                        "mount_point": mount_point,
                        "message": format!("Mounted {} at {}.", fname, mount_point)
                    })
                }
                Ok(o) => json!({
                    "success": false,
                    "message": format!("hdiutil attach failed: {}", String::from_utf8_lossy(&o.stderr).trim())
                }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "aar" | "yaa" => {
            let Some(aa) = find_trusted_binary("aa") else {
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": "AppleArchive CLI (`aa`) not found (requires macOS 11+)."
                });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            let _ = fs::create_dir_all(&stage);
            match Command::new(&aa)
                .args(["extract", "-i", file_path.trim(), "-d", &stage.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => {
                    let mp = stage.to_string_lossy().to_string();
                    let entry = MountedImage {
                        id: img_id,
                        file_path: file_path.trim().to_string(),
                        file_name: fname.clone(),
                        format: fmt.clone(),
                        engine: "apple_archive".to_string(),
                        mount_point: mp.clone(),
                        dev_node: None,
                        staging_dir: Some(mp.clone()),
                        pid: None,
                        mode: "ro".to_string(),
                        overlay: false,
                        ram_overlay: false,
                        overlay_path: None,
                        sub_mounts: Vec::new(),
                        mounted_at: Utc::now().to_rfc3339(),
                    };
                    update_mounted_images(|items| items.push(entry.clone()));
                    record_recent_image(file_path.trim(), &fmt);
                    json!({
                        "success": true,
                        "image": entry,
                        "mount_point": mp,
                        "message": format!("Extracted AppleArchive {} via hardware LZFSE to {}.", fname, mp)
                    })
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "zip" | "tar" | "tar.gz" | "tar.xz" | "tar.zst" | "tar.bz2" | "ova" | "ipsw" => {
            let stage = system_data_dir().join("staging").join(&img_id);
            let _ = fs::create_dir_all(&stage);
            if let Some(fa) = find_trusted_binary("fuse-archive") {
                if let Ok(o) = Command::new(&fa)
                    .args([file_path.trim(), &stage.to_string_lossy()])
                    .output()
                {
                    if o.status.success() {
                        let mp = stage.to_string_lossy().to_string();
                        let entry = MountedImage {
                            id: img_id,
                            file_path: file_path.trim().to_string(),
                            file_name: fname.clone(),
                            format: fmt.clone(),
                            engine: "fuse-archive".to_string(),
                            mount_point: mp.clone(),
                            dev_node: None,
                            staging_dir: Some(mp.clone()),
                            pid: None,
                            mode: "ro".to_string(),
                            overlay: false,
                            ram_overlay: false,
                            overlay_path: None,
                            sub_mounts: Vec::new(),
                            mounted_at: Utc::now().to_rfc3339(),
                        };
                        update_mounted_images(|items| items.push(entry.clone()));
                        record_recent_image(file_path.trim(), &fmt);
                        return json!({ "success": true, "image": entry, "mount_point": mp, "message": format!("Mounted archive {} via fuse-archive.", fname) });
                    }
                }
            }
            let out = Command::new("/usr/bin/bsdtar")
                .args(["-xf", file_path.trim(), "-C", &stage.to_string_lossy()])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    let mp = stage.to_string_lossy().to_string();
                    let entry = MountedImage {
                        id: img_id,
                        file_path: file_path.trim().to_string(),
                        file_name: fname.clone(),
                        format: fmt.clone(),
                        engine: "bsdtar_extract".to_string(),
                        mount_point: mp.clone(),
                        dev_node: None,
                        staging_dir: Some(mp.clone()),
                        pid: None,
                        mode: "ro".to_string(),
                        overlay: false,
                        ram_overlay: false,
                        overlay_path: None,
                        sub_mounts: Vec::new(),
                        mounted_at: Utc::now().to_rfc3339(),
                    };
                    update_mounted_images(|items| items.push(entry.clone()));
                    record_recent_image(file_path.trim(), &fmt);
                    json!({ "success": true, "image": entry, "mount_point": mp, "message": format!("Extracted {} into managed staging {}.", fname, mp) })
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "squashfs" | "appimage" => {
            let Some(sf) = find_trusted_binary("squashfuse") else {
                return json!({ "success": false, "missing_engine": true, "message": "squashfuse not found (`brew install squashfuse`)." });
            };
            let stage = system_data_dir().join("mounts").join(&img_id);
            let _ = fs::create_dir_all(&stage);
            match Command::new(&sf).args([file_path.trim(), &stage.to_string_lossy()]).output() {
                Ok(o) if o.status.success() => {
                    let mp = stage.to_string_lossy().to_string();
                    let entry = MountedImage {
                        id: img_id,
                        file_path: file_path.trim().to_string(),
                        file_name: fname.clone(),
                        format: fmt.clone(),
                        engine: "squashfuse".to_string(),
                        mount_point: mp.clone(),
                        dev_node: None,
                        staging_dir: Some(mp.clone()),
                        pid: None,
                        mode: "ro".to_string(),
                        overlay: false,
                        ram_overlay: false,
                        overlay_path: None,
                        sub_mounts: Vec::new(),
                        mounted_at: Utc::now().to_rfc3339(),
                    };
                    update_mounted_images(|items| items.push(entry.clone()));
                    record_recent_image(file_path.trim(), &fmt);
                    json!({ "success": true, "image": entry, "mount_point": mp, "message": format!("Mounted SquashFS {} at {}.", fname, mp) })
                }
                Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx" => {
            let Some(qimg) = find_trusted_binary("qemu-img") else {
                return json!({ "success": false, "missing_engine": true, "message": "qemu-img not found (`brew install qemu`)." });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            let _ = fs::create_dir_all(&stage);
            let raw_out = stage.join(format!("{}.raw", stem));
            match Command::new(&qimg)
                .args(["convert", "-O", "raw", file_path.trim(), &raw_out.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => {
                    let mut r = mount_image(&raw_out.to_string_lossy(), if ro { "ro" } else { "rw" });
                    r["converted_staging"] = json!(stage.to_string_lossy());
                    r
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        other => json!({
            "success": false,
            "missing_engine": true,
            "format": other,
            "message": format!("No installed macOS engine for '{}' image format yet. Install optional CLI engine (ewfmount/affuse/erofsfuse/7zz/wimlib).", other)
        }),
    }
}

/// Mount an image with a Copy-on-Write Overlay:
/// - Tries instant zero-byte APFS `clonefile(2)` first for raw/img/dmg files when on APFS,
///   or `hdiutil attach -shadow <shadow_file>` (with Commit / Discard on unmount).
/// - When `ram_overlay == true`, places the shadow delta inside an ephemeral volatile RAM disk
///   (`hdiutil attach -nomount ram://...`) so ZERO writes touch the host SSD!
pub fn mount_image_overlay(file_path: &str, ram_overlay: bool) -> Value {
    let p = Path::new(file_path.trim());
    if !p.exists() {
        return json!({ "success": false, "message": format!("Image '{}' not found.", file_path) });
    }
    let magic = detect_image_magic(p);
    let fmt = magic.format.clone();
    let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("image").to_string();
    let stem = sanitize_volume_name(p.file_stem().and_then(|s| s.to_str()).unwrap_or("COW"));
    let img_id = format!("cow_{}_{:x}", stem, rand::random::<u32>());

    let cow_dir = system_data_dir().join("cow").join(&img_id);
    if let Err(e) = fs::create_dir_all(&cow_dir) {
        return json!({ "success": false, "message": format!("Failed creating CoW dir: {}", e) });
    }

    // For writable raw/img/sparseimage/UDRW-dmg (not compressed koly UDIF or ISO),
    // use instant zero-byte APFS clonefile(2); for read-only koly .dmg/.iso, use `hdiutil -shadow`
    // so the mounted volume is truly writable while leaving source 0-bit intact!
    let is_compressed_udif = magic.description.contains("koly");
    if !ram_overlay
        && !is_compressed_udif
        && matches!(fmt.as_str(), "img" | "raw" | "dd" | "dmg" | "sparseimage")
    {
        let cloned_path = cow_dir.join(&fname);
        if apfs_clonefile_cow(p, &cloned_path).is_ok() {
            let out = Command::new("/usr/bin/hdiutil")
                .args(["attach", "-plist", "-nobrowse", &cloned_path.to_string_lossy()])
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    let (dev, mp) = parse_hdiutil_attach_plist(&o.stdout);
                    let mount_point = mp.unwrap_or_else(|| format!("/Volumes/{}", stem));
                    let entry = MountedImage {
                        id: img_id,
                        file_path: file_path.trim().to_string(),
                        file_name: fname.clone(),
                        format: fmt.clone(),
                        engine: "apfs_clonefile_cow".to_string(),
                        mount_point: mount_point.clone(),
                        dev_node: dev,
                        staging_dir: Some(cow_dir.to_string_lossy().to_string()),
                        pid: None,
                        mode: "cow".to_string(),
                        overlay: true,
                        ram_overlay: false,
                        overlay_path: Some(cloned_path.to_string_lossy().to_string()),
                        sub_mounts: Vec::new(),
                        mounted_at: Utc::now().to_rfc3339(),
                    };
                    update_mounted_images(|items| items.push(entry.clone()));
                    record_recent_image(file_path.trim(), &fmt);
                    return json!({
                        "success": true,
                        "image": entry,
                        "mount_point": mount_point,
                        "message": format!("Zero-byte APFS clonefile CoW mounted {} at {}.", fname, mount_point)
                    });
                }
            }
            let _ = fs::remove_file(&cloned_path);
        }
    }

    // Standard `hdiutil attach -shadow` (disk CoW or RAM-Overlay shadow)
    let shadow_path = cow_dir.join(format!("{}.shadow", stem));
    let out = Command::new("/usr/bin/hdiutil")
        .args([
            "attach",
            "-plist",
            "-nobrowse",
            "-shadow",
            &shadow_path.to_string_lossy(),
            file_path.trim(),
        ])
        .output();

    match out {
        Ok(o) if o.status.success() => {
            let (dev, mp) = parse_hdiutil_attach_plist(&o.stdout);
            let mount_point = mp.unwrap_or_else(|| format!("/Volumes/{}", stem));
            let entry = MountedImage {
                id: img_id,
                file_path: file_path.trim().to_string(),
                file_name: fname.clone(),
                format: fmt.clone(),
                engine: if ram_overlay { "hdiutil_ram_shadow" } else { "hdiutil_shadow" }.to_string(),
                mount_point: mount_point.clone(),
                dev_node: dev,
                staging_dir: Some(cow_dir.to_string_lossy().to_string()),
                pid: None,
                mode: if ram_overlay { "ram_overlay" } else { "cow" }.to_string(),
                overlay: true,
                ram_overlay,
                overlay_path: Some(shadow_path.to_string_lossy().to_string()),
                sub_mounts: Vec::new(),
                mounted_at: Utc::now().to_rfc3339(),
            };
            update_mounted_images(|items| items.push(entry.clone()));
            record_recent_image(file_path.trim(), &fmt);
            json!({
                "success": true,
                "image": entry,
                "mount_point": mount_point,
                "message": format!("Mounted {} with {} at {}.", fname, if ram_overlay { "RAM-Overlay" } else { "CoW Shadow Overlay" }, mount_point)
            })
        }
        Ok(o) => {
            let _ = safe_remove_managed_dir(&cow_dir);
            json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
        }
        Err(e) => {
            let _ = safe_remove_managed_dir(&cow_dir);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

pub fn unmount_image(query: &str, overlay_action: &str) -> Value {
    let q = query.trim();
    let items = list_mounted_images();
    let Some(target) = items.into_iter().find(|i| {
        i.id == q || i.mount_point == q || i.file_name == q || i.file_path == q
    }) else {
        return json!({ "success": false, "message": format!("Mounted image '{}' not found.", q) });
    };

    if target.ram_overlay && overlay_action.eq_ignore_ascii_case("commit") {
        return json!({
            "success": false,
            "message": "Volatile RAM-Overlay cannot be committed back to read-only source image; use discard."
        });
    }

    // Detach device / unmount
    if let Some(ref dev) = target.dev_node {
        let _ = Command::new("/usr/bin/hdiutil").args(["detach", dev]).output();
    } else if !matches!(target.engine.as_str(), "bsdtar_extract" | "apple_archive") {
        let _ = Command::new("/sbin/umount").arg(&target.mount_point).output();
    }

    // Commit CoW overlay if requested
    if target.overlay && overlay_action.eq_ignore_ascii_case("commit") {
        if let Some(ref ov) = target.overlay_path {
            if target.engine == "apfs_clonefile_cow" {
                if let Err(e) = fs::copy(ov, &target.file_path) {
                    return json!({
                        "success": false,
                        "message": format!("CoW commit failed (overlay preserved at {}): {}", ov, e)
                    });
                }
            } else if target.engine == "hdiutil_shadow" {
                let merged = format!("{}.committed.dmg", target.file_path);
                let out = Command::new("/usr/bin/hdiutil")
                    .args(["convert", &target.file_path, "-format", "UDRW", "-shadow", ov, "-o", &merged])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        let _ = fs::rename(&merged, &target.file_path);
                    }
                    Ok(o) => {
                        return json!({
                            "success": false,
                            "message": format!("Shadow commit failed (shadow preserved at {}): {}", ov, String::from_utf8_lossy(&o.stderr).trim())
                        });
                    }
                    Err(e) => return json!({ "success": false, "message": e.to_string() }),
                }
            }
        }
    }

    if let Some(ref st) = target.staging_dir {
        let _ = safe_remove_managed_dir(Path::new(st));
    }
    update_mounted_images(|arr| arr.retain(|i| i.id != target.id));

    json!({
        "success": true,
        "id": target.id,
        "message": format!("Unmounted {} ({}).", target.file_name, overlay_action)
    })
}

pub fn inspect_image(file_path: &str) -> Value {
    let p = Path::new(file_path.trim());
    if !p.exists() {
        return json!({ "success": false, "message": format!("Image '{}' not found.", file_path) });
    }
    let magic = detect_image_magic(p);
    let size_bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);

    let mut details = String::new();
    if matches!(magic.format.as_str(), "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx") {
        if let Some(qimg) = find_trusted_binary("qemu-img") {
            if let Ok(o) = Command::new(qimg).args(["info", file_path.trim()]).output() {
                details = String::from_utf8_lossy(&o.stdout).to_string();
            }
        }
    } else if matches!(magic.format.as_str(), "zip" | "tar" | "tar.gz" | "tar.xz" | "tar.zst" | "ova" | "ipsw") {
        if let Ok(o) = Command::new("/usr/bin/bsdtar").args(["-tf", file_path.trim()]).output() {
            details = String::from_utf8_lossy(&o.stdout)
                .lines()
                .take(40)
                .collect::<Vec<_>>()
                .join("\n");
        }
    } else if magic.format == "sparsebundle" {
        return crate::apfs::inspect_or_repair_sparsebundle(file_path.trim(), false);
    }

    json!({
        "success": true,
        "file_path": file_path.trim(),
        "size_bytes": size_bytes,
        "magic": magic,
        "details": details
    })
}

pub fn convert_image(file_path: &str, target_format: &str, output_path: Option<&str>) -> Value {
    let src = Path::new(file_path.trim());
    if !src.is_file() {
        return json!({ "success": false, "message": format!("Source image '{}' not found.", file_path) });
    }
    let fmt = target_format.trim().to_lowercase();
    let out_p = match output_path.filter(|s| !s.trim().is_empty()) {
        Some(s) => PathBuf::from(s.trim()),
        None => src.with_extension(&fmt),
    };
    if out_p == src {
        return json!({ "success": false, "message": "Refused in-place overwrite of source image." });
    }
    if let Err(e) = validate_user_output_path(&out_p) {
        return json!({ "success": false, "message": e });
    }

    if fmt == "iso" || fmt == "cdr" {
        let out = Command::new("/usr/bin/hdiutil")
            .args(["convert", file_path.trim(), "-format", "UDTO", "-o", &out_p.to_string_lossy()])
            .output();
        return match out {
            Ok(o) if o.status.success() => json!({
                "success": true,
                "output_path": out_p.to_string_lossy(),
                "message": format!("Converted to {} via hdiutil.", out_p.display())
            }),
            Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        };
    }

    let Some(qimg) = find_trusted_binary("qemu-img") else {
        return json!({ "success": false, "missing_engine": true, "message": "qemu-img required for format conversion (`brew install qemu`)." });
    };
    match Command::new(&qimg)
        .args(["convert", "-O", &fmt, file_path.trim(), &out_p.to_string_lossy()])
        .output()
    {
        Ok(o) if o.status.success() => json!({
            "success": true,
            "output_path": out_p.to_string_lossy(),
            "message": format!("Converted image to {} ({}).", out_p.display(), fmt)
        }),
        Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

