//! BSD Disk Image Mounter (`mdconfig` on FreeBSD/DragonFly, `vndconfig` on NetBSD/OpenBSD)

use crate::config::{load_mounted_images_raw, record_recent_image, save_mounted_images};
use crate::engines::find_trusted_binary;
use crate::logging::log;
use crate::magic::detect_image_format;
use crate::models::MountedImage;
use crate::naming::{mount_root_base, sanitize_volume_name};
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn inspect_image(file_path: &str) -> Value {
    let p = Path::new(file_path.trim());
    if !p.is_file() {
        return json!({ "success": false, "message": format!("Image file not found: {}", file_path) });
    }
    let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let fmt = detect_image_format(p);
    json!({
        "success": true,
        "file_path": p.to_string_lossy(),
        "file_name": p.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        "format": fmt,
        "size_bytes": size
    })
}

pub fn mount_image(file_path: &str, mode_req: &str) -> Value {
    let p = Path::new(file_path.trim());
    if !p.is_file() {
        return json!({ "success": false, "message": format!("Image file not found: {}", file_path) });
    }
    let fmt = detect_image_format(p);
    let file_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("image")
        .to_string();
    let ro = !mode_req.eq_ignore_ascii_case("rw") || fmt == "iso";

    let mp = mount_root_base()
        .join(format!("IMG_{}", sanitize_volume_name(&file_name)))
        .to_string_lossy()
        .to_string();
    let _ = fs::create_dir_all(&mp);

    // FreeBSD / DragonFly: `mdconfig -a -t vnode -f <file> [-o readonly]`
    if let Some(mdconfig) = find_trusted_binary("mdconfig") {
        let mut args = vec!["-a", "-t", "vnode", "-f", file_path];
        if ro {
            args.push("-o");
            args.push("readonly");
        }
        if let Ok(o) = Command::new(&mdconfig).args(&args).output() {
            if o.status.success() {
                let md_unit = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let dev_node = format!("/dev/{}", md_unit);
                let mount_type = if fmt == "iso" { "cd9660" } else { "ufs" };
                let ro_opt = if ro { "ro" } else { "rw" };
                let m_out = Command::new("/sbin/mount")
                    .args(["-t", mount_type, "-o", ro_opt, &dev_node, &mp])
                    .output();
                if let Ok(mo) = m_out {
                    if mo.status.success() {
                        let entry = MountedImage {
                            id: format!("img_{}", rand::random::<u32>()),
                            file_path: file_path.to_string(),
                            file_name: file_name.clone(),
                            format: fmt.to_uppercase(),
                            engine: "bsd_mdconfig".to_string(),
                            mount_point: mp.clone(),
                            dev_node: Some(dev_node),
                            staging_dir: None,
                            pid: None,
                            mode: if ro { "ro" } else { "rw" }.to_string(),
                            overlay: false,
                            overlay_path: None,
                            sub_mounts: Vec::new(),
                            mounted_at: Utc::now().to_rfc3339(),
                        };
                        let mut items = load_mounted_images_raw();
                        items.push(entry.clone());
                        save_mounted_images(&items);
                        record_recent_image(file_path, &fmt);
                        crate::mount::sync_desktop_bookmarks();
                        log("INFO", &format!("Mounted image {} via mdconfig at {}", file_name, mp));
                        return json!({
                            "success": true,
                            "entry": entry,
                            "mount_point": mp,
                            "message": format!("Mounted {} at {}.", file_name, mp)
                        });
                    }
                }
                let _ = Command::new(&mdconfig).args(["-d", "-u", &md_unit]).output();
            }
        }
    }

    let _ = fs::remove_dir(&mp);
    json!({
        "success": false,
        "message": format!("Unable to mount image {} (format={}). Ensure root privileges & mdconfig/vndconfig.", file_name, fmt)
    })
}

pub fn unmount_image(id_or_mp: &str) -> Value {
    let mut items = load_mounted_images_raw();
    let Some(pos) = items
        .iter()
        .position(|e| e.id == id_or_mp || e.mount_point == id_or_mp || e.file_path == id_or_mp)
    else {
        return json!({ "success": false, "message": format!("Mounted image '{}' not found.", id_or_mp) });
    };
    let entry = items.remove(pos);
    let _ = Command::new("/sbin/umount").arg(&entry.mount_point).output();
    if let Some(ref dev) = entry.dev_node {
        if let Some(unit) = dev.strip_prefix("/dev/") {
            if let Some(mdconfig) = find_trusted_binary("mdconfig") {
                let _ = Command::new(mdconfig).args(["-d", "-u", unit]).output();
            }
        }
    }
    let _ = fs::remove_dir(&entry.mount_point);
    save_mounted_images(&items);
    crate::mount::sync_desktop_bookmarks();
    json!({
        "success": true,
        "message": format!("Unmounted image {}.", entry.file_name)
    })
}
