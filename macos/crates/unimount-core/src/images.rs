//! Universal 35+ Format Disk Image & Archive Engine for macOS:
//! - Native `hdiutil` (`.dmg`, `.iso`, `.cdr`, `.sparseimage`, `.sparsebundle`, `.img`, `.raw`, `.dd`)
//!   with non-interactive SLA handling, multi-partition `-nomount` foreign-FS mounting, and Finder visibility
//! - APFS `clonefile(2)` Zero-Byte CoW Overlay + `hdiutil -shadow` (Commit / Discard)
//! - Genuine Volatile RAM-Overlay (`hdiutil attach -nomount ram://...` + HFS+ RAM disk + shadow delta)
//! - Archives (`.zip`, `.rar`, `.7z`, `.tar*`, `.gz`, `.xz`, `.bz2`, `.zst`, `.cpio`, `.cab`, `.deb`,
//!   `.xar`, `.ova`, `.ipsw`, `.jar`, `.apk`, `.aar`/`.yaa`) with `fuse-archive`/`ratarmount`/`archivemount`
//!   → `/usr/bin/ditto` → pure-Rust `zip::ZipArchive` → `unar`/`7zz`/`unrar` → `/usr/bin/bsdtar` fallback
//!   and automatic desktop-user ownership (`chown_dir_to_desktop_user`) for instant Finder browsing!
//! - VM Disks (`qcow2`, `vmdk`, `vdi`, `vhd`, `vhdx`), SquashFS, EROFS, WIM, Android Sparse, Forensic `E01`/`AFF`/`CHD`

use crate::apfs::apfs_clonefile_cow;
use crate::config::{load_config, load_mounted_images_raw, record_recent_image, update_mounted_images};
use crate::darwin_disk::{fetch_active_mounts, invalidate_partition_cache, list_partitions};
use crate::engines::any_fuse_ready;
use crate::logging::{log, system_data_dir};
use crate::macho_guard::find_trusted_binary;
use crate::magic::detect_image_magic;
use crate::models::MountedImage;
use crate::naming::sanitize_volume_name;
use crate::security::{
    chown_dir_to_desktop_user, resolve_desktop_user, safe_remove_managed_dir,
    validate_user_output_path,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

fn is_extraction_engine(engine: &str) -> bool {
    matches!(
        engine,
        "bsdtar_extract"
            | "ditto_extract"
            | "rust_zip_extract"
            | "sevenzip_extract"
            | "unar_extract"
            | "unrar_extract"
            | "stream_decompress"
            | "apple_archive"
            | "wimlib_extract"
    )
}

pub fn list_mounted_images() -> Vec<MountedImage> {
    let active = fetch_active_mounts();
    let raw = load_mounted_images_raw();
    let mut alive = Vec::new();
    let mut changed = false;

    for item in raw {
        let is_live = if is_extraction_engine(&item.engine) {
            Path::new(&item.mount_point).is_dir()
        } else {
            active.values().any(|m| m.mount_point == item.mount_point)
                || item
                    .sub_mounts
                    .iter()
                    .any(|sm| active.values().any(|m| &m.mount_point == sm))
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

/// Extract whole-disk device (`/dev/diskN`), primary mount point, and ALL sub-mount points
/// from `hdiutil attach -plist` output.
fn parse_hdiutil_attach_plist(bytes: &[u8]) -> (Option<String>, Option<String>, Vec<String>) {
    let Ok(val) = plist::from_bytes::<plist::Value>(bytes) else {
        return (None, None, Vec::new());
    };
    let Some(entities) = val
        .as_dictionary()
        .and_then(|d| d.get("system-entities"))
        .and_then(|v| v.as_array())
    else {
        return (None, None, Vec::new());
    };

    let mut whole_dev: Option<String> = None;
    let mut first_dev: Option<String> = None;
    let mut mounts: Vec<String> = Vec::new();

    for ent in entities {
        if let Some(ed) = ent.as_dictionary() {
            if let Some(d) = ed.get("dev-entry").and_then(|v| v.as_string()) {
                if first_dev.is_none() {
                    first_dev = Some(d.to_string());
                }
                let base = Path::new(d)
                    .file_name()
                    .and_then(|x| x.to_str())
                    .unwrap_or("");
                // Whole disk has no 's' slice suffix (e.g. `disk4` vs `disk4s1`)
                if whole_dev.is_none() && base.starts_with("disk") && !base[4..].contains('s') {
                    whole_dev = Some(d.to_string());
                }
            }
            if let Some(mp) = ed.get("mount-point").and_then(|v| v.as_string()) {
                if !mp.is_empty() && !mounts.contains(&mp.to_string()) {
                    mounts.push(mp.to_string());
                }
            }
        }
    }

    let dev = whole_dev.or_else(|| {
        first_dev.map(|d| {
            // Normalize `/dev/disk4s1` -> `/dev/disk4`
            if let Some(base) = d.strip_prefix("/dev/") {
                if let Some(idx) = base.find('s') {
                    return format!("/dev/{}", &base[..idx]);
                }
            }
            d
        })
    });

    let primary = mounts.first().cloned();
    let sub_mounts = if mounts.len() > 1 {
        mounts[1..].to_vec()
    } else {
        Vec::new()
    };
    (dev, primary, sub_mounts)
}

/// Run `hdiutil attach` with `"Y\n"` piped to stdin so DMG files with a Software License
/// Agreement (SLA/EULA) never block indefinitely waiting for interactive confirmation.
fn run_hdiutil_attach(args: &[&str]) -> io::Result<std::process::Output> {
    let mut child = Command::new("/usr/bin/hdiutil")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"Y\n");
    }
    child.wait_with_output()
}

/// Ensure parent & staging directories exist with `0755` so Finder can traverse them.
fn prepare_accessible_dir(dir: &Path) -> Result<(), String> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating parent dir: {}", e))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
    }
    fs::create_dir_all(dir).map_err(|e| format!("Failed creating mount dir: {}", e))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    Ok(())
}

/// Pure-Rust ZIP extraction using the `zip` crate with strict zip-slip path-traversal validation.
fn extract_zip_pure_rust(archive_path: &Path, dest: &Path) -> Result<usize, String> {
    let file = File::open(archive_path).map_err(|e| format!("Failed opening ZIP: {}", e))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("Invalid ZIP archive: {}", e))?;
    let mut count = 0usize;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("ZIP entry {} error: {}", i, e))?;
        let Some(rel) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        if rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            continue;
        }
        let out_path = dest.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path).map_err(|e| e.to_string())?;
        } else {
            if let Some(p) = out_path.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            let mut outfile = File::create(&out_path).map_err(|e| e.to_string())?;
            io::copy(&mut entry, &mut outfile).map_err(|e| e.to_string())?;
            count += 1;
        }
    }
    Ok(count)
}

/// Try mounting an archive via FUSE (`fuse-archive`, `ratarmount`, `archivemount`) when a FUSE
/// runtime is active, applying `allow_other,uid=<desktop>,gid=<desktop>` for Finder access.
fn try_fuse_archive_mount(file_path: &str, stage: &Path) -> Option<String> {
    if !any_fuse_ready() {
        return None;
    }
    let (uid, gid, _, _) = resolve_desktop_user();
    let opts = if crate::security::is_root() && uid >= 501 {
        format!("ro,allow_other,uid={},gid={}", uid, gid)
    } else {
        "ro".to_string()
    };
    for tool in ["fuse-archive", "ratarmount", "archivemount"] {
        if let Some(bin) = find_trusted_binary(tool) {
            let out = Command::new(&bin)
                .args(["-o", &opts, file_path, &stage.to_string_lossy()])
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    return Some(tool.to_string());
                }
            }
        }
    }
    None
}

fn register_and_return_archive(
    img_id: String,
    file_path: &str,
    fname: String,
    fmt: String,
    engine: String,
    stage: &Path,
    msg: String,
) -> Value {
    if is_extraction_engine(&engine) {
        chown_dir_to_desktop_user(stage);
    }
    let mp = stage.to_string_lossy().to_string();
    let entry = MountedImage {
        id: img_id,
        file_path: file_path.trim().to_string(),
        file_name: fname,
        format: fmt.clone(),
        engine,
        mount_point: mp.clone(),
        dev_node: None,
        staging_dir: Some(mp.clone()),
        pid: None,
        mode: "ro".to_string(),
        overlay: false,
        ram_overlay: false,
        ram_dev: None,
        overlay_path: None,
        sub_mounts: Vec::new(),
        mounted_at: Utc::now().to_rfc3339(),
    };
    update_mounted_images(|items| items.push(entry.clone()));
    record_recent_image(file_path.trim(), &fmt);
    log("INFO", &format!("[IMAGE] {}", msg));
    json!({
        "success": true,
        "image": entry,
        "entry": entry,
        "mount_point": mp,
        "message": msg
    })
}

pub fn mount_image(file_path: &str, mode: &str) -> Value {
    let trimmed = file_path.trim();
    let p = Path::new(trimmed);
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
        // 0. Encrypted containers -> trigger GUI unlock modal seamlessly
        "hc" | "tc" | "veracrypt" | "luks" | "luks2" | "bitlocker" => {
            let enc = match fmt.as_str() {
                "hc" | "tc" => "veracrypt",
                other => other,
            };
            json!({
                "success": false,
                "requires_password": true,
                "encryption_type": enc,
                "message": format!("{} is an encrypted {} container. Unlock it with a passphrase or recovery key.", fname, enc.to_uppercase())
            })
        }

        // 1. Native Apple & Raw Disk Images via `hdiutil`
        "dmg" | "iso" | "cdr" | "sparseimage" | "sparsebundle" | "img" | "raw" | "dd" => {
            let mut args = vec!["attach", "-plist"];
            if ro {
                args.push("-readonly");
            }
            if matches!(fmt.as_str(), "img" | "raw" | "dd") {
                args.extend_from_slice(&["-imagekey", "diskimage-class=CRawDiskImage"]);
            }
            args.push(trimmed);

            let first_out = run_hdiutil_attach(&args);
            match first_out {
                Ok(o) if o.status.success() => {
                    let (dev, mp, sub_mounts) = parse_hdiutil_attach_plist(&o.stdout);
                    if let Some(mount_point) = mp {
                        let entry = MountedImage {
                            id: img_id.clone(),
                            file_path: trimmed.to_string(),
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
                            ram_dev: None,
                            overlay_path: None,
                            sub_mounts,
                            mounted_at: Utc::now().to_rfc3339(),
                        };
                        update_mounted_images(|items| items.push(entry.clone()));
                        record_recent_image(trimmed, &fmt);
                        log("INFO", &format!("[IMAGE] Mounted {} ({}) at {} via hdiutil", fname, fmt, mount_point));
                        return json!({
                            "success": true,
                            "image": entry,
                            "entry": entry,
                            "mount_point": mount_point,
                            "message": format!("Mounted {} at {}.", fname, mount_point)
                        });
                    }
                    // Attached without auto-mounted filesystem -> try foreign FS slice mounting
                    if let Some(whole_dev) = dev {
                        return mount_attached_foreign_slices(
                            &img_id, trimmed, &fname, &fmt, &whole_dev, ro, None,
                        );
                    }
                    json!({
                        "success": false,
                        "message": format!("hdiutil attached {} but reported no device or mount point.", fname)
                    })
                }
                Ok(o) => {
                    let combined = format!(
                        "{} {}",
                        String::from_utf8_lossy(&o.stderr),
                        String::from_utf8_lossy(&o.stdout)
                    );
                    // Multi-partition Linux/NTFS/UFS raw images fail normal attach with "no mountable file systems"
                    if combined.to_lowercase().contains("no mountable file systems") {
                        let mut nm_args = vec!["attach", "-nomount", "-plist"];
                        if ro {
                            nm_args.push("-readonly");
                        }
                        if matches!(fmt.as_str(), "img" | "raw" | "dd") {
                            nm_args.extend_from_slice(&["-imagekey", "diskimage-class=CRawDiskImage"]);
                        }
                        nm_args.push(trimmed);
                        if let Ok(nmo) = run_hdiutil_attach(&nm_args) {
                            if nmo.status.success() {
                                let (dev, _, _) = parse_hdiutil_attach_plist(&nmo.stdout);
                                if let Some(whole_dev) = dev {
                                    return mount_attached_foreign_slices(
                                        &img_id, trimmed, &fname, &fmt, &whole_dev, ro, None,
                                    );
                                }
                            }
                        }
                    }
                    json!({
                        "success": false,
                        "message": format!("hdiutil attach failed: {}", combined.trim())
                    })
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }

        // 2. Apple Archive (`.aar` / `.yaa`) via native `aa`
        "aar" | "yaa" => {
            let Some(aa) = find_trusted_binary("aa") else {
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": "AppleArchive CLI (`aa`) not found (requires macOS 11+)."
                });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            match Command::new(&aa)
                .args(["extract", "-i", trimmed, "-d", &stage.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => register_and_return_archive(
                    img_id,
                    trimmed,
                    fname.clone(),
                    fmt,
                    "apple_archive".to_string(),
                    &stage,
                    format!("Extracted AppleArchive {} via hardware LZFSE to {}.", fname, stage.display()),
                ),
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 3. Compound Apple IPSW (extracts inner RootFS DMG and attaches via hdiutil, or full extract)
        "ipsw" => {
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            if let Ok(list_out) = Command::new("/usr/bin/bsdtar").args(["-tvf", trimmed]).output() {
                if list_out.status.success() {
                    let text = String::from_utf8_lossy(&list_out.stdout);
                    let mut best_dmg: Option<(u64, String)> = None;
                    for line in text.lines() {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if let Some(name) = cols.last() {
                            if name.ends_with(".dmg") {
                                let sz = cols.get(4).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                                if best_dmg.as_ref().map(|(b, _)| sz > *b).unwrap_or(true) {
                                    best_dmg = Some((sz, (*name).to_string()));
                                }
                            }
                        }
                    }
                    if let Some((_, inner_dmg)) = best_dmg {
                        let ex = Command::new("/usr/bin/bsdtar")
                            .args([
                                "--no-same-owner",
                                "--no-same-permissions",
                                "-xf",
                                trimmed,
                                "-C",
                                &stage.to_string_lossy(),
                                &inner_dmg,
                            ])
                            .output();
                        if let Ok(eo) = ex {
                            if eo.status.success() {
                                let dmg_path = stage.join(&inner_dmg);
                                if let Ok(ho) = run_hdiutil_attach(&[
                                    "attach",
                                    "-plist",
                                    "-readonly",
                                    &dmg_path.to_string_lossy(),
                                ]) {
                                    if ho.status.success() {
                                        let (dev, mp, sub_mounts) =
                                            parse_hdiutil_attach_plist(&ho.stdout);
                                        if let Some(mount_point) = mp {
                                            let entry = MountedImage {
                                                id: img_id,
                                                file_path: trimmed.to_string(),
                                                file_name: fname.clone(),
                                                format: "ipsw".to_string(),
                                                engine: "bsdtar+hdiutil".to_string(),
                                                mount_point: mount_point.clone(),
                                                dev_node: dev,
                                                staging_dir: Some(stage.to_string_lossy().to_string()),
                                                pid: None,
                                                mode: "ro".to_string(),
                                                overlay: false,
                                                ram_overlay: false,
                                                ram_dev: None,
                                                overlay_path: None,
                                                sub_mounts,
                                                mounted_at: Utc::now().to_rfc3339(),
                                            };
                                            update_mounted_images(|items| items.push(entry.clone()));
                                            record_recent_image(trimmed, "ipsw");
                                            return json!({
                                                "success": true,
                                                "image": entry,
                                                "entry": entry,
                                                "mount_point": mount_point,
                                                "message": format!("Mounted IPSW RootFS {} at {}.", fname, mount_point)
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Fallback: extract IPSW as ZIP
            mount_zip_archive(&img_id, trimmed, &fname, &fmt, &stage)
        }

        // 4. ZIP / JAR / APK archives (FUSE → native macOS `ditto` → pure-Rust `zip` → `bsdtar`)
        "zip" | "jar" | "apk" => {
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            mount_zip_archive(&img_id, trimmed, &fname, &fmt, &stage)
        }

        // 5. RAR & 7-Zip archives (FUSE → `unar` → `7zz`/`7z` → `unrar` → native macOS `bsdtar`)
        "rar" | "7z" => {
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            if let Some(ftool) = try_fuse_archive_mount(trimmed, &stage) {
                return register_and_return_archive(
                    img_id,
                    trimmed,
                    fname.clone(),
                    fmt,
                    ftool.clone(),
                    &stage,
                    format!("Mounted {} via {} at {}.", fname, ftool, stage.display()),
                );
            }
            let mut last_err = String::new();
            // 5a. `unar` (handles RAR5, RAR4, 7z, ZIP cleanly)
            if let Some(unar) = find_trusted_binary("unar") {
                match Command::new(&unar)
                    .args(["-o", &stage.to_string_lossy(), "-f", "-no-directory", trimmed])
                    .output()
                {
                    Ok(o) if o.status.success() => {
                        return register_and_return_archive(
                            img_id,
                            trimmed,
                            fname.clone(),
                            fmt,
                            "unar_extract".to_string(),
                            &stage,
                            format!("Opened {} via unar at {}.", fname, stage.display()),
                        );
                    }
                    Ok(o) => last_err = String::from_utf8_lossy(&o.stderr).trim().to_string(),
                    Err(e) => last_err = e.to_string(),
                }
            }
            // 5b. `7zz` or `7z`
            if let Some(sz) = find_trusted_binary("7zz").or_else(|| find_trusted_binary("7z")) {
                let out_arg = format!("-o{}", stage.to_string_lossy());
                match Command::new(&sz).args(["x", &out_arg, "-y", trimmed]).output() {
                    Ok(o) if o.status.success() => {
                        return register_and_return_archive(
                            img_id,
                            trimmed,
                            fname.clone(),
                            fmt,
                            "sevenzip_extract".to_string(),
                            &stage,
                            format!("Opened {} via 7-Zip at {}.", fname, stage.display()),
                        );
                    }
                    Ok(o) => last_err = String::from_utf8_lossy(&o.stderr).trim().to_string(),
                    Err(e) => last_err = e.to_string(),
                }
            }
            // 5c. `unrar`
            if fmt == "rar" {
                if let Some(unrar) = find_trusted_binary("unrar") {
                    let dest_slash = format!("{}/", stage.to_string_lossy());
                    match Command::new(&unrar)
                        .args(["x", "-o+", "-y", trimmed, &dest_slash])
                        .output()
                    {
                        Ok(o) if o.status.success() => {
                            return register_and_return_archive(
                                img_id,
                                trimmed,
                                fname.clone(),
                                fmt,
                                "unrar_extract".to_string(),
                                &stage,
                                format!("Opened {} via unrar at {}.", fname, stage.display()),
                            );
                        }
                        Ok(o) => last_err = String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        Err(e) => last_err = e.to_string(),
                    }
                }
            }
            // 5d. macOS built-in `/usr/bin/bsdtar` (libarchive supports 7z & RAR4 natively!)
            match Command::new("/usr/bin/bsdtar")
                .args([
                    "--no-same-owner",
                    "--no-same-permissions",
                    "--no-fflags",
                    "-xf",
                    trimmed,
                    "-C",
                    &stage.to_string_lossy(),
                ])
                .output()
            {
                Ok(o) if o.status.success() => {
                    return register_and_return_archive(
                        img_id,
                        trimmed,
                        fname.clone(),
                        fmt,
                        "bsdtar_extract".to_string(),
                        &stage,
                        format!("Opened {} via native macOS bsdtar at {}.", fname, stage.display()),
                    );
                }
                Ok(o) => {
                    let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    if !e.is_empty() {
                        last_err = e;
                    }
                }
                Err(e) => last_err = e.to_string(),
            }

            let _ = safe_remove_managed_dir(&stage);
            json!({
                "success": false,
                "missing_engine": true,
                "format": fmt,
                "message": format!(
                    "Unable to open {} ({}): {}. For RAR5/encrypted {} archives on macOS, install `unar` or `7zz` (`brew install unar` or `brew install sevenzip`).",
                    fname,
                    magic.description,
                    if last_err.is_empty() { "unsupported compression method" } else { &last_err },
                    fmt.to_uppercase()
                )
            })
        }

        // 6. TAR / Compressed TAR / CPIO / CAB / DEB / AR / XAR / OVA archives
        "tar" | "tar.gz" | "tgz" | "tar.xz" | "txz" | "tar.bz2" | "tbz2" | "tar.zst" | "tzst"
        | "ova" | "cpio" | "cab" | "deb" | "ar" | "xar" => {
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            if let Some(ftool) = try_fuse_archive_mount(trimmed, &stage) {
                return register_and_return_archive(
                    img_id,
                    trimmed,
                    fname.clone(),
                    fmt,
                    ftool.clone(),
                    &stage,
                    format!("Mounted {} via {} at {}.", fname, ftool, stage.display()),
                );
            }
            // For `.tar.zst` on macOS Monterey/Ventura where Apple's bsdtar lacks zstd, try `zstd -dc | bsdtar`
            if matches!(fmt.as_str(), "tar.zst" | "tzst") {
                if let Some(zstd_bin) = find_trusted_binary("zstd") {
                    if let Ok(mut zc) = Command::new(&zstd_bin)
                        .args(["-dc", trimmed])
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        if let Some(zout) = zc.stdout.take() {
                            let bt = Command::new("/usr/bin/bsdtar")
                                .args([
                                    "--no-same-owner",
                                    "--no-same-permissions",
                                    "--no-fflags",
                                    "-xf",
                                    "-",
                                    "-C",
                                    &stage.to_string_lossy(),
                                ])
                                .stdin(Stdio::from(zout))
                                .output();
                            let _ = zc.wait();
                            if let Ok(o) = bt {
                                if o.status.success() {
                                    return register_and_return_archive(
                                        img_id,
                                        trimmed,
                                        fname.clone(),
                                        fmt,
                                        "bsdtar_extract".to_string(),
                                        &stage,
                                        format!("Opened {} via zstd+bsdtar at {}.", fname, stage.display()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            match Command::new("/usr/bin/bsdtar")
                .args([
                    "--no-same-owner",
                    "--no-same-permissions",
                    "--no-fflags",
                    "-xf",
                    trimmed,
                    "-C",
                    &stage.to_string_lossy(),
                ])
                .output()
            {
                Ok(o) if o.status.success() => register_and_return_archive(
                    img_id,
                    trimmed,
                    fname.clone(),
                    fmt,
                    "bsdtar_extract".to_string(),
                    &stage,
                    format!("Opened {} at {}.", fname, stage.display()),
                ),
                Ok(o) => {
                    // Fallback to `7zz`/`unar` (e.g. `.cab` or `.tar.zst` if installed)
                    if let Some(sz) = find_trusted_binary("7zz").or_else(|| find_trusted_binary("7z")) {
                        let out_arg = format!("-o{}", stage.to_string_lossy());
                        if let Ok(so) = Command::new(&sz).args(["x", &out_arg, "-y", trimmed]).output() {
                            if so.status.success() {
                                return register_and_return_archive(
                                    img_id,
                                    trimmed,
                                    fname.clone(),
                                    fmt,
                                    "sevenzip_extract".to_string(),
                                    &stage,
                                    format!("Opened {} via 7-Zip at {}.", fname, stage.display()),
                                );
                            }
                        }
                    }
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 7. Single-file compressed streams (`.gz`, `.xz`, `.bz2`, `.zst`)
        "gz" | "xz" | "bz2" | "zst" => {
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            let tool = match fmt.as_str() {
                "gz" => find_trusted_binary("gzip"),
                "bz2" => find_trusted_binary("bzip2"),
                "xz" => find_trusted_binary("xz"),
                "zst" => find_trusted_binary("zstd"),
                _ => None,
            };
            let Some(bin) = tool else {
                let _ = safe_remove_managed_dir(&stage);
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": format!("Decompressor for .{} not found (`brew install {}`).", fmt, if fmt == "zst" { "zstd" } else { &fmt })
                });
            };
            let out_name = p
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("decompressed");
            let out_file = stage.join(out_name);
            match Command::new(&bin).args(["-dc", trimmed]).output() {
                Ok(o) if o.status.success() => {
                    if let Err(e) = fs::write(&out_file, &o.stdout) {
                        let _ = safe_remove_managed_dir(&stage);
                        return json!({ "success": false, "message": e.to_string() });
                    }
                    register_and_return_archive(
                        img_id,
                        trimmed,
                        fname.clone(),
                        fmt,
                        "stream_decompress".to_string(),
                        &stage,
                        format!("Decompressed {} into {}.", fname, stage.display()),
                    )
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 8. SquashFS & AppImage
        "squashfs" | "appimage" => {
            let Some(sf) = find_trusted_binary("squashfuse") else {
                return json!({ "success": false, "missing_engine": true, "message": "squashfuse not found (`brew install squashfuse`)." });
            };
            let stage = system_data_dir().join("mounts").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            let (uid, gid, _, _) = resolve_desktop_user();
            let opts = if crate::security::is_root() && uid >= 501 {
                format!("allow_other,uid={},gid={}", uid, gid)
            } else {
                String::new()
            };
            let mut cmd = Command::new(&sf);
            if !opts.is_empty() {
                cmd.args(["-o", &opts]);
            }
            cmd.args([trimmed, &stage.to_string_lossy()]);
            match cmd.output() {
                Ok(o) if o.status.success() => register_and_return_archive(
                    img_id,
                    trimmed,
                    fname.clone(),
                    fmt,
                    "squashfuse".to_string(),
                    &stage,
                    format!("Mounted SquashFS {} at {}.", fname, stage.display()),
                ),
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 9. EROFS, EnCase E01/Ex01, AFF forensic FUSE images
        "erofs" => mount_fuse_tool_image(&img_id, trimmed, &fname, &fmt, &["erofsfuse", "erofs-fuse"], "brew install erofs-utils"),
        "e01" | "ex01" => mount_fuse_tool_image(&img_id, trimmed, &fname, &fmt, &["ewfmount"], "brew install libewf"),
        "aff" => mount_fuse_tool_image(&img_id, trimmed, &fname, &fmt, &["affuse"], "brew install afflib"),

        // 10. Windows WIM / ESD via `wimlib-imagex`
        "wim" | "esd" => {
            let Some(wim) = find_trusted_binary("wimlib-imagex") else {
                return json!({ "success": false, "missing_engine": true, "message": "wimlib-imagex not found (`brew install wimlib`)." });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            match Command::new(&wim)
                .args(["apply", trimmed, "1", &stage.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => register_and_return_archive(
                    img_id,
                    trimmed,
                    fname.clone(),
                    fmt,
                    "wimlib_extract".to_string(),
                    &stage,
                    format!("Extracted WIM image {} into {}.", fname, stage.display()),
                ),
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 11. Android Sparse Image (`.simg`) via `simg2img`
        "android_sparse" | "simg" => {
            let Some(s2i) = find_trusted_binary("simg2img") else {
                return json!({ "success": false, "missing_engine": true, "message": "simg2img not found (`brew install android-platform-tools` or `simg2img`)." });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            let raw_out = stage.join(format!("{}.raw", stem));
            match Command::new(&s2i)
                .args([trimmed, &raw_out.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => {
                    attach_converted_raw(&img_id, trimmed, &fname, &fmt, &raw_out, &stage, ro)
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 12. VM Disks (`qcow2`, `vmdk`, `vdi`, `vhd`, `vhdx`) with proper staging cleanup tracking!
        "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx" => {
            let Some(qimg) = find_trusted_binary("qemu-img") else {
                return json!({ "success": false, "missing_engine": true, "message": "qemu-img not found (`brew install qemu`)." });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            let raw_out = stage.join(format!("{}.raw", stem));
            match Command::new(&qimg)
                .args(["convert", "-O", "raw", trimmed, &raw_out.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => {
                    attach_converted_raw(&img_id, trimmed, &fname, &fmt, &raw_out, &stage, ro)
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        // 13. MAME CHD via `chdman`
        "chd" => {
            let Some(chdman) = find_trusted_binary("chdman") else {
                return json!({ "success": false, "missing_engine": true, "message": "chdman not found (`brew install rom-tools`)." });
            };
            let stage = system_data_dir().join("staging").join(&img_id);
            if let Err(e) = prepare_accessible_dir(&stage) {
                return json!({ "success": false, "message": e });
            }
            let raw_out = stage.join(format!("{}.raw", stem));
            match Command::new(&chdman)
                .args(["extractraw", "-i", trimmed, "-o", &raw_out.to_string_lossy()])
                .output()
            {
                Ok(o) if o.status.success() => {
                    attach_converted_raw(&img_id, trimmed, &fname, &fmt, &raw_out, &stage, true)
                }
                Ok(o) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
                }
                Err(e) => {
                    let _ = safe_remove_managed_dir(&stage);
                    json!({ "success": false, "message": e.to_string() })
                }
            }
        }

        other => json!({
            "success": false,
            "missing_engine": true,
            "format": other,
            "message": format!("No installed macOS engine for '{}' image format yet. Install optional CLI engine (unar/7zz/qemu-img/squashfuse/ewfmount/affuse/erofsfuse/wimlib).", other)
        }),
    }
}

fn mount_zip_archive(
    img_id: &str,
    trimmed: &str,
    fname: &str,
    fmt: &str,
    stage: &Path,
) -> Value {
    if let Some(ftool) = try_fuse_archive_mount(trimmed, stage) {
        return register_and_return_archive(
            img_id.to_string(),
            trimmed,
            fname.to_string(),
            fmt.to_string(),
            ftool.clone(),
            stage,
            format!("Mounted archive {} via {} at {}.", fname, ftool, stage.display()),
        );
    }

    // 1. macOS native `ditto -x -k` (handles Finder ZIPs, UTF-8 NFD, ZIP64 & resource forks cleanly)
    if Path::new("/usr/bin/ditto").is_file() {
        if let Ok(o) = Command::new("/usr/bin/ditto")
            .args(["-x", "-k", trimmed, &stage.to_string_lossy()])
            .output()
        {
            if o.status.success() {
                return register_and_return_archive(
                    img_id.to_string(),
                    trimmed,
                    fname.to_string(),
                    fmt.to_string(),
                    "ditto_extract".to_string(),
                    stage,
                    format!("Opened {} via macOS ditto at {}.", fname, stage.display()),
                );
            }
        }
    }

    // 2. Pure-Rust `zip::ZipArchive` (zero external deps, strict zip-slip protection)
    if let Ok(cnt) = extract_zip_pure_rust(Path::new(trimmed), stage) {
        return register_and_return_archive(
            img_id.to_string(),
            trimmed,
            fname.to_string(),
            fmt.to_string(),
            "rust_zip_extract".to_string(),
            stage,
            format!("Opened {} ({} files) via built-in Rust ZIP engine at {}.", fname, cnt, stage.display()),
        );
    }

    // 3. Native `/usr/bin/bsdtar` fallback
    match Command::new("/usr/bin/bsdtar")
        .args([
            "--no-same-owner",
            "--no-same-permissions",
            "--no-fflags",
            "-xf",
            trimmed,
            "-C",
            &stage.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) if o.status.success() => register_and_return_archive(
            img_id.to_string(),
            trimmed,
            fname.to_string(),
            fmt.to_string(),
            "bsdtar_extract".to_string(),
            stage,
            format!("Opened {} via bsdtar at {}.", fname, stage.display()),
        ),
        Ok(o) => {
            let _ = safe_remove_managed_dir(stage);
            json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
        }
        Err(e) => {
            let _ = safe_remove_managed_dir(stage);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

fn mount_fuse_tool_image(
    img_id: &str,
    trimmed: &str,
    fname: &str,
    fmt: &str,
    bins: &[&str],
    install_hint: &str,
) -> Value {
    let bin = bins.iter().find_map(|b| find_trusted_binary(b));
    let Some(bin) = bin else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": format!("{} engine not found (`{}`).", fmt.to_uppercase(), install_hint)
        });
    };
    let stage = system_data_dir().join("mounts").join(img_id);
    if let Err(e) = prepare_accessible_dir(&stage) {
        return json!({ "success": false, "message": e });
    }
    let tool_name = bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("fuse")
        .to_string();
    match Command::new(&bin)
        .args([trimmed, &stage.to_string_lossy()])
        .output()
    {
        Ok(o) if o.status.success() => register_and_return_archive(
            img_id.to_string(),
            trimmed,
            fname.to_string(),
            fmt.to_string(),
            tool_name.clone(),
            &stage,
            format!("Mounted {} via {} at {}.", fname, tool_name, stage.display()),
        ),
        Ok(o) => {
            let _ = safe_remove_managed_dir(&stage);
            json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
        }
        Err(e) => {
            let _ = safe_remove_managed_dir(&stage);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

fn attach_converted_raw(
    img_id: &str,
    orig_path: &str,
    orig_name: &str,
    orig_fmt: &str,
    raw_out: &Path,
    stage: &Path,
    ro: bool,
) -> Value {
    let raw_s = raw_out.to_string_lossy().to_string();
    let mut args = vec!["attach", "-plist", "-imagekey", "diskimage-class=CRawDiskImage"];
    if ro {
        args.push("-readonly");
    }
    args.push(&raw_s);

    if let Ok(o) = run_hdiutil_attach(&args) {
        if o.status.success() {
            let (dev, mp, sub_mounts) = parse_hdiutil_attach_plist(&o.stdout);
            if let Some(mount_point) = mp {
                let entry = MountedImage {
                    id: img_id.to_string(),
                    file_path: orig_path.to_string(),
                    file_name: orig_name.to_string(),
                    format: orig_fmt.to_string(),
                    engine: "qemu-img+hdiutil".to_string(),
                    mount_point: mount_point.clone(),
                    dev_node: dev,
                    staging_dir: Some(stage.to_string_lossy().to_string()),
                    pid: None,
                    mode: if ro { "ro".to_string() } else { "rw".to_string() },
                    overlay: false,
                    ram_overlay: false,
                    ram_dev: None,
                    overlay_path: None,
                    sub_mounts,
                    mounted_at: Utc::now().to_rfc3339(),
                };
                update_mounted_images(|items| items.push(entry.clone()));
                record_recent_image(orig_path, orig_fmt);
                return json!({
                    "success": true,
                    "image": entry,
                    "entry": entry,
                    "mount_point": mount_point,
                    "message": format!("Converted & mounted {} at {}.", orig_name, mount_point)
                });
            }
            if let Some(whole_dev) = dev {
                return mount_attached_foreign_slices(
                    img_id,
                    orig_path,
                    orig_name,
                    orig_fmt,
                    &whole_dev,
                    ro,
                    Some(stage.to_string_lossy().to_string()),
                );
            }
        }
    }
    // Retry `-nomount` for Linux/NTFS VM disks
    let mut nm = vec!["attach", "-nomount", "-plist", "-imagekey", "diskimage-class=CRawDiskImage"];
    if ro {
        nm.push("-readonly");
    }
    nm.push(&raw_s);
    if let Ok(o) = run_hdiutil_attach(&nm) {
        if o.status.success() {
            let (dev, _, _) = parse_hdiutil_attach_plist(&o.stdout);
            if let Some(whole_dev) = dev {
                return mount_attached_foreign_slices(
                    img_id,
                    orig_path,
                    orig_name,
                    orig_fmt,
                    &whole_dev,
                    ro,
                    Some(stage.to_string_lossy().to_string()),
                );
            }
        }
    }
    let _ = safe_remove_managed_dir(stage);
    json!({
        "success": false,
        "message": format!("Converted {} to raw, but hdiutil failed attaching it.", orig_name)
    })
}

/// Mount non-Apple partitions (NTFS/EXT4/UFS2/FAT/exFAT) inside an attached `-nomount` raw disk image.
fn mount_attached_foreign_slices(
    img_id: &str,
    orig_path: &str,
    orig_name: &str,
    orig_fmt: &str,
    whole_dev: &str,
    ro: bool,
    staging_dir: Option<String>,
) -> Value {
    let whole_bsd = Path::new(whole_dev)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(whole_dev)
        .to_string();
    std::thread::sleep(std::time::Duration::from_millis(450));
    invalidate_partition_cache();
    let slices: Vec<_> = list_partitions(true)
        .into_iter()
        .filter(|p| {
            p.bsd_name.starts_with(&format!("{}s", whole_bsd))
                && !p.is_system_partition
                && !matches!(p.filesystem.as_str(), "unknown" | "swap")
        })
        .collect();

    let mut mounted_mps = Vec::new();
    let mode_str = if ro { "ro" } else { "rw" };
    for sl in &slices {
        let mres = crate::mount::mount_partition(&sl.bsd_name, Some(mode_str));
        if mres["success"] == true {
            if let Some(mp) = mres["mount_point"].as_str() {
                mounted_mps.push(mp.to_string());
            }
        }
    }

    let (primary, sub_mounts, engine) = if !mounted_mps.is_empty() {
        let p = mounted_mps[0].clone();
        let subs = mounted_mps[1..].to_vec();
        (p, subs, format!("hdiutil+unimount ({} vol)", mounted_mps.len()))
    } else {
        (whole_dev.to_string(), Vec::new(), "hdiutil_nomount".to_string())
    };

    let entry = MountedImage {
        id: img_id.to_string(),
        file_path: orig_path.to_string(),
        file_name: orig_name.to_string(),
        format: orig_fmt.to_string(),
        engine,
        mount_point: primary.clone(),
        dev_node: Some(whole_dev.to_string()),
        staging_dir,
        pid: None,
        mode: mode_str.to_string(),
        overlay: false,
        ram_overlay: false,
        ram_dev: None,
        overlay_path: None,
        sub_mounts,
        mounted_at: Utc::now().to_rfc3339(),
    };
    update_mounted_images(|items| items.push(entry.clone()));
    record_recent_image(orig_path, orig_fmt);
    json!({
        "success": true,
        "image": entry,
        "entry": entry,
        "mount_point": primary,
        "dev_node": whole_dev,
        "message": format!("Attached {} ({} partition(s) mounted).", orig_name, mounted_mps.len())
    })
}

/// Mount an image with a Copy-on-Write Overlay:
/// - `ram_overlay == true`: allocates a genuine volatile macOS RAM disk (`ram://524288` = 256 MiB,
///   formatted HFS+) and places the `hdiutil -shadow` delta INSIDE RAM so ZERO bytes touch host SSD!
/// - `ram_overlay == false`: uses instant zero-byte APFS `clonefile(2)` for writable raw/img/UDRW,
///   or `hdiutil attach -shadow <shadow_file>` for compressed `koly` `.dmg`/`.iso` (Commit / Discard).
pub fn mount_image_overlay(file_path: &str, ram_overlay: bool) -> Value {
    let trimmed = file_path.trim();
    let p = Path::new(trimmed);
    if !p.exists() {
        return json!({ "success": false, "message": format!("Image '{}' not found.", file_path) });
    }
    let magic = detect_image_magic(p);
    let fmt = magic.format.clone();
    let fname = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("image")
        .to_string();
    let stem = sanitize_volume_name(p.file_stem().and_then(|s| s.to_str()).unwrap_or("COW"));
    let img_id = format!("cow_{}_{:x}", stem, rand::random::<u32>());

    let cow_dir = system_data_dir().join("cow").join(&img_id);
    if let Err(e) = prepare_accessible_dir(&cow_dir) {
        return json!({ "success": false, "message": e });
    }

    // Zero-byte APFS clonefile(2) for non-RAM writable raw/img/sparseimage/UDRW-dmg
    let is_compressed_udif = magic.description.contains("koly");
    if !ram_overlay
        && !is_compressed_udif
        && matches!(fmt.as_str(), "img" | "raw" | "dd" | "dmg" | "sparseimage")
    {
        let cloned_path = cow_dir.join(&fname);
        if apfs_clonefile_cow(p, &cloned_path).is_ok() {
            if let Ok(o) = run_hdiutil_attach(&["attach", "-plist", &cloned_path.to_string_lossy()])
            {
                if o.status.success() {
                    let (dev, mp, sub_mounts) = parse_hdiutil_attach_plist(&o.stdout);
                    if let Some(mount_point) = mp {
                        let entry = MountedImage {
                            id: img_id,
                            file_path: trimmed.to_string(),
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
                            ram_dev: None,
                            overlay_path: Some(cloned_path.to_string_lossy().to_string()),
                            sub_mounts,
                            mounted_at: Utc::now().to_rfc3339(),
                        };
                        update_mounted_images(|items| items.push(entry.clone()));
                        record_recent_image(trimmed, &fmt);
                        return json!({
                            "success": true,
                            "image": entry,
                            "entry": entry,
                            "mount_point": mount_point,
                            "message": format!("Zero-byte APFS clonefile CoW mounted {} at {}.", fname, mount_point)
                        });
                    }
                }
            }
            let _ = fs::remove_file(&cloned_path);
        }
    }

    // For genuine RAM-Overlay, allocate a 256 MiB volatile RAM disk (`524288` 512B sectors)
    let mut ram_dev: Option<String> = None;
    let shadow_path = if ram_overlay {
        let ram_out = Command::new("/usr/bin/hdiutil")
            .args(["attach", "-nomount", "ram://524288"])
            .output();
        let Ok(ro) = ram_out else {
            let _ = safe_remove_managed_dir(&cow_dir);
            return json!({ "success": false, "message": "Failed allocating macOS RAM disk (`ram://`)." });
        };
        if !ro.status.success() {
            let _ = safe_remove_managed_dir(&cow_dir);
            return json!({
                "success": false,
                "message": format!("RAM disk allocation failed: {}", String::from_utf8_lossy(&ro.stderr).trim())
            });
        }
        let rdev = String::from_utf8_lossy(&ro.stdout).trim().to_string();
        let ram_mp = cow_dir.join("ramdisk");
        let _ = prepare_accessible_dir(&ram_mp);
        let mkfs_ok = Command::new("/sbin/newfs_hfs")
            .args(["-v", "UniMountRAM", &rdev])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let mnt_ok = mkfs_ok
            && Command::new("/sbin/mount")
                .args(["-t", "hfs", "-o", "nobrowse", &rdev, &ram_mp.to_string_lossy()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if !mnt_ok {
            let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force", &rdev]).output();
            let _ = safe_remove_managed_dir(&cow_dir);
            return json!({
                "success": false,
                "message": "Failed formatting/mounting volatile RAM disk for RAM-Overlay."
            });
        }
        ram_dev = Some(rdev);
        ram_mp.join(format!("{}.shadow", stem))
    } else {
        cow_dir.join(format!("{}.shadow", stem))
    };

    let shadow_s = shadow_path.to_string_lossy().to_string();
    let out = run_hdiutil_attach(&["attach", "-plist", "-shadow", &shadow_s, trimmed]);

    match out {
        Ok(o) if o.status.success() => {
            let (dev, mp, sub_mounts) = parse_hdiutil_attach_plist(&o.stdout);
            let Some(mount_point) = mp else {
                if let Some(ref d) = dev {
                    let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force", d]).output();
                }
                if let Some(ref rd) = ram_dev {
                    let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force", rd]).output();
                }
                let _ = safe_remove_managed_dir(&cow_dir);
                return json!({ "success": false, "message": "Overlay image attached without a mountable volume." });
            };
            let entry = MountedImage {
                id: img_id,
                file_path: trimmed.to_string(),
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
                ram_dev,
                // Keep overlay_path None for volatile RAM-Overlay so UI disables Commit cleanly
                overlay_path: if ram_overlay { None } else { Some(shadow_s) },
                sub_mounts,
                mounted_at: Utc::now().to_rfc3339(),
            };
            update_mounted_images(|items| items.push(entry.clone()));
            record_recent_image(trimmed, &fmt);
            json!({
                "success": true,
                "image": entry,
                "entry": entry,
                "mount_point": mount_point,
                "message": format!(
                    "Mounted {} with {} at {}.",
                    fname,
                    if ram_overlay { "Volatile RAM-Overlay (0 SSD writes)" } else { "CoW Shadow Overlay" },
                    mount_point
                )
            })
        }
        Ok(o) => {
            if let Some(ref rd) = ram_dev {
                let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force", rd]).output();
            }
            let _ = safe_remove_managed_dir(&cow_dir);
            json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() })
        }
        Err(e) => {
            if let Some(ref rd) = ram_dev {
                let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force", rd]).output();
            }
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

    // 1. Unmount sub-mounts first (for multi-partition foreign raw images)
    for sm in &target.sub_mounts {
        let _ = Command::new("/sbin/umount").arg(sm).output();
    }

    // 2. Detach device / unmount FUSE — NEVER proceed to commit/cleanup if still busy!
    if let Some(ref dev) = target.dev_node {
        let det = Command::new("/usr/bin/hdiutil").args(["detach", dev]).output();
        match det {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let err_msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let low = err_msg.to_lowercase();
                // Ignore "No such file" (already detached), fail loudly if busy/locked
                if !low.contains("no such file") && !low.contains("not found") {
                    let locks = crate::libproc_locks::find_locks(&target.mount_point);
                    return json!({
                        "success": false,
                        "locked": !locks.is_empty(),
                        "locks": locks,
                        "locked_by": locks,
                        "message": format!("Failed detaching {}: {}", dev, err_msg)
                    });
                }
            }
            Err(e) => {
                return json!({ "success": false, "message": format!("hdiutil detach error: {}", e) });
            }
        }
    } else if !is_extraction_engine(&target.engine) {
        let um = Command::new("/sbin/umount").arg(&target.mount_point).output();
        if let Ok(o) = um {
            if !o.status.success() {
                let err_msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if !err_msg.to_lowercase().contains("not currently mounted") {
                    let locks = crate::libproc_locks::find_locks(&target.mount_point);
                    return json!({
                        "success": false,
                        "locked": !locks.is_empty(),
                        "locks": locks,
                        "locked_by": locks,
                        "message": format!("Failed unmounting {}: {}", target.mount_point, err_msg)
                    });
                }
            }
        }
    }

    // 3. Commit CoW overlay atomically if requested
    if target.overlay && overlay_action.eq_ignore_ascii_case("commit") {
        if let Some(ref ov) = target.overlay_path {
            let src_path = Path::new(&target.file_path);
            let tmp_commit = src_path.with_extension(format!("unimount_commit_{:x}.tmp", rand::random::<u32>()));
            if target.engine == "apfs_clonefile_cow" {
                let cloned = apfs_clonefile_cow(Path::new(ov), &tmp_commit).is_ok()
                    || fs::copy(ov, &tmp_commit).is_ok();
                if !cloned {
                    return json!({
                        "success": false,
                        "message": format!("CoW commit staging failed (overlay preserved at {}).", ov)
                    });
                }
                if let Err(e) = fs::rename(&tmp_commit, src_path) {
                    let _ = fs::remove_file(&tmp_commit);
                    return json!({
                        "success": false,
                        "message": format!("CoW atomic rename failed (overlay preserved at {}): {}", ov, e)
                    });
                }
            } else if target.engine == "hdiutil_shadow" {
                let merged = format!("{}.committed.dmg", target.file_path);
                let out = Command::new("/usr/bin/hdiutil")
                    .args(["convert", &target.file_path, "-format", "UDZO", "-shadow", ov, "-o", &merged])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        if let Err(e) = fs::rename(&merged, src_path) {
                            return json!({
                                "success": false,
                                "message": format!("Committed image created at {}, but rename failed: {}", merged, e)
                            });
                        }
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

    // 4. Detach volatile RAM disk if this was a RAM-Overlay
    if let Some(ref rdev) = target.ram_dev {
        let _ = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-force", rdev])
            .output();
    }

    // 5. Safely clean up managed staging / cow directory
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
    let trimmed = file_path.trim();
    let p = Path::new(trimmed);
    if !p.exists() {
        return json!({ "success": false, "message": format!("Image '{}' not found.", file_path) });
    }
    let magic = detect_image_magic(p);
    let size_bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);

    if magic.format == "sparsebundle" {
        let mut sb = crate::apfs::inspect_or_repair_sparsebundle(trimmed, false);
        let rep = serde_json::to_string_pretty(&sb).unwrap_or_default();
        sb["format"] = json!("sparsebundle");
        sb["report"] = json!(rep);
        return sb;
    }

    let mut details = String::new();
    if matches!(magic.format.as_str(), "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx") {
        if let Some(qimg) = find_trusted_binary("qemu-img") {
            if let Ok(o) = Command::new(qimg).args(["info", trimmed]).output() {
                details = String::from_utf8_lossy(&o.stdout).to_string();
            }
        }
    } else if matches!(magic.format.as_str(), "dmg" | "iso" | "cdr" | "sparseimage") {
        if let Ok(o) = Command::new("/usr/bin/hdiutil").args(["imageinfo", trimmed]).output() {
            if o.status.success() {
                details = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .take(45)
                    .collect::<Vec<_>>()
                    .join("\n");
            }
        }
    } else if matches!(magic.format.as_str(), "zip" | "jar" | "apk" | "ipsw") {
        if let Ok(f) = File::open(p) {
            if let Ok(mut z) = zip::ZipArchive::new(f) {
                let mut lines = Vec::new();
                for i in 0..z.len().min(60) {
                    if let Ok(e) = z.by_index(i) {
                        lines.push(format!("{:>10}  {}", e.size(), e.name()));
                    }
                }
                if z.len() > 60 {
                    lines.push(format!("... ({} more entries)", z.len() - 60));
                }
                details = lines.join("\n");
            }
        }
    } else if matches!(magic.format.as_str(), "rar" | "7z") {
        if let Some(lsar) = find_trusted_binary("lsar") {
            if let Ok(o) = Command::new(lsar).arg(trimmed).output() {
                if o.status.success() {
                    details = String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .take(60)
                        .collect::<Vec<_>>()
                        .join("\n");
                }
            }
        } else if let Some(sz) = find_trusted_binary("7zz").or_else(|| find_trusted_binary("7z")) {
            if let Ok(o) = Command::new(sz).args(["l", trimmed]).output() {
                if o.status.success() {
                    details = String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .take(60)
                        .collect::<Vec<_>>()
                        .join("\n");
                }
            }
        } else if let Ok(o) = Command::new("/usr/bin/bsdtar").args(["-tf", trimmed]).output() {
            if o.status.success() {
                details = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .take(60)
                    .collect::<Vec<_>>()
                    .join("\n");
            }
        }
    } else if matches!(
        magic.format.as_str(),
        "tar" | "tar.gz" | "tgz" | "tar.xz" | "txz" | "tar.bz2" | "tbz2" | "tar.zst" | "ova" | "cpio" | "cab" | "xar"
    ) {
        if let Ok(o) = Command::new("/usr/bin/bsdtar").args(["-tf", trimmed]).output() {
            details = String::from_utf8_lossy(&o.stdout)
                .lines()
                .take(60)
                .collect::<Vec<_>>()
                .join("\n");
        }
    }

    let size_mb = size_bytes as f64 / (1024.0 * 1024.0);
    let mut report = format!(
        "File       : {}\nFormat     : {} ({})\nDetection  : {}\nSize       : {} bytes ({:.2} MiB)",
        trimmed,
        magic.format.to_uppercase(),
        magic.description,
        magic.source,
        size_bytes,
        size_mb
    );
    if !details.trim().is_empty() {
        report.push_str("\n\n--- Contents / Metadata ---\n");
        report.push_str(details.trim());
    }

    json!({
        "success": true,
        "file_path": trimmed,
        "format": magic.format,
        "size_bytes": size_bytes,
        "magic": magic,
        "details": details,
        "report": report
    })
}

pub fn convert_image(file_path: &str, target_format: &str, output_path: Option<&str>) -> Value {
    let trimmed = file_path.trim();
    let src = Path::new(trimmed);
    if !src.exists() {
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

    if fmt == "iso" || fmt == "cdr" || fmt == "dmg" {
        let hdi_fmt = if fmt == "dmg" { "UDZO" } else { "UDTO" };
        let out = Command::new("/usr/bin/hdiutil")
            .args(["convert", trimmed, "-format", hdi_fmt, "-o", &out_p.to_string_lossy()])
            .output();
        return match out {
            Ok(o) if o.status.success() => {
                // `hdiutil convert -format UDTO -o foo.iso` writes `foo.iso.cdr` -> rename cleanly!
                if fmt == "iso" && !out_p.exists() {
                    let cdr_path = PathBuf::from(format!("{}.cdr", out_p.to_string_lossy()));
                    if cdr_path.exists() {
                        let _ = fs::rename(&cdr_path, &out_p);
                    }
                }
                chown_dir_to_desktop_user(&out_p);
                json!({
                    "success": true,
                    "output_path": out_p.to_string_lossy(),
                    "message": format!("Converted to {} via hdiutil.", out_p.display())
                })
            }
            Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        };
    }

    let Some(qimg) = find_trusted_binary("qemu-img") else {
        return json!({ "success": false, "missing_engine": true, "message": "qemu-img required for format conversion (`brew install qemu`)." });
    };
    let qemu_fmt = match fmt.as_str() {
        "img" | "dd" => "raw",
        "vhd" => "vpc",
        other => other,
    };
    match Command::new(&qimg)
        .args(["convert", "-O", qemu_fmt, trimmed, &out_p.to_string_lossy()])
        .output()
    {
        Ok(o) if o.status.success() => {
            chown_dir_to_desktop_user(&out_p);
            json!({
                "success": true,
                "output_path": out_p.to_string_lossy(),
                "message": format!("Converted image to {} ({}).", out_p.display(), fmt)
            })
        }
        Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}
