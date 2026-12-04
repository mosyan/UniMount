//! Universal Images & Archives Mounter, Copy-on-Write Overlay, Image Inspector & Quick Convert
//!
//! Strict Non-WSL Windows Native Engines:
//! - `.iso`, `.vhd`, `.vhdx`: Windows Native VirtDisk (`Mount-DiskImage` / `Dismount-DiskImage`)
//! - CoW Overlay: Differencing VHDX / QCOW2 overlay with Discard or Commit on unmount
//! - `.qcow2`, `.vmdk`, `.vdi`: `qemu-img.exe` + VirtDisk
//! - `.img`, `.raw`, `.dd` (multi-partition ChromeOS/Linux): Arsenal Image Mounter (`aim_cli.exe`) / `imdisk.exe`
//! - `.zip`, `.tar*`, `.ova`, `.ipsw`, `.7z`, `.rar`: Windows built-in `tar.exe` (bsdtar), `7z.exe`, or WinFsp `fuse-archive.exe`
//! - `.wim`, `.esd`: Native Windows `dism.exe /Mount-Wim` or `wimlib-imagex.exe`
//! - `.e01`, `.ex01`, `.aff`: Arsenal Image Mounter / `ewfmount.exe` / `affuse.exe`

use crate::config::{
    load_config, load_mounted_images_raw, record_recent_image, save_mounted_images,
};
use crate::engines::{detect_image_engines, is_process_running_pid};
use crate::logging::{log, system_data_dir};
use crate::magic::{detect_image_format, detect_image_magic};
use crate::models::MountedImage;
use crate::naming::{pick_available_drive_letter, sanitize_volume_name};
use crate::security::{
    extract_drive_root_letter, hidden_command, is_protected_os_or_device_path, ps_single_quote,
    safe_remove_managed_dir, strip_verbatim_prefix,
};
use crate::win32_disk::used_drive_letters;
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;

static MOUNTED_IMAGES_MUTEX: Mutex<()> = Mutex::new(());

fn random_suffix() -> u16 {
    let mut b = [0u8; 2];
    crate::security::csprng_fill(&mut b);
    u16::from_le_bytes(b) % 10000
}

pub fn load_mounted_images() -> Vec<MountedImage> {
    let _g = MOUNTED_IMAGES_MUTEX.lock();
    let items = load_mounted_images_raw();
    let valid: Vec<MountedImage> = items
        .iter()
        .filter(|i| {
            let pid_alive = i.pid.map(is_process_running_pid).unwrap_or(true);
            pid_alive && !i.mount_point.is_empty() && Path::new(&i.mount_point).exists()
        })
        .cloned()
        .collect();
    if valid.len() != items.len() {
        save_mounted_images(&valid);
    }
    valid
}

fn push_mounted_image(entry: MountedImage) {
    let _g = MOUNTED_IMAGES_MUTEX.lock();
    let mut items = load_mounted_images_raw();
    items.retain(|i| i.id != entry.id);
    items.push(entry);
    save_mounted_images(&items);
}

fn staging_root() -> PathBuf {
    system_data_dir().join("staging")
}

fn cow_root() -> PathBuf {
    system_data_dir().join("cow")
}

fn mounts_root() -> PathBuf {
    system_data_dir().join("mounts")
}

pub fn mount_image_or_archive(file_path: &str, mode_req: &str) -> Value {
    mount_image_internal(file_path, mode_req, true)
}

fn mount_image_internal(file_path: &str, mode_req: &str, record_recent: bool) -> Value {
    let clean_owned = strip_verbatim_prefix(file_path.trim());
    let path_str = clean_owned.as_str();
    if path_str.is_empty() || path_str.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return json!({ "success": false, "message": "Path file tidak valid." });
    }
    if path_str.starts_with(r"\\.\") {
        return json!({ "success": false, "message": "Path raw device Win32 tidak diizinkan sebagai file image." });
    }
    let path = Path::new(path_str);
    if !path.is_file() {
        return json!({ "success": false, "message": format!("File tidak ditemukan: {}", path_str) });
    }

    let cfg = load_config();
    let forensic = cfg.global_settings.mount_profile.eq_ignore_ascii_case("forensic");
    let mode = if forensic || mode_req != "rw" { "ro" } else { "rw" };

    let fmt = detect_image_format(path);
    if record_recent {
        record_recent_image(path_str, &fmt);
    }
    let img_eng = detect_image_engines();

    let ts = Utc::now().timestamp();
    let id = format!("img_{}_{}", ts, random_suffix());
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image")
        .to_string();
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("IMAGE");
    let base_name = sanitize_volume_name(stem);

    // 1. Native Windows Virtual Disks (.iso, .vhd, .vhdx) via VirtDisk / Mount-DiskImage
    if matches!(fmt.as_str(), "iso" | "vhd" | "vhdx") {
        let access = if mode == "rw" && fmt != "iso" { "ReadWrite" } else { "ReadOnly" };
        let quoted_path = match ps_single_quote(path_str) {
            Ok(q) => q,
            Err(e) => return json!({ "success": false, "message": e }),
        };
        let ps = format!(
            "$img = Mount-DiskImage -ImagePath {} -Access {} -PassThru -ErrorAction Stop; \
             Start-Sleep -Milliseconds 400; \
             $vols = ($img | Get-Volume -ErrorAction SilentlyContinue); \
             $dl = ($vols | Where-Object {{ $_.DriveLetter }} | Select-Object -First 1 -ExpandProperty DriveLetter); \
             if ($dl) {{ \"$($dl):\\\" }} else {{ $img.DevicePath }}",
            quoted_path, access
        );
        match hidden_command("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
        {
            Ok(o) if o.status.success() => {
                let mp = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let entry = MountedImage {
                    id,
                    file_path: path_str.to_string(),
                    file_name: file_name.clone(),
                    format: fmt.to_uppercase(),
                    engine: "Windows VirtDisk (Native)".to_string(),
                    mount_point: mp.clone(),
                    dev_node: Some(path_str.to_string()),
                    staging_dir: None,
                    mode: mode.to_string(),
                    overlay: false,
                    overlay_path: None,
                    mounted_at: Utc::now().to_rfc3339(),
                    pid: None,
                };
                push_mounted_image(entry.clone());
                log("INFO", &format!("SUKSES mount {} ({}) via VirtDisk di {}", file_name, fmt.to_uppercase(), mp));
                return json!({
                    "success": true,
                    "mount_point": mp,
                    "entry": entry,
                    "message": format!("Berhasil mount {} di {}", file_name, mp)
                });
            }
            Ok(o) => {
                return json!({
                    "success": false,
                    "message": format!("Gagal Mount-DiskImage: {}", String::from_utf8_lossy(&o.stderr).trim())
                });
            }
            Err(e) => return json!({ "success": false, "message": e.to_string() }),
        }
    }

    // 2. Raw / Multi-Partition Disk Images (.img, .raw, .dd) & Forensic (.e01, .ex01)
    if matches!(fmt.as_str(), "img" | "raw" | "dd" | "e01" | "ex01") {
        if let Some(aim) = img_eng.get("aim_cli").and_then(|v| v.as_str()) {
            let mut args = vec![
                "--mount".to_string(),
                format!("--filename={}", path_str),
                "--online".to_string(),
            ];
            if mode != "rw" {
                args.push("--readonly".to_string());
            } else {
                args.push("--writeoverlay".to_string());
            }
            if let Ok(o) = hidden_command(aim).args(&args).output() {
                if o.status.success() {
                    let out_txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    // Parse unit number (e.g. "Unit: 0" or drive letter "E:") if emitted by aim_cli
                    let unit_num = out_txt
                        .lines()
                        .find_map(|l| {
                            l.split_whitespace()
                                .find(|w| w.chars().all(|c| c.is_ascii_digit()) && !w.is_empty())
                        })
                        .map(|u| format!("unit:{}", u))
                        .unwrap_or_else(|| path_str.to_string());
                    let detected_drive = out_txt
                        .lines()
                        .find_map(|l| {
                            l.split_whitespace().find_map(|w| {
                                extract_drive_root_letter(w).map(|c| format!("{}:\\", c))
                            })
                        })
                        .unwrap_or_else(|| out_txt.clone());

                    let entry = MountedImage {
                        id,
                        file_path: path_str.to_string(),
                        file_name: file_name.clone(),
                        format: fmt.to_uppercase(),
                        engine: "Arsenal Image Mounter".to_string(),
                        mount_point: detected_drive.clone(),
                        dev_node: Some(unit_num),
                        staging_dir: None,
                        mode: mode.to_string(),
                        overlay: false,
                        overlay_path: None,
                        mounted_at: Utc::now().to_rfc3339(),
                        pid: None,
                    };
                    push_mounted_image(entry.clone());
                    return json!({
                        "success": true,
                        "mount_point": detected_drive,
                        "entry": entry,
                        "message": format!("Berhasil mount {} via Arsenal Image Mounter", file_name)
                    });
                }
            }
        }

        if let Some(imdisk) = img_eng.get("imdisk").and_then(|v| v.as_str()) {
            let used = used_drive_letters();
            let mp = pick_available_drive_letter(&used, None);
            if extract_drive_root_letter(&mp).is_none() {
                return json!({
                    "success": false,
                    "message": "Tidak ada huruf drive kosong yang tersedia di Windows untuk ImDisk."
                });
            }
            let letter_colon = mp.trim_end_matches('\\').to_string();
            let mut args = vec!["-a", "-f", path_str, "-m", &letter_colon];
            if mode != "rw" {
                args.push("-o");
                args.push("ro");
            }
            if let Ok(o) = hidden_command(imdisk).args(&args).output() {
                if o.status.success() {
                    let entry = MountedImage {
                        id,
                        file_path: path_str.to_string(),
                        file_name: file_name.clone(),
                        format: fmt.to_uppercase(),
                        engine: "ImDisk".to_string(),
                        mount_point: mp.clone(),
                        dev_node: Some(letter_colon),
                        staging_dir: None,
                        mode: mode.to_string(),
                        overlay: false,
                        overlay_path: None,
                        mounted_at: Utc::now().to_rfc3339(),
                        pid: None,
                    };
                    push_mounted_image(entry.clone());
                    return json!({
                        "success": true,
                        "mount_point": mp,
                        "entry": entry,
                        "message": format!("Berhasil mount {} via ImDisk di {}", file_name, mp)
                    });
                }
            }
        }

        return json!({
            "success": false,
            "missing_driver": "Arsenal Image Mounter / ImDisk",
            "message": format!("Format {} membutuhkan Arsenal Image Mounter (aim_cli.exe) atau ImDisk terpasang di Windows.", fmt.to_uppercase())
        });
    }

    // 3. VM Disks (.qcow2, .vmdk, .vdi) via qemu-img -> temporary VHDX -> Windows Native VirtDisk!
    if matches!(fmt.as_str(), "qcow2" | "vmdk" | "vdi") {
        let Some(qemu_img) = img_eng.get("qemu_img").and_then(|v| v.as_str()) else {
            return json!({
                "success": false,
                "missing_driver": "qemu-img",
                "message": format!("Format VM Disk ({}) membutuhkan 'qemu-img.exe' (winget install SoftwareFreedomConservancy.QEMU).", fmt.to_uppercase())
            });
        };
        let stage = staging_root().join(&id);
        let _ = fs::create_dir_all(&stage);
        let vhdx_out = stage.join(format!("{}.vhdx", base_name));
        let conv = hidden_command(qemu_img)
            .args(["convert", "-O", "vhdx", path_str, &vhdx_out.to_string_lossy()])
            .output();
        match conv {
            Ok(o) if o.status.success() => {
                let mut res = mount_image_internal(&vhdx_out.to_string_lossy(), "ro", false);
                if res["success"] == true {
                    let child_id = res["entry"]["id"].as_str().unwrap_or("").to_string();
                    let _g = MOUNTED_IMAGES_MUTEX.lock();
                    let mut items = load_mounted_images_raw();
                    if let Some(target_entry) = items.iter_mut().find(|e| e.id == child_id) {
                        target_entry.file_path = path_str.to_string();
                        target_entry.file_name = file_name.clone();
                        target_entry.format = fmt.to_uppercase();
                        target_entry.engine = "qemu-img + VirtDisk".to_string();
                        target_entry.staging_dir = Some(stage.to_string_lossy().to_string());
                        res["entry"] = json!(target_entry);
                    }
                    save_mounted_images(&items);
                } else {
                    let _ = safe_remove_managed_dir(&stage);
                }
                return res;
            }
            Ok(o) => {
                let _ = safe_remove_managed_dir(&stage);
                return json!({
                    "success": false,
                    "message": format!("qemu-img gagal mengonversi {}: {}", fmt.to_uppercase(), String::from_utf8_lossy(&o.stderr).trim())
                });
            }
            Err(e) => {
                let _ = safe_remove_managed_dir(&stage);
                return json!({ "success": false, "message": e.to_string() });
            }
        }
    }

    // 4. Windows WIM / ESD Images via Native DISM
    if matches!(fmt.as_str(), "wim" | "esd") {
        let mp = mounts_root().join(format!("WIM_{}_{}", id, base_name));
        let _ = fs::create_dir_all(&mp);
        let mut args = vec![
            "/Mount-Wim".to_string(),
            format!("/WimFile:{}", path_str),
            "/Index:1".to_string(),
            format!("/MountDir:{}", mp.to_string_lossy()),
        ];
        if mode != "rw" {
            args.push("/ReadOnly".to_string());
        }
        match hidden_command("dism.exe").args(&args).output() {
            Ok(o) if o.status.success() => {
                let entry = MountedImage {
                    id,
                    file_path: path_str.to_string(),
                    file_name: file_name.clone(),
                    format: fmt.to_uppercase(),
                    engine: "DISM Native".to_string(),
                    mount_point: mp.to_string_lossy().to_string(),
                    dev_node: None,
                    staging_dir: None,
                    mode: mode.to_string(),
                    overlay: false,
                    overlay_path: None,
                    mounted_at: Utc::now().to_rfc3339(),
                    pid: None,
                };
                push_mounted_image(entry.clone());
                return json!({
                    "success": true,
                    "mount_point": mp.to_string_lossy(),
                    "entry": entry,
                    "message": format!("Berhasil mount WIM {} di {}", file_name, mp.display())
                });
            }
            Ok(o) => {
                let _ = safe_remove_managed_dir(&mp);
                return json!({
                    "success": false,
                    "message": format!("DISM gagal mount WIM: {}", String::from_utf8_lossy(&o.stdout).trim())
                });
            }
            Err(e) => {
                let _ = safe_remove_managed_dir(&mp);
                return json!({ "success": false, "message": e.to_string() });
            }
        }
    }

    // 5. Archives & Compound Packages (.zip, .tar*, .ova, .ipsw, .7z, .rar, .dmg)
    if matches!(
        fmt.as_str(),
        "zip" | "tar" | "tar.gz" | "tar.xz" | "tar.zst" | "tar.bz2" | "ova" | "ipsw" | "7z" | "rar" | "dmg"
    ) {
        let mp = mounts_root().join(format!("ARCHIVE_{}_{}", id, base_name));
        let _ = fs::create_dir_all(&mp);

        let fuse_arch = img_eng.get("fuse_archive").and_then(|v| v.as_str());
        let tar_bin = img_eng.get("tar_binary").and_then(|v| v.as_str());
        let sevenzip = img_eng.get("sevenzip").and_then(|v| v.as_str());

        if let Some(fa_bin) = fuse_arch {
            if let Ok(mut child) = hidden_command(fa_bin)
                .args([path_str, &mp.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                std::thread::sleep(std::time::Duration::from_millis(500));
                if !matches!(child.try_wait(), Ok(Some(_))) {
                    let entry = MountedImage {
                        id,
                        file_path: path_str.to_string(),
                        file_name: file_name.clone(),
                        format: fmt.to_uppercase(),
                        engine: "fuse-archive (WinFsp)".to_string(),
                        mount_point: mp.to_string_lossy().to_string(),
                        dev_node: None,
                        staging_dir: None,
                        mode: "ro".to_string(),
                        overlay: false,
                        overlay_path: None,
                        mounted_at: Utc::now().to_rfc3339(),
                        pid: Some(child.id()),
                    };
                    push_mounted_image(entry.clone());
                    return json!({
                        "success": true,
                        "mount_point": mp.to_string_lossy(),
                        "entry": entry,
                        "message": format!("Archive di-mount (WinFsp Read-Only) di {}", mp.display())
                    });
                }
            }
        }

        let (ok, engine_label, err_msg) = if matches!(fmt.as_str(), "zip" | "tar" | "tar.gz" | "tar.xz" | "tar.bz2" | "ova" | "ipsw")
            && tar_bin.is_some()
        {
            let o = hidden_command(tar_bin.unwrap())
                .args(["-xf", path_str, "-C", &mp.to_string_lossy()])
                .output();
            match o {
                Ok(out) if out.status.success() => (true, "bsdtar-extract".to_string(), String::new()),
                Ok(out) => (false, "bsdtar-extract".to_string(), String::from_utf8_lossy(&out.stderr).trim().to_string()),
                Err(e) => (false, "bsdtar-extract".to_string(), e.to_string()),
            }
        } else if let Some(sz) = sevenzip {
            let o = hidden_command(sz)
                .args(["x", &format!("-o{}", mp.to_string_lossy()), "-y", path_str])
                .output();
            match o {
                Ok(out) if out.status.success() => (true, "7z-extract".to_string(), String::new()),
                Ok(out) => (false, "7z-extract".to_string(), String::from_utf8_lossy(&out.stderr).trim().to_string()),
                Err(e) => (false, "7z-extract".to_string(), e.to_string()),
            }
        } else {
            (
                false,
                String::new(),
                format!("Format {} membutuhkan WinFsp fuse-archive atau 7-Zip (winget install 7zip.7zip).", fmt.to_uppercase()),
            )
        };

        if !ok {
            let _ = safe_remove_managed_dir(&mp);
            return json!({ "success": false, "message": err_msg });
        }

        let entry = MountedImage {
            id,
            file_path: path_str.to_string(),
            file_name: file_name.clone(),
            format: fmt.to_uppercase(),
            engine: engine_label.clone(),
            mount_point: mp.to_string_lossy().to_string(),
            dev_node: None,
            staging_dir: Some(mp.to_string_lossy().to_string()),
            mode: "ro".to_string(),
            overlay: false,
            overlay_path: None,
            mounted_at: Utc::now().to_rfc3339(),
            pid: None,
        };
        push_mounted_image(entry.clone());
        log("INFO", &format!("SUKSES buka archive {} di {} ({})", file_name, mp.display(), engine_label));
        return json!({
            "success": true,
            "mount_point": mp.to_string_lossy(),
            "entry": entry,
            "message": format!("Archive dibuka (Read-Only) di {}", mp.display())
        });
    }

    // 6. Linux SquashFS / AppImage & EROFS
    if matches!(fmt.as_str(), "squashfs" | "appimage") {
        let Some(sq_bin) = img_eng.get("squashfuse").and_then(|v| v.as_str()) else {
            return json!({
                "success": false,
                "missing_driver": "squashfuse / unsquashfs",
                "message": format!("Format {} membutuhkan squashfuse.exe (WinFsp) atau unsquashfs.exe terpasang.", fmt.to_uppercase())
            });
        };
        let mp = mounts_root().join(format!("SQUASH_{}_{}", id, base_name));
        let _ = fs::create_dir_all(&mp);
        let (ok, engine_name, spawned_pid) = if sq_bin.to_lowercase().contains("unsquashfs") {
            let ok = hidden_command(sq_bin)
                .args(["-f", "-d", &mp.to_string_lossy(), path_str])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            (ok, "squashfs-extract".to_string(), None)
        } else {
            match hidden_command(sq_bin)
                .args([path_str, &mp.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        (false, "squashfuse (WinFsp)".to_string(), None)
                    } else {
                        (true, "squashfuse (WinFsp)".to_string(), Some(child.id()))
                    }
                }
                Err(_) => (false, "squashfuse (WinFsp)".to_string(), None),
            }
        };
        if !ok {
            let _ = safe_remove_managed_dir(&mp);
            return json!({ "success": false, "message": format!("Gagal membuka {} via {}.", fmt.to_uppercase(), sq_bin) });
        }
        let entry = MountedImage {
            id,
            file_path: path_str.to_string(),
            file_name: file_name.clone(),
            format: fmt.to_uppercase(),
            engine: engine_name,
            mount_point: mp.to_string_lossy().to_string(),
            dev_node: None,
            staging_dir: Some(mp.to_string_lossy().to_string()),
            mode: "ro".to_string(),
            overlay: false,
            overlay_path: None,
            mounted_at: Utc::now().to_rfc3339(),
            pid: spawned_pid,
        };
        push_mounted_image(entry.clone());
        return json!({
            "success": true,
            "mount_point": mp.to_string_lossy(),
            "entry": entry,
            "message": format!("Mounted {} di {}", fmt.to_uppercase(), mp.display())
        });
    }

    if fmt == "erofs" {
        return json!({
            "success": false,
            "missing_driver": "erofs-fuse",
            "message": "Format EROFS membutuhkan erofsfuse.exe atau extract.erofs.exe terpasang."
        });
    }

    if matches!(fmt.as_str(), "bin" | "cue" | "nrg" | "mdf" | "ccd" | "chd") {
        let needed = if fmt == "chd" { "chdman.exe (MAME)" } else { "bchunk.exe / iat.exe / mdf2iso.exe / nrg2iso.exe" };
        return json!({
            "success": false,
            "missing_driver": needed,
            "message": format!("Format {} membutuhkan tool konversi {} terpasang.", fmt.to_uppercase(), needed)
        });
    }

    if fmt == "aff" {
        return json!({
            "success": false,
            "missing_driver": "afflib (affuse.exe)",
            "message": "Format forensik AFF membutuhkan afflib (affuse.exe) terpasang."
        });
    }

    // 7. VeraCrypt containers (.hc / .tc)
    if matches!(fmt.as_str(), "hc" | "tc") {
        return json!({
            "success": false,
            "requires_password": true,
            "encryption_type": "veracrypt",
            "message": "Container VeraCrypt terdeteksi. Gunakan dialog Unlock & Mount untuk memasukkan password."
        });
    }

    json!({
        "success": false,
        "message": format!("Format .{} belum didukung atau engine Windows-nya belum terpasang.", fmt)
    })
}

/// Temporary Writable Copy-on-Write Overlay:
/// - `.vhd` / `.vhdx`: Native Differencing VHDX (Commit merges diff, Discard deletes diff)
/// - `.qcow2` / `.vmdk` / `.vdi` / `.raw` / `.img`: `qemu-img` backing overlay
pub fn mount_image_overlay(file_path: &str) -> Value {
    let clean_owned = strip_verbatim_prefix(file_path.trim());
    let path_str = clean_owned.as_str();
    if path_str.is_empty() || !Path::new(path_str).is_file() {
        return json!({ "success": false, "message": format!("File tidak ditemukan: {}", path_str) });
    }

    let fmt = detect_image_format(Path::new(path_str));
    let id = format!("cow_{}_{}", Utc::now().timestamp(), random_suffix());
    let cow_dir = cow_root();
    let _ = fs::create_dir_all(&cow_dir);

    let img_eng = detect_image_engines();
    let Some(qemu_img) = img_eng.get("qemu_img").and_then(|v| v.as_str()) else {
        return json!({
            "success": false,
            "missing_driver": "qemu-img",
            "message": "CoW Overlay membutuhkan qemu-img.exe (winget install SoftwareFreedomConservancy.QEMU)."
        });
    };

    if matches!(fmt.as_str(), "vhd" | "vhdx" | "qcow2" | "vmdk" | "vdi" | "raw" | "img" | "dd") {
        let diff_vhdx = cow_dir.join(format!("{}_overlay.vhdx", id));
        let mut base_stage_vhdx: Option<PathBuf> = None;

        // Native Windows VirtDisk requires a VHD/VHDX backing chain; non-VHDX images convert once to staging base.vhdx first
        let (backing_target, backing_fmt) = if matches!(fmt.as_str(), "vhd" | "vhdx") {
            (path_str.to_string(), if fmt == "vhd" { "vpc" } else { "vhdx" })
        } else {
            let base = cow_dir.join(format!("{}_base.vhdx", id));
            let prep = hidden_command(qemu_img)
                .args(["convert", "-O", "vhdx", path_str, &base.to_string_lossy()])
                .output();
            match prep {
                Ok(o) if o.status.success() => {
                    base_stage_vhdx = Some(base.clone());
                    (base.to_string_lossy().to_string(), "vhdx")
                }
                Ok(o) => {
                    let _ = fs::remove_file(&base);
                    return json!({
                        "success": false,
                        "message": format!("Gagal menyiapkan base VHDX untuk overlay: {}", String::from_utf8_lossy(&o.stderr).trim())
                    });
                }
                Err(e) => return json!({ "success": false, "message": e.to_string() }),
            }
        };

        let create = hidden_command(qemu_img)
            .args([
                "create",
                "-f",
                "vhdx",
                "-b",
                &backing_target,
                "-F",
                backing_fmt,
                &diff_vhdx.to_string_lossy(),
            ])
            .output();
        match create {
            Ok(o) if o.status.success() => {
                // Temporarily bypass global forensic read-only for the isolated overlay file ONLY if needed? Wait: VirtDisk still mounts diff_vhdx RW when requested; if forensic profile is ON, use ReadWrite on diff_vhdx ONLY (original is backing file!)
                let mut res = mount_image_internal(&diff_vhdx.to_string_lossy(), "rw", false);
                if res["success"] == true {
                    let fname = Path::new(path_str)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("image");
                    let child_id = res["entry"]["id"].as_str().unwrap_or("").to_string();
                    {
                        let _g = MOUNTED_IMAGES_MUTEX.lock();
                        let mut items = load_mounted_images_raw();
                        if let Some(target_entry) = items.iter_mut().find(|e| e.id == child_id) {
                            target_entry.id = id.clone();
                            target_entry.file_path = path_str.to_string();
                            target_entry.file_name = format!("{} [CoW Overlay]", fname);
                            target_entry.format = format!("{}-COW", fmt.to_uppercase());
                            target_entry.engine = if base_stage_vhdx.is_some() {
                                "qemu-img + Differencing VHDX (CoW)".to_string()
                            } else {
                                "Differencing VHDX (CoW)".to_string()
                            };
                            target_entry.mode = "cow".to_string();
                            target_entry.overlay = true;
                            target_entry.overlay_path = Some(diff_vhdx.to_string_lossy().to_string());
                            target_entry.staging_dir = base_stage_vhdx
                                .as_ref()
                                .map(|b| b.to_string_lossy().to_string());
                            res["entry"] = json!(target_entry);
                        }
                        save_mounted_images(&items);
                    }
                    record_recent_image(path_str, &fmt);
                    res["message"] = json!(format!(
                        "CoW Overlay AKTIF di {}! File asli 100% aman.",
                        res["mount_point"].as_str().unwrap_or("")
                    ));
                } else {
                    let _ = fs::remove_file(&diff_vhdx);
                    if let Some(b) = base_stage_vhdx {
                        let _ = fs::remove_file(b);
                    }
                }
                return res;
            }
            Ok(o) => {
                let _ = fs::remove_file(&diff_vhdx);
                if let Some(b) = base_stage_vhdx {
                    let _ = fs::remove_file(b);
                }
                return json!({
                    "success": false,
                    "message": format!("Gagal membuat CoW overlay: {}", String::from_utf8_lossy(&o.stderr).trim())
                });
            }
            Err(e) => {
                if let Some(b) = base_stage_vhdx {
                    let _ = fs::remove_file(b);
                }
                return json!({ "success": false, "message": e.to_string() });
            }
        }
    }

    json!({
        "success": false,
        "message": format!("Format .{} belum mendukung Temporary Writable Overlay.", fmt)
    })
}

pub fn unmount_image_or_archive(id: &str, overlay_action: &str) -> Value {
    let entry = {
        let _g = MOUNTED_IMAGES_MUTEX.lock();
        let mut items = load_mounted_images_raw();
        let Some(pos) = items.iter().position(|i| {
            i.id == id || i.mount_point.eq_ignore_ascii_case(id) || i.file_name.eq_ignore_ascii_case(id)
        }) else {
            return json!({ "success": false, "message": "Image tidak ditemukan atau sudah di-unmount." });
        };
        let removed = items.remove(pos);
        save_mounted_images(&items);
        removed
    };

    let forensic = load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    let effective_action = if forensic { "discard" } else { overlay_action };

    if let Some(pid) = entry.pid {
        if pid > 4 {
            let _ = hidden_command("taskkill.exe")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .output();
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    if entry.engine.contains("VirtDisk") {
        let target_img = entry
            .overlay_path
            .as_deref()
            .or(entry.dev_node.as_deref())
            .unwrap_or(&entry.file_path);
        if let Ok(quoted) = ps_single_quote(target_img) {
            let ps = format!("Dismount-DiskImage -ImagePath {} -ErrorAction SilentlyContinue", quoted);
            let _ = hidden_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                .output();
        }
    } else if entry.engine == "DISM Native" {
        let action_flag = if entry.mode == "rw" && effective_action.eq_ignore_ascii_case("commit") {
            "/Commit"
        } else {
            "/Discard"
        };
        let _ = hidden_command("dism.exe")
            .args(["/Unmount-Wim", &format!("/MountDir:{}", entry.mount_point), action_flag])
            .output();
        let _ = safe_remove_managed_dir(Path::new(&entry.mount_point));
    } else if entry.engine == "Arsenal Image Mounter" {
        if let Some(aim) = detect_image_engines().get("aim_cli").and_then(|v| v.as_str()) {
            let mut aim_args = vec!["--dismount".to_string()];
            if let Some(ref dn) = entry.dev_node {
                if let Some(unit) = dn.strip_prefix("unit:") {
                    aim_args = vec![format!("--dismount={}", unit)];
                } else {
                    aim_args.push(format!("--filename={}", dn));
                }
            }
            let _ = hidden_command(aim).args(&aim_args).output();
        }
    } else if entry.engine == "ImDisk" {
        if let Some(ref dev) = entry.dev_node {
            let _ = hidden_command("imdisk.exe").args(["-D", "-m", dev]).output();
        }
    } else if entry.engine.contains("extract") || entry.engine.contains("WinFsp") {
        let _ = safe_remove_managed_dir(Path::new(&entry.mount_point));
    }

    let mut overlay_note = String::new();
    if entry.overlay {
        if let Some(ref ov_path) = entry.overlay_path {
            if effective_action.eq_ignore_ascii_case("commit") && Path::new(ov_path).exists() {
                if entry.staging_dir.is_some() {
                    overlay_note = " Commit langsung hanya didukung untuk backing native VHD/VHDX; overlay staging di-DISCARD.".to_string();
                } else if let Some(qemu_img) = detect_image_engines().get("qemu_img").and_then(|v| v.as_str()) {
                    match hidden_command(qemu_img).args(["commit", ov_path]).output() {
                        Ok(o) if o.status.success() => {
                            overlay_note = " Perubahan overlay berhasil di-COMMIT ke file asli.".to_string();
                        }
                        Ok(o) => {
                            overlay_note = format!(" Gagal commit overlay: {}", String::from_utf8_lossy(&o.stderr).trim());
                        }
                        Err(e) => {
                            overlay_note = format!(" Gagal commit overlay: {}", e);
                        }
                    }
                }
            } else {
                overlay_note = if forensic && overlay_action.eq_ignore_ascii_case("commit") {
                    " Commit DITOLAK oleh Forensic Profile — perubahan overlay di-DISCARD.".to_string()
                } else {
                    " Semua perubahan overlay di-DISCARD (file asli 100% utuh).".to_string()
                };
            }
            let _ = fs::remove_file(ov_path);
        }
        if let Some(ref base_vhdx) = entry.staging_dir {
            let p = Path::new(base_vhdx);
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    } else if let Some(ref stage) = entry.staging_dir {
        let _ = safe_remove_managed_dir(Path::new(stage));
    }

    log("INFO", &format!("SUKSES unmount image/archive {} dari {}.{}", entry.file_name, entry.mount_point, overlay_note));
    json!({
        "success": true,
        "message": format!("{} berhasil di-unmount.{}", entry.file_name, overlay_note)
    })
}

pub fn inspect_image(file_path: &str) -> Value {
    let clean_owned = strip_verbatim_prefix(file_path.trim());
    let path_str = clean_owned.as_str();
    let path = Path::new(path_str);
    if path_str.is_empty() || !path.is_file() {
        return json!({ "success": false, "message": format!("File tidak ditemukan: {}", path_str) });
    }

    let magic = detect_image_magic(path);
    let size_mb = fs::metadata(path).map(|m| m.len() as f64 / (1024.0 * 1024.0)).unwrap_or(0.0);
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or(path_str);

    let mut details = vec![
        format!("File: {} ({}, {:.2} MB)", fname, magic.format.to_uppercase(), size_mb),
        format!("Magic Signature: {} [Source: {}]", magic.description, magic.source.to_uppercase()),
    ];

    let img_eng = detect_image_engines();
    if let Some(qemu_img) = img_eng.get("qemu_img").and_then(|v| v.as_str()) {
        if matches!(magic.format.as_str(), "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx" | "raw" | "img" | "dd") {
            if let Ok(o) = hidden_command(qemu_img).args(["info", path_str]).output() {
                if o.status.success() {
                    let info = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if !info.is_empty() {
                        details.push(format!("--- QEMU Image Info ---\n{}", info));
                    }
                }
            }
        }
    }

    if matches!(
        magic.format.as_str(),
        "zip" | "tar" | "tar.gz" | "tar.xz" | "tar.zst" | "tar.bz2" | "ova" | "ipsw"
    ) {
        if let Some(tar_bin) = img_eng.get("tar_binary").and_then(|v| v.as_str()) {
            if let Ok(o) = hidden_command(tar_bin).args(["-tf", path_str]).output() {
                if o.status.success() {
                    let txt = String::from_utf8_lossy(&o.stdout);
                    let lines: Vec<&str> = txt.lines().collect();
                    let mut preview = lines.iter().take(40).copied().collect::<Vec<_>>().join("\n");
                    if lines.len() > 40 {
                        preview.push_str(&format!("\n... ({} total entries)", lines.len()));
                    }
                    details.push(format!("--- Archive Contents ---\n{}", preview));
                }
            }
        }
    } else if matches!(magic.format.as_str(), "7z" | "rar" | "dmg") {
        if let Some(sz) = img_eng.get("sevenzip").and_then(|v| v.as_str()) {
            if let Ok(o) = hidden_command(sz).args(["l", path_str]).output() {
                if o.status.success() {
                    let txt = String::from_utf8_lossy(&o.stdout);
                    let preview = txt.lines().take(50).collect::<Vec<_>>().join("\n");
                    details.push(format!("--- 7-Zip Archive Info ---\n{}", preview));
                }
            }
        }
    }

    json!({
        "success": true,
        "format": magic.format,
        "report": details.join("\n\n")
    })
}

pub fn convert_image(file_path: &str, target_format: &str, output_path: Option<&str>) -> Value {
    let clean_owned = strip_verbatim_prefix(file_path.trim());
    let path_str = clean_owned.as_str();
    let fmt_out = target_format.trim().trim_start_matches('.').to_lowercase();
    if path_str.is_empty() || !Path::new(path_str).is_file() {
        return json!({ "success": false, "message": format!("File tidak ditemukan: {}", path_str) });
    }
    if !matches!(
        fmt_out.as_str(),
        "vhd" | "vhdx" | "qcow2" | "vmdk" | "vdi" | "raw" | "img" | "iso"
    ) {
        return json!({
            "success": false,
            "message": format!("Format target '.{}' tidak didukung untuk konversi.", fmt_out)
        });
    }

    let out_path = match output_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => {
            let cleaned = strip_verbatim_prefix(p);
            let pb = PathBuf::from(&cleaned);
            if is_protected_os_or_device_path(&cleaned, &pb) {
                return json!({
                    "success": false,
                    "message": format!("SECURITY BLOCK: Output path '{}' mengarah ke lokasi sistem terlindungi/raw device.", cleaned)
                });
            }
            pb
        }
        None => {
            let p = Path::new(path_str);
            let dir = p.parent().unwrap_or_else(|| Path::new("."));
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("converted");
            dir.join(format!("{}_converted.{}", stem, fmt_out))
        }
    };

    let fmt_in = detect_image_format(Path::new(path_str));
    if fmt_out == "iso" && fmt_in == "bin" {
        let cue = Path::new(path_str).with_extension("cue");
        if let Some(bchunk) = crate::engines::find_bin(&["bchunk.exe"], &[]) {
            if cue.exists() {
                let prefix = out_path.with_extension("");
                match hidden_command(&bchunk)
                    .args([path_str, &cue.to_string_lossy(), &prefix.to_string_lossy()])
                    .output()
                {
                    Ok(o) if o.status.success() => {
                        let iso01 = format!("{}01.iso", prefix.display());
                        return json!({
                            "success": true,
                            "output_path": iso01,
                            "message": format!("Berhasil convert .bin+.cue ke {}", iso01)
                        });
                    }
                    Ok(o) => {
                        return json!({
                            "success": false,
                            "message": String::from_utf8_lossy(&o.stderr).trim().to_string()
                        });
                    }
                    Err(e) => return json!({ "success": false, "message": e.to_string() }),
                }
            }
        }
        return json!({
            "success": false,
            "missing_driver": "bchunk.exe",
            "message": "Butuh bchunk.exe dan file .cue pasangan untuk convert .bin ke .iso."
        });
    }

    let Some(qemu_img) = detect_image_engines().get("qemu_img").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
        return json!({
            "success": false,
            "missing_driver": "qemu-img",
            "message": "Butuh qemu-img.exe (winget install SoftwareFreedomConservancy.QEMU) untuk konversi format disk image."
        });
    };

    let qemu_out = match fmt_out.as_str() {
        "vhd" => "vpc",
        "img" => "raw",
        other => other,
    };

    match hidden_command(&qemu_img)
        .args(["convert", "-O", qemu_out, path_str, &out_path.to_string_lossy()])
        .output()
    {
        Ok(o) if o.status.success() => {
            log("INFO", &format!("[CONVERT] {} -> {}", path_str, out_path.display()));
            json!({
                "success": true,
                "output_path": out_path.to_string_lossy(),
                "message": format!("Konversi sukses: {}", out_path.display())
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("Gagal convert via qemu-img: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

