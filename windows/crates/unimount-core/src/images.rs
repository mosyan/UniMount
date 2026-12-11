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

/// Microsoft VHD Fixed-Disk CHS geometry calculation (per VHD Image Format Spec v1.0).
fn compute_vhd_chs(total_sectors: u64) -> (u16, u8, u8) {
    let sectors = total_sectors.min(65535 * 16 * 255);
    let (sectors_per_track, heads, cylinder_times_heads) = if sectors >= 65535 * 16 * 63 {
        (255u32, 16u32, sectors / 255)
    } else {
        let mut spt = 17u32;
        let mut cth = sectors / (spt as u64);
        let mut h = (cth + 1023) / 1024;
        if h < 4 {
            h = 4;
        }
        if cth >= (h * 1024) || h > 16 {
            spt = 31;
            h = 16;
            cth = sectors / (spt as u64);
        }
        if cth >= (h * 1024) {
            spt = 63;
            h = 16;
            cth = sectors / (spt as u64);
        }
        (spt, h as u32, cth)
    };
    let cylinders = (cylinder_times_heads / (heads as u64)).min(65535) as u16;
    (cylinders, heads as u8, sectors_per_track as u8)
}

fn build_vhd_fixed_footer(disk_size_bytes: u64) -> [u8; 512] {
    let mut f = [0u8; 512];
    f[0..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&2u32.to_be_bytes()); // Features: Reserved
    f[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // Format Version 1.0
    f[16..24].copy_from_slice(&u64::MAX.to_be_bytes()); // Data Offset (-1 = Fixed)

    // Seconds since 2000-01-01T00:00:00Z (946684800 Unix epoch)
    let vhd_ts = (Utc::now().timestamp() - 946_684_800).max(0) as u32;
    f[24..28].copy_from_slice(&vhd_ts.to_be_bytes());
    f[28..32].copy_from_slice(b"unim");
    f[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    f[36..40].copy_from_slice(b"Wi2k");
    f[40..48].copy_from_slice(&disk_size_bytes.to_be_bytes());
    f[48..56].copy_from_slice(&disk_size_bytes.to_be_bytes());

    let (cyl, heads, spt) = compute_vhd_chs(disk_size_bytes / 512);
    f[56..58].copy_from_slice(&cyl.to_be_bytes());
    f[58] = heads;
    f[59] = spt;
    f[60..64].copy_from_slice(&2u32.to_be_bytes()); // Disk Type = 2 (Fixed)

    let mut uuid = [0u8; 16];
    crate::security::csprng_fill(&mut uuid);
    f[68..84].copy_from_slice(&uuid);

    let sum: u32 = f.iter().map(|&b| b as u32).sum();
    f[64..68].copy_from_slice(&(!sum).to_be_bytes());
    f
}

/// Detect whether raw `.img` has a partition table (`EFI PART` or MBR `0x55AA` with non-zero entries)
/// or is a bare superfloppy filesystem requiring a 1 MiB synthetic MBR header so VirtDisk assigns a drive letter.
fn superfloppy_mbr_type(head: &[u8]) -> Option<u8> {
    if head.len() >= 0x208 && &head[0x200..0x208] == b"EFI PART" {
        return None;
    }
    let has_mbr_entries = head.len() >= 512
        && head[0x1FE] == 0x55
        && head[0x1FF] == 0xAA
        && [0x1BEusize, 0x1CE, 0x1DE, 0x1EE]
            .iter()
            .any(|&off| head[off + 4] != 0);
    if has_mbr_entries {
        return None;
    }
    if head.len() >= 64 && (&head[3..11] == b"NTFS    " || &head[3..11] == b"EXFAT   ") {
        return Some(0x07);
    }
    if head.len() >= 90
        && (&head[82..90] == b"FAT32   "
            || &head[54..62] == b"FAT16   "
            || &head[54..62] == b"FAT12   ")
    {
        return Some(0x0C);
    }
    if head.len() >= 0x43A && head[0x438] == 0x53 && head[0x439] == 0xEF {
        return Some(0x83);
    }
    None
}

fn free_disk_bytes_for_dir(dir: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let p_w: Vec<u16> = OsStr::new(dir).encode_wide().chain(std::iter::once(0)).collect();
        let mut avail: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                p_w.as_ptr(),
                &mut avail as *mut u64,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Some(avail);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
    }
    None
}

/// Pure-Rust streaming Fixed-VHD wrapper for `.img` / `.raw` / `.dd` so Windows Native VirtDisk
/// (`Mount-DiskImage`) mounts raw disk images with ZERO external kernel drivers required.
pub(crate) fn wrap_raw_image_to_vhd(raw_path: &Path, vhd_path: &Path) -> Result<u64, String> {
    use std::io::{Read, Write};

    let meta = fs::metadata(raw_path).map_err(|e| e.to_string())?;
    let raw_size = meta.len();
    if raw_size < 512 {
        return Err("File image terlalu kecil (< 512 byte) untuk dimount sebagai disk.".to_string());
    }
    let aligned_raw = ((raw_size + 511) / 512) * 512;

    if let Some(parent) = vhd_path.parent() {
        let _ = fs::create_dir_all(parent);
        if let Some(avail) = free_disk_bytes_for_dir(parent) {
            let needed = aligned_raw + 64 * 1024 * 1024;
            if avail < needed {
                return Err(format!(
                    "Ruang disk kosong tidak cukup di staging ({:.1} MB tersedia, butuh {:.1} MB).",
                    avail as f64 / (1024.0 * 1024.0),
                    needed as f64 / (1024.0 * 1024.0)
                ));
            }
        }
    }

    let mut src = fs::File::open(raw_path).map_err(|e| e.to_string())?;
    let mut head = [0u8; 2048];
    let head_read = src.read(&mut head).map_err(|e| e.to_string())?;

    let prepend_mbr_type = superfloppy_mbr_type(&head[..head_read]);
    let prefix_bytes: u64 = if prepend_mbr_type.is_some() { 1024 * 1024 } else { 0 };
    let total_disk_bytes = prefix_bytes + aligned_raw;

    let mut dst = fs::File::create(vhd_path).map_err(|e| e.to_string())?;

    if let Some(part_type) = prepend_mbr_type {
        let mut mbr_pad = vec![0u8; 1024 * 1024];
        mbr_pad[0x1FE] = 0x55;
        mbr_pad[0x1FF] = 0xAA;
        let sectors = (aligned_raw / 512).min(u32::MAX as u64) as u32;
        let e = 0x1BEusize;
        mbr_pad[e + 4] = part_type;
        mbr_pad[e + 8..e + 12].copy_from_slice(&2048u32.to_le_bytes());
        mbr_pad[e + 12..e + 16].copy_from_slice(&sectors.to_le_bytes());
        dst.write_all(&mbr_pad).map_err(|e| e.to_string())?;
    }

    if head_read > 0 {
        dst.write_all(&head[..head_read]).map_err(|e| e.to_string())?;
    }

    let mut buf = vec![0u8; 1024 * 1024];
    let mut written = head_read as u64;
    loop {
        let n = src.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        written += n as u64;
    }

    if written < aligned_raw {
        let rem = (aligned_raw - written) as usize;
        let zeros = vec![0u8; rem];
        dst.write_all(&zeros).map_err(|e| e.to_string())?;
    }

    let footer = build_vhd_fixed_footer(total_disk_bytes);
    dst.write_all(&footer).map_err(|e| e.to_string())?;
    dst.sync_all().map_err(|e| e.to_string())?;
    Ok(total_disk_bytes)
}

fn try_mount_via_virtdisk(image_path: &str, access: &str, auto_assign_letter: bool) -> Result<Option<String>, String> {
    let quoted_path = ps_single_quote(image_path)?;
    let assign_snippet = if auto_assign_letter {
        r#"
$dl = ($vols | Where-Object { $_.DriveLetter } | Select-Object -First 1 -ExpandProperty DriveLetter)
if (-not $dl) {
  $disk = $img | Get-Disk -ErrorAction SilentlyContinue
  if ($disk) {
    $p = Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue | Where-Object { $_.Type -in @('Basic','IFS','FAT32','FAT16') } | Select-Object -First 1
    if ($p -and -not $p.DriveLetter) {
      $used = (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue).Name
      $cand = ([char[]]('E'..'Z') + [char[]]'D') | Where-Object { $used -notcontains [string]$_ } | Select-Object -First 1
      if ($cand) {
        try { Set-Partition -DiskNumber $disk.Number -PartitionNumber $p.PartitionNumber -NewDriveLetter $cand -ErrorAction Stop } catch {}
        Start-Sleep -Milliseconds 300
        $dl = $cand
      }
    }
  }
}
"#
    } else {
        r#"$dl = ($vols | Where-Object { $_.DriveLetter } | Select-Object -First 1 -ExpandProperty DriveLetter)"#
    };

    let ps = format!(
        "$img = Mount-DiskImage -ImagePath {} -Access {} -PassThru -ErrorAction Stop; \
         Start-Sleep -Milliseconds 450; \
         $vols = @($img | Get-Volume -ErrorAction SilentlyContinue); \
         {} \
         if ($dl) {{ \"$($dl):\\\" }} else {{ '' }}",
        quoted_path, access, assign_snippet
    );

    let out = hidden_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
        .map_err(|e| e.to_string())?;

    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mp = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if mp.is_empty() {
        let _ = hidden_command("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("Dismount-DiskImage -ImagePath {} -ErrorAction SilentlyContinue", quoted_path),
            ])
            .output();
        Ok(None)
    } else {
        Ok(Some(mp))
    }
}

pub fn mount_image_or_archive(file_path: &str, mode_req: &str) -> Value {
    mount_image_internal(file_path, mode_req, true, false)
}

fn mount_image_internal(
    file_path: &str,
    mode_req: &str,
    record_recent: bool,
    allow_isolated_overlay_rw: bool,
) -> Value {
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
    let mode = if (forensic && !allow_isolated_overlay_rw) || mode_req != "rw" {
        "ro"
    } else {
        "rw"
    };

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
        // Windows Mount-DiskImage requires matching extension (.iso/.vhd/.vhdx); e.g. ISO9660 stored as .img needs a .iso alias
        let expected_ext = format!(".{}", fmt);
        let mut temp_stage: Option<PathBuf> = None;
        let mount_target_path = if !path_str.to_lowercase().ends_with(&expected_ext) {
            let stage = staging_root().join(&id);
            let _ = fs::create_dir_all(&stage);
            let alias = stage.join(format!("{}{}", base_name, expected_ext));
            let aliased = fs::hard_link(path, &alias).is_ok() || fs::copy(path, &alias).is_ok();
            if aliased {
                temp_stage = Some(stage);
                alias.to_string_lossy().to_string()
            } else {
                let _ = safe_remove_managed_dir(&stage);
                path_str.to_string()
            }
        } else {
            path_str.to_string()
        };

        match try_mount_via_virtdisk(&mount_target_path, access, fmt != "iso") {
            Ok(Some(mp)) => {
                let entry = MountedImage {
                    id,
                    file_path: path_str.to_string(),
                    file_name: file_name.clone(),
                    format: fmt.to_uppercase(),
                    engine: "Windows VirtDisk (Native)".to_string(),
                    mount_point: mp.clone(),
                    dev_node: Some(mount_target_path),
                    staging_dir: temp_stage.map(|p| p.to_string_lossy().to_string()),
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
            Ok(None) => {
                if let Some(ref st) = temp_stage {
                    let _ = safe_remove_managed_dir(st);
                }
                return json!({
                    "success": false,
                    "message": format!("VirtDisk berhasil melampirkan {} namun tidak ada partisi Windows/drive letter yang dapat ditetapkan.", file_name)
                });
            }
            Err(e) => {
                if let Some(ref st) = temp_stage {
                    let _ = safe_remove_managed_dir(st);
                }
                return json!({
                    "success": false,
                    "message": format!("Gagal Mount-DiskImage: {}", e)
                });
            }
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

        // Zero-External-Driver Windows Native Fallback for `.img` / `.raw` / `.dd`:
        // 2a. `qemu-img` sparse Dynamic VHDX -> Windows VirtDisk (if QEMU installed)
        // 2b. Pure-Rust Fixed VHD Footer Wrapper -> Windows Native VirtDisk (requires ZERO external drivers!)
        // 2c. `7z.exe` R/O extraction browse fallback for EXT/FAT/NTFS/SquashFS `.img` when unpartitioned or non-elevated
        let mut virtdisk_err = String::new();
        if matches!(fmt.as_str(), "img" | "raw" | "dd") {
            let stage = staging_root().join(&id);
            let _ = fs::create_dir_all(&stage);

            let (staged_disk_path, engine_tag) = if let Some(qemu_img) = img_eng.get("qemu_img").and_then(|v| v.as_str()) {
                let vhdx_out = stage.join(format!("{}.vhdx", base_name));
                let conv = hidden_command(qemu_img)
                    .args(["convert", "-f", "raw", "-O", "vhdx", path_str, &vhdx_out.to_string_lossy()])
                    .output();
                if matches!(conv, Ok(ref o) if o.status.success()) {
                    (Some(vhdx_out), "qemu-img + Windows VirtDisk")
                } else {
                    (None, "")
                }
            } else {
                (None, "")
            };

            let (final_disk_path, final_engine) = match staged_disk_path {
                Some(p) => (Some(p), engine_tag),
                None => {
                    let vhd_out = stage.join(format!("{}.vhd", base_name));
                    match wrap_raw_image_to_vhd(path, &vhd_out) {
                        Ok(_) => (Some(vhd_out), "Windows Native VirtDisk (VHD Wrapper)"),
                        Err(e) => {
                            virtdisk_err = e;
                            (None, "")
                        }
                    }
                }
            };

            if let Some(ref disk_img) = final_disk_path {
                let disk_img_str = disk_img.to_string_lossy().to_string();
                match try_mount_via_virtdisk(&disk_img_str, "ReadOnly", true) {
                    Ok(Some(mp)) => {
                        let entry = MountedImage {
                            id,
                            file_path: path_str.to_string(),
                            file_name: file_name.clone(),
                            format: fmt.to_uppercase(),
                            engine: final_engine.to_string(),
                            mount_point: mp.clone(),
                            dev_node: Some(disk_img_str),
                            staging_dir: Some(stage.to_string_lossy().to_string()),
                            mode: "ro".to_string(),
                            overlay: false,
                            overlay_path: None,
                            mounted_at: Utc::now().to_rfc3339(),
                            pid: None,
                        };
                        push_mounted_image(entry.clone());
                        log("INFO", &format!("SUKSES mount {} ({}) via {} di {}", file_name, fmt.to_uppercase(), final_engine, mp));
                        return json!({
                            "success": true,
                            "mount_point": mp,
                            "entry": entry,
                            "message": format!("Berhasil mount {} via {} di {} (Read-Only aman)", file_name, final_engine, mp)
                        });
                    }
                    Ok(None) => {
                        virtdisk_err = "Image .img/.raw terpasang namun tidak memiliki partisi Windows (NTFS/FAT/exFAT) yang dikenali langsung.".to_string();
                    }
                    Err(e) => {
                        virtdisk_err = e;
                    }
                }
            }
            let _ = safe_remove_managed_dir(&stage);

            // Tier 5: 7-Zip R/O browse fallback (supports MBR, GPT, EXT4, FAT, NTFS, SquashFS .img without Admin!)
            if let Some(sz) = img_eng.get("sevenzip").and_then(|v| v.as_str()) {
                let mp = mounts_root().join(format!("IMG_{}_{}", base_name, random_suffix()));
                let _ = fs::create_dir_all(&mp);
                let out_flag = format!("-o{}", mp.to_string_lossy());
                if let Ok(o) = hidden_command(sz).args(["x", path_str, &out_flag, "-y"]).output() {
                    if o.status.success() {
                        let entry = MountedImage {
                            id,
                            file_path: path_str.to_string(),
                            file_name: file_name.clone(),
                            format: fmt.to_uppercase(),
                            engine: "7-Zip (.img extract)".to_string(),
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
                        log("INFO", &format!("SUKSES buka {} via 7-Zip extract di {}", file_name, mp.display()));
                        return json!({
                            "success": true,
                            "mount_point": mp.to_string_lossy(),
                            "entry": entry,
                            "message": format!("Berhasil membuka {} di {} (7-Zip R/O)", file_name, mp.display())
                        });
                    }
                }
                let _ = safe_remove_managed_dir(&mp);
            }
        }

        let detail = if virtdisk_err.is_empty() {
            format!("Format {} membutuhkan Arsenal Image Mounter (aim_cli.exe), ImDisk, atau jalankan via UniMountService (Administrator) agar VirtDisk VHD wrapper aktif.", fmt.to_uppercase())
        } else {
            format!("Gagal mount {} via Native VirtDisk ({}). Untuk dukungan raw penuh/multi-partition Linux .img, pastikan UniMountService berjalan (Admin) atau pasang 7-Zip / Arsenal Image Mounter.", fmt.to_uppercase(), virtdisk_err)
        };
        return json!({
            "success": false,
            "missing_driver": "Arsenal Image Mounter / ImDisk",
            "message": detail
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
                let mut res = mount_image_internal(&vhdx_out.to_string_lossy(), "ro", false, false);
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
                // Mount isolated differencing VHDX RW even under Forensic profile (backing evidence file remains strictly 0-bit untouched; Commit is still blocked in Forensic mode).
                let mut res = mount_image_internal(&diff_vhdx.to_string_lossy(), "rw", false, true);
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

    // Always flush Windows kernel cache buffers cleanly before dismounting virtual disks
    crate::mount::flush_and_dismount_volume(&entry.mount_point, "", false);

    let forensic = load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    let effective_action = if forensic { "discard" } else { overlay_action };

    if let Some(pid) = entry.pid {
        if pid > 4 {
            let _ = hidden_command("taskkill.exe")
                .args(["/PID", &pid.to_string(), "/T"])
                .output();
            std::thread::sleep(std::time::Duration::from_millis(250));
            if is_process_running_pid(pid) {
                let _ = hidden_command("taskkill.exe")
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .output();
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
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
            for _ in 0..4 {
                if fs::remove_file(ov_path).is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(120));
            }
        }
        if let Some(ref base_vhdx) = entry.staging_dir {
            let p = Path::new(base_vhdx);
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    } else if let Some(ref stage) = entry.staging_dir {
        let stage_p = Path::new(stage);
        for _ in 0..5 {
            if safe_remove_managed_dir(stage_p).is_ok() || !stage_p.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }

    log("INFO", &format!("SUKSES unmount image/archive {} dari {}.{}", entry.file_name, entry.mount_point, overlay_note));
    json!({
        "success": true,
        "message": format!("{} berhasil di-unmount.{}", entry.file_name, overlay_note)
    })
}

/// Safely flush and unmount ALL active mounted images & overlays (called on shutdown / reboot guard).
pub fn unmount_all_mounted_images(shutdown_mode: bool) -> Vec<Value> {
    let active = load_mounted_images();
    let mut results = Vec::new();
    let action = if shutdown_mode { "discard" } else { "discard" };
    for img in active {
        let res = unmount_image_or_archive(&img.id, action);
        results.push(json!({
            "id": img.id,
            "file_name": img.file_name,
            "mount_point": img.mount_point,
            "result": res
        }));
    }
    results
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_vhd_fixed_footer_checksum_and_raw_wrapper() {
        let footer = build_vhd_fixed_footer(16 * 1024 * 1024);
        assert_eq!(&footer[0..8], b"conectix");
        assert_eq!(u32::from_be_bytes([footer[60], footer[61], footer[62], footer[63]]), 2);
        // Verify ones-complement checksum: sum of all 512 bytes (including stored checksum) mod 2^32 == 0xFFFFFFFF?
        // Actually stored checksum = !sum_without_checksum; verify recomputing with zeroed checksum field matches!
        let mut zeroed = footer;
        let stored = u32::from_be_bytes([footer[64], footer[65], footer[66], footer[67]]);
        zeroed[64..68].copy_from_slice(&[0u8; 4]);
        let recomputed: u32 = !zeroed.iter().map(|&b| b as u32).sum::<u32>();
        assert_eq!(stored, recomputed);

        // Wrap a bare superfloppy FAT32 `.img` -> prepends 1 MiB synthetic MBR + 512B footer
        let dir = tempdir().unwrap();
        let raw_p = dir.path().join("usb_fat32.img");
        let vhd_p = dir.path().join("usb_fat32.vhd");
        let mut fat = vec![0u8; 4096];
        fat[82..90].copy_from_slice(b"FAT32   ");
        fs::write(&raw_p, &fat).unwrap();

        let total_disk = wrap_raw_image_to_vhd(&raw_p, &vhd_p).unwrap();
        assert_eq!(total_disk, 1024 * 1024 + 4096);
        let out = fs::read(&vhd_p).unwrap();
        assert_eq!(out.len(), 1024 * 1024 + 4096 + 512);
        assert_eq!(&out[0x1FE..0x200], &[0x55, 0xAA]);
        assert_eq!(out[0x1BE + 4], 0x0C); // FAT32 LBA synthetic MBR entry
        assert_eq!(&out[1024 * 1024 + 82..1024 * 1024 + 90], b"FAT32   ");
        assert_eq!(&out[1024 * 1024 + 4096..1024 * 1024 + 4104], b"conectix");
    }
}

