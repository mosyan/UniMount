//! Encrypted Volume & Container Unlocker (Strict Non-WSL Windows Native)
//!
//! - Windows BitLocker: Native `manage-bde.exe` / WMI (Password & 48-digit Recovery Key)
//! - VeraCrypt (`.hc`/`.tc` & partitions): Native `VeraCrypt.exe`
//! - Linux LUKS / LUKS2: QEMU WHPX Micro-Linux Bridge (`whpx-linux-bridge.ps1`)

use crate::engines::{detect_engines, find_bin, project_root};
use crate::logging::log;
use crate::naming::pick_available_drive_letter;
use crate::win32_disk::{find_partition, invalidate_status_cache, set_partition_readonly_attr, used_drive_letters};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub fn unlock_encrypted_volume(
    target: &str,
    password: &str,
    recovery_key: &str,
    mode: &str,
    encryption_type: &str,
) -> Value {
    let target = target.trim();
    if target.is_empty() {
        return json!({ "success": false, "message": "Target partisi atau file container tidak valid." });
    }
    if password.is_empty() && recovery_key.is_empty() {
        return json!({ "success": false, "message": "Password atau Recovery Key wajib diisi." });
    }

    let is_file = Path::new(target).is_file();
    let part = if is_file { None } else { find_partition(target, true) };
    if !is_file && part.is_none() {
        return json!({ "success": false, "message": format!("Target '{}' tidak ditemukan.", target) });
    }

    let mut enc_type = encryption_type.trim().to_lowercase();
    if enc_type.is_empty() {
        enc_type = part
            .as_ref()
            .and_then(|p| p.encryption_type.clone())
            .unwrap_or_else(|| if is_file { "veracrypt".to_string() } else { "bitlocker".to_string() });
    }

    let used = used_drive_letters();
    let target_mp = part
        .as_ref()
        .filter(|p| !p.mount_point.is_empty())
        .map(|p| p.mount_point.clone())
        .unwrap_or_else(|| pick_available_drive_letter(&used, None));
    let drive_letter = target_mp.chars().next().unwrap_or('Z').to_ascii_uppercase();

    match enc_type.as_str() {
        // 1. Native Windows BitLocker (`manage-bde.exe`)
        "bitlocker" => {
            let Some(manage_bde) = find_bin(&["manage-bde.exe"], &[r"C:\Windows\System32"]) else {
                return json!({
                    "success": false,
                    "missing_driver": "manage-bde.exe",
                    "message": "manage-bde.exe tidak ditemukan pada sistem Windows ini."
                });
            };

            let volume_arg = if let Some(ref p) = part {
                if !p.mount_point.is_empty() {
                    p.mount_point.trim_end_matches('\\').to_string()
                } else if !p.volume_guid_path.is_empty() {
                    p.volume_guid_path.clone()
                } else {
                    format!("{}:", drive_letter)
                }
            } else {
                format!("{}:", drive_letter)
            };

            if mode != "rw" {
                if let Some(ref p) = part {
                    let _ = set_partition_readonly_attr(p, true);
                }
            }

            if !recovery_key.trim().is_empty() && !crate::security::validate_recovery_key(recovery_key) {
                return json!({
                    "success": false,
                    "message": "Format BitLocker Recovery Key tidak valid (harus 48 digit angka dengan tanda '-')."
                });
            }

            let output = if !recovery_key.trim().is_empty() {
                Command::new(&manage_bde)
                    .args(["-unlock", &volume_arg, "-RecoveryPassword", recovery_key.trim()])
                    .output()
            } else {
                // Pass password via stdin so it never leaks in process command line arguments!
                let mut child = match Command::new(&manage_bde)
                    .args(["-unlock", &volume_arg, "-Password"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => return json!({ "success": false, "message": e.to_string() }),
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = writeln!(stdin, "{}", password);
                }
                child.wait_with_output()
            };

            match output {
                Ok(o) if o.status.success() => {
                    invalidate_status_cache();
                    log("INFO", &format!("SUKSES unlock Native BitLocker {} di {}", volume_arg, target_mp));
                    json!({
                        "success": true,
                        "mount_point": target_mp,
                        "message": format!("BitLocker berhasil dibuka secara native ({}) di {}", mode.to_uppercase(), target_mp)
                    })
                }
                Ok(o) => {
                    let msg = format!(
                        "{} {}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                    .trim()
                    .to_string();
                    json!({
                        "success": false,
                        "message": format!("Gagal membuka BitLocker (periksa password/recovery key): {}", msg)
                    })
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }

        // 2. Native Windows VeraCrypt (`VeraCrypt.exe`)
        "veracrypt" => {
            let Some(vc_bin) = find_bin(&["VeraCrypt.exe"], &[r"C:\Program Files\VeraCrypt"]) else {
                return json!({
                    "success": false,
                    "missing_driver": "VeraCrypt",
                    "message": "Untuk membuka container VeraCrypt (.hc/.tc), pasang VeraCrypt (winget install IDRIX.VeraCrypt)."
                });
            };

            let src = if is_file {
                target.to_string()
            } else if let Some(ref p) = part {
                format!(r"\Device\Harddisk{}\Partition{}", p.disk_number, p.partition_number)
            } else {
                target.to_string()
            };

            let mut args = vec![
                "/q".to_string(),
                "/s".to_string(),
                "/v".to_string(),
                src.clone(),
                "/l".to_string(),
                drive_letter.to_string(),
                "/p".to_string(),
                password.to_string(),
            ];
            if mode != "rw" {
                args.push("/m".to_string());
                args.push("ro".to_string());
            }

            match Command::new(&vc_bin).args(&args).output() {
                Ok(o) if o.status.success() => {
                    invalidate_status_cache();
                    log("INFO", &format!("SUKSES unlock & mount VeraCrypt {} di {}", src, target_mp));
                    json!({
                        "success": true,
                        "mount_point": target_mp,
                        "message": format!("VeraCrypt berhasil dibuka ({}) di {}", mode.to_uppercase(), target_mp)
                    })
                }
                Ok(o) => json!({
                    "success": false,
                    "message": format!("VeraCrypt gagal membuka container (periksa password): {}", String::from_utf8_lossy(&o.stderr).trim())
                }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }

        // 3. Linux LUKS / LUKS2 via Strict Non-WSL QEMU WHPX Micro-Linux Bridge
        "luks" | "luks2" => {
            let engines = detect_engines(false);
            let qemu = engines.pointer("/hvf_bridge_engine/qemu_binary").and_then(|v| v.as_str());
            let bridge = project_root().join("scripts").join("whpx-linux-bridge.ps1");

            if qemu.is_some() && bridge.exists() {
                let dev_or_file = part
                    .as_ref()
                    .map(|p| p.device_node.clone())
                    .unwrap_or_else(|| target.to_string());
                let part_num = part.as_ref().map(|p| p.partition_number).unwrap_or(0);

                match Command::new("powershell.exe")
                    .env("UNIMOUNT_CRYPTO_PASS", password)
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        &bridge.to_string_lossy(),
                        "-Action",
                        "unlock",
                        "-Device",
                        &dev_or_file,
                        "-Partition",
                        &part_num.to_string(),
                        "-MountPoint",
                        &target_mp,
                        "-Format",
                        &enc_type,
                        "-Mode",
                        mode,
                    ])
                    .output()
                {
                    Ok(o) if o.status.success() => {
                        invalidate_status_cache();
                        return json!({
                            "success": true,
                            "mount_point": target_mp,
                            "message": format!("{} berhasil dibuka via QEMU WHPX Bridge di {}", enc_type.to_uppercase(), target_mp)
                        });
                    }
                    Ok(o) => {
                        return json!({
                            "success": false,
                            "message": format!("WHPX Bridge unlock gagal: {}", String::from_utf8_lossy(&o.stderr).trim())
                        });
                    }
                    Err(e) => return json!({ "success": false, "message": e.to_string() }),
                }
            }

            json!({
                "success": false,
                "missing_driver": "QEMU WHPX Bridge",
                "message": "Linux LUKS/LUKS2 (Strict Non-WSL) membutuhkan QEMU WHPX Micro-Linux Bridge (winget install SoftwareFreedomConservancy.QEMU + aktifkan Windows Hypervisor Platform)."
            })
        }

        // 4. Apple FileVault (Encrypted APFS) via WinFsp apfs-fuse or QEMU WHPX Bridge
        "filevault" | "apfs" | "apfs_encrypted" => {
            let engines = detect_engines(false);
            let apfs_fuse = engines
                .pointer("/apfs_engine/apfs_fuse_binary")
                .and_then(|v| v.as_str());
            let winfsp = engines
                .pointer("/winfsp/installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if let (Some(bin), true) = (apfs_fuse, winfsp) {
                let dev_arg = part
                    .as_ref()
                    .map(|p| format!(r"\\.\Harddisk{}Partition{}", p.disk_number, p.partition_number))
                    .unwrap_or_else(|| target.to_string());
                let secret = if !recovery_key.trim().is_empty() {
                    recovery_key.trim()
                } else {
                    password
                };
                let mut child = match Command::new(bin)
                    .args([&dev_arg, &format!("{}:", drive_letter)])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => return json!({ "success": false, "message": e.to_string() }),
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = writeln!(stdin, "{}", secret);
                }
                std::thread::sleep(std::time::Duration::from_millis(800));
                invalidate_status_cache();
                return json!({
                    "success": true,
                    "mount_point": target_mp,
                    "message": format!("Apple FileVault (APFS) dibuka via WinFsp apfs-fuse (RO) di {}", target_mp)
                });
            }

            json!({
                "success": false,
                "missing_driver": "WinFsp + apfs-fuse / Paragon APFS",
                "message": "Untuk membuka volume Apple FileVault (APFS terenkripsi) di Windows, pasang WinFsp + apfs-fuse.exe atau Paragon APFS for Windows."
            })
        }

        _ => json!({
            "success": false,
            "message": format!("Tipe enkripsi '{}' belum didukung.", enc_type)
        }),
    }
}

