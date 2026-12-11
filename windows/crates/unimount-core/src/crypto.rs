//! Encrypted Volume & Container Unlocker (Strict Non-WSL Windows Native)
//!
//! - Windows BitLocker: Native `manage-bde.exe` / WMI (Password & 48-digit Recovery Key)
//! - VeraCrypt (`.hc`/`.tc` & partitions): Native `VeraCrypt.exe`
//! - Linux LUKS / LUKS2: QEMU WHPX Micro-Linux Bridge (`whpx-linux-bridge.ps1`)

use crate::config::load_config;
use crate::engines::{detect_engines, find_bin, project_root, system32_dir};
use crate::logging::log;
use crate::mount::register_winfsp_mount;
use crate::naming::pick_available_drive_letter;
use crate::security::{hidden_command, ps_single_quote, validate_recovery_key, zeroize_string};
use crate::win32_disk::{
    find_partition, invalidate_status_cache, set_partition_readonly_attr, used_drive_letters,
};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;

pub fn unlock_encrypted_volume(
    target: &str,
    password: &str,
    recovery_key: &str,
    mode: &str,
    encryption_type: &str,
) -> Value {
    let target = target.trim();
    let mut pw_buf = password.to_string();
    let mut rk_buf = recovery_key.trim().to_string();

    if target.is_empty() {
        zeroize_string(&mut pw_buf);
        zeroize_string(&mut rk_buf);
        return json!({ "success": false, "message": "Target partisi atau file container tidak valid." });
    }
    if pw_buf.is_empty() && rk_buf.is_empty() {
        return json!({ "success": false, "message": "Password atau Recovery Key wajib diisi." });
    }

    let is_file = Path::new(target).is_file();
    let part = if is_file { None } else { find_partition(target, true) };
    if !is_file && part.is_none() {
        zeroize_string(&mut pw_buf);
        zeroize_string(&mut rk_buf);
        return json!({ "success": false, "message": format!("Target '{}' tidak ditemukan.", target) });
    }

    let forensic_profile = load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    let write_blocked = forensic_profile || part.as_ref().map(|p| p.rule.write_blocker).unwrap_or(false);
    let effective_mode = if write_blocked {
        "ro"
    } else if mode.eq_ignore_ascii_case("rw") {
        "rw"
    } else {
        "ro"
    };

    if effective_mode != "rw" {
        if let Some(ref p) = part {
            if let Err(e) = set_partition_readonly_attr(p, true) {
                if write_blocked {
                    zeroize_string(&mut pw_buf);
                    zeroize_string(&mut rk_buf);
                    return json!({
                        "success": false,
                        "write_blocked": true,
                        "message": format!("DITOLAK (Forensic/Write-Blocker): Gagal mengunci atribut Read-Only kernel sebelum unlock ({}).", e)
                    });
                }
            }
        }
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
    let Some(drive_letter) = crate::security::extract_drive_root_letter(&target_mp) else {
        zeroize_string(&mut pw_buf);
        zeroize_string(&mut rk_buf);
        return json!({
            "success": false,
            "message": "Tidak ada huruf drive kosong yang tersedia di Windows untuk unlock volume."
        });
    };

    let res = match enc_type.as_str() {
        // 1. Native Windows BitLocker (`manage-bde.exe` + CIM without CLI secret leak)
        "bitlocker" => {
            let sys32 = system32_dir();
            let Some(manage_bde) = find_bin(&["manage-bde.exe"], &[&sys32.to_string_lossy()]) else {
                zeroize_string(&mut pw_buf);
                zeroize_string(&mut rk_buf);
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

            if !rk_buf.is_empty() && !validate_recovery_key(&rk_buf) {
                zeroize_string(&mut pw_buf);
                zeroize_string(&mut rk_buf);
                return json!({
                    "success": false,
                    "message": "Format BitLocker Recovery Key tidak valid (harus 48 digit angka dengan tanda '-')."
                });
            }

            if !rk_buf.is_empty() {
                // Unlock via WMI/CIM using environment variable so Recovery Key NEVER appears in process argv!
                let dev_id_q = ps_single_quote(&format!("{}:", drive_letter)).unwrap_or_else(|_| "''".to_string());
                let ps_unlock = format!(
                    "$v = Get-CimInstance -Namespace root\\cimv2\\Security\\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter (\"DriveLetter='\" + {} + \"'\") -ErrorAction SilentlyContinue; \
                     if ($v) {{ $r = Invoke-CimMethod -InputObject $v -MethodName UnlockWithNumericalPassword -Arguments @{{ NumericalPassword = $env:UNIMOUNT_RK }}; if ($r.ReturnValue -eq 0) {{ exit 0 }} else {{ Write-Error (\"CIM code \" + $r.ReturnValue); exit 1 }} }} else {{ exit 2 }}",
                    dev_id_q
                );
                let cim_out = hidden_command("powershell.exe")
                    .env("UNIMOUNT_RK", &rk_buf)
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps_unlock])
                    .output();

                let output = match cim_out {
                    Ok(o) if o.status.success() => Ok(o),
                    Ok(o) if o.status.code() == Some(1) => Ok(o),
                    _ => {
                        // Fallback if DriveLetter not assigned yet (volume GUID path)
                        hidden_command(&manage_bde)
                            .args(["-unlock", &volume_arg, "-RecoveryPassword", &rk_buf])
                            .output()
                    }
                };
                match output {
                    Ok(o) if o.status.success() => {
                        invalidate_status_cache();
                        log("INFO", &format!("SUKSES unlock Native BitLocker {} di {}", volume_arg, target_mp));
                        json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": effective_mode,
                            "message": format!("BitLocker berhasil dibuka secara native ({}) di {}", effective_mode.to_uppercase(), target_mp)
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
                            "message": format!("Gagal membuka BitLocker (periksa recovery key): {}", msg)
                        })
                    }
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                }
            } else {
                // Pass password via stdin so it never leaks in process command line arguments!
                let mut child = match hidden_command(&manage_bde)
                    .args(["-unlock", &volume_arg, "-Password"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        zeroize_string(&mut pw_buf);
                        zeroize_string(&mut rk_buf);
                        return json!({ "success": false, "message": e.to_string() });
                    }
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = writeln!(stdin, "{}", pw_buf);
                }
                match child.wait_with_output() {
                    Ok(o) if o.status.success() => {
                        invalidate_status_cache();
                        log("INFO", &format!("SUKSES unlock Native BitLocker {} di {}", volume_arg, target_mp));
                        json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": effective_mode,
                            "message": format!("BitLocker berhasil dibuka secara native ({}) di {}", effective_mode.to_uppercase(), target_mp)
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
                            "message": format!("Gagal membuka BitLocker (periksa password): {}", msg)
                        })
                    }
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                }
            }
        }

        // 2. Native Windows VeraCrypt (`VeraCrypt.exe`)
        "veracrypt" => {
            let pf_vc = crate::engines::program_files_dir().join("VeraCrypt");
            let pf86_vc = crate::engines::program_files_x86_dir().join("VeraCrypt");
            let Some(vc_bin) = find_bin(
                &["VeraCrypt.exe"],
                &[&pf_vc.to_string_lossy(), &pf86_vc.to_string_lossy()],
            ) else {
                zeroize_string(&mut pw_buf);
                zeroize_string(&mut rk_buf);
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
                pw_buf.clone(),
            ];
            if effective_mode != "rw" {
                args.push("/m".to_string());
                args.push("ro".to_string());
            }

            let out = hidden_command(&vc_bin).args(&args).output();
            for a in &mut args {
                zeroize_string(a);
            }
            match out {
                Ok(o) if o.status.success() => {
                    invalidate_status_cache();
                    log("INFO", &format!("SUKSES unlock & mount VeraCrypt {} di {}", src, target_mp));
                    json!({
                        "success": true,
                        "mount_point": target_mp,
                        "mode": effective_mode,
                        "message": format!("VeraCrypt berhasil dibuka ({}) di {}", effective_mode.to_uppercase(), target_mp)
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

                match hidden_command("powershell.exe")
                    .env("UNIMOUNT_CRYPTO_PASS", &pw_buf)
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
                        effective_mode,
                    ])
                    .output()
                {
                    Ok(o) if o.status.success() => {
                        invalidate_status_cache();
                        json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": effective_mode,
                            "message": format!("{} berhasil dibuka via QEMU WHPX Bridge di {}", enc_type.to_uppercase(), target_mp)
                        })
                    }
                    Ok(o) => json!({
                        "success": false,
                        "message": format!("WHPX Bridge unlock gagal: {}", String::from_utf8_lossy(&o.stderr).trim())
                    }),
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                }
            } else {
                json!({
                    "success": false,
                    "missing_driver": "QEMU WHPX Bridge",
                    "message": "Linux LUKS/LUKS2 (Strict Non-WSL) membutuhkan QEMU WHPX Micro-Linux Bridge (winget install SoftwareFreedomConservancy.QEMU + aktifkan Windows Hypervisor Platform)."
                })
            }
        }

        // 4. Apple FileVault (Encrypted APFS) via WinFsp apfs-fuse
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
                let secret = if !rk_buf.is_empty() { &rk_buf } else { &pw_buf };
                match hidden_command(bin)
                    .args([&dev_arg, &format!("{}:", drive_letter)])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(mut child) => {
                        if let Some(mut stdin) = child.stdin.take() {
                            let _ = writeln!(stdin, "{}", secret);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(800));
                        if let Ok(Some(status)) = child.try_wait() {
                            zeroize_string(&mut pw_buf);
                            zeroize_string(&mut rk_buf);
                            return json!({
                                "success": false,
                                "message": format!("apfs-fuse berhenti (exit {:?}) — periksa password/recovery key FileVault.", status.code())
                            });
                        }
                        if let Some(ref p) = part {
                            register_winfsp_mount(p, &target_mp, child.id(), "apfs-fuse", "ro");
                        }
                        invalidate_status_cache();
                        json!({
                            "success": true,
                            "mount_point": target_mp,
                            "mode": "ro",
                            "message": format!("Apple FileVault (APFS) dibuka via WinFsp apfs-fuse (RO) di {}", target_mp)
                        })
                    }
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                }
            } else {
                json!({
                    "success": false,
                    "missing_driver": "WinFsp + apfs-fuse / Paragon APFS",
                    "message": "Untuk membuka volume Apple FileVault (APFS terenkripsi) di Windows, pasang WinFsp + apfs-fuse.exe atau Paragon APFS for Windows."
                })
            }
        }

        _ => json!({
            "success": false,
            "message": format!("Tipe enkripsi '{}' belum didukung.", enc_type)
        }),
    };

    zeroize_string(&mut pw_buf);
    zeroize_string(&mut rk_buf);
    res
}

