//! Unified HTTP API & CLI Action Dispatcher (100% Parity with macOS `unimountd.rb`)

use crate::benchmark::benchmark_partition;
use crate::config::{
    clear_recent_images, load_config, remove_recent_image, save_config, set_mount_profile,
    toggle_pin_recent_image,
};
use crate::crypto::unlock_encrypted_volume;
use crate::diagnostics::export_debug_bundle;
use crate::doctor::{
    check_partition_health, inspect_locking_processes, kill_locks_and_eject, repair_partition,
};
use crate::engines::{
    detect_daemon_status, detect_engines, detect_image_engines, invalidate_engine_caches,
    project_root,
};
use crate::images::{
    convert_image, inspect_image, load_mounted_images, mount_image_or_archive, mount_image_overlay,
    unmount_image_or_archive,
};
use crate::logging::{log, read_recent_logs};
use crate::models::{GlobalSettings, PartitionRule};
use crate::mount::{
    mount_all_configured, mount_partition, set_symlink_pin, unmount_all_managed, unmount_partition,
};
use crate::win32_disk::{
    find_partition, invalidate_status_cache, scan_partitions, set_partition_readonly_attr,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub fn handle_action(action: &str, payload: &Value) -> Value {
    match action {
        "status" => {
            let daemon = detect_daemon_status();
            let cfg = load_config();
            json!({
                "success": true,
                "platform": "windows",
                "version": crate::VERSION,
                "daemon_pid": daemon["daemon_pid"],
                "running_as_root": daemon["running_as_root"],
                "timestamp": Utc::now().to_rfc3339(),
                "config": cfg,
                "mount_profile": cfg.global_settings.mount_profile,
                "engines": detect_engines(false),
                "partitions": scan_partitions(false),
                "image_engines": detect_image_engines(),
                "mounted_images": load_mounted_images(),
                "recent_images": cfg.recent_images,
                "recent_logs": read_recent_logs(80)
            })
        }

        "mount" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mode = payload.get("mode").and_then(|v| v.as_str());
            mount_partition(id, mode)
        }

        "unmount" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let force = payload.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            unmount_partition(id, force)
        }

        "mount_all" => mount_all_configured(false),

        "unmount_all" => {
            let shutdown = payload.get("shutdown").and_then(|v| v.as_bool()).unwrap_or(false);
            unmount_all_managed(shutdown)
        }

        "health" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match find_partition(id, false) {
                Some(part) => serde_json::to_value(check_partition_health(&part))
                    .unwrap_or_else(|_| json!({ "healthy": false, "message": "Serialization error" })),
                None => json!({ "healthy": false, "message": "Partisi tidak ditemukan" }),
            }
        }

        "lsof" | "locks" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let locks = find_partition(id, false)
                .map(|p| inspect_locking_processes(&p.mount_point))
                .unwrap_or_default();
            json!({ "success": true, "locks": locks })
        }

        "repair" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            repair_partition(id)
        }

        "kill_locks_and_eject" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            kill_locks_and_eject(id)
        }

        "toggle_write_blocker" => {
            let uuid = payload
                .get("gpt_uuid")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let enabled = payload.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);

            let Some(part) = find_partition(uuid, true) else {
                return json!({ "success": false, "message": format!("Partisi '{}' tidak ditemukan.", uuid) });
            };
            if part.is_host_os_drive {
                return json!({
                    "success": false,
                    "message": "DILINDUNGI: Write-Blocker tidak boleh diaktifkan pada partisi sistem aktif Windows (C:\\)."
                });
            }

            let mut cfg = load_config();
            let mut rule = cfg
                .partition_rules
                .get(&part.gpt_uuid)
                .cloned()
                .unwrap_or_else(|| part.rule.clone());
            rule.gpt_uuid = part.gpt_uuid.clone();
            rule.filesystem = part.filesystem.clone();
            rule.write_blocker = enabled;
            rule.mount_mode = if enabled { "ro" } else { "rw" }.to_string();
            cfg.partition_rules.insert(part.gpt_uuid.clone(), rule);
            let _ = save_config(&cfg);

            // Apply kernel-level Windows Read-Only attribute immediately
            if let Err(e) = set_partition_readonly_attr(&part, enabled) {
                log("WARN", &format!("[WRITE-BLOCKER] {}", e));
            }
            invalidate_status_cache();

            log(
                "INFO",
                &format!(
                    "[WRITE-BLOCKER] {} Write-Blocker = {}",
                    part.bsd_name,
                    if enabled { "ON" } else { "OFF" }
                ),
            );
            json!({
                "success": true,
                "message": if enabled {
                    format!("Write-Blocker AKTIF pada {} (Strict 0-bit Read-Only).", part.resolved_name)
                } else {
                    format!("Write-Blocker dimatikan pada {}.", part.resolved_name)
                }
            })
        }

        "save_rule" => {
            let uuid = payload.get("gpt_uuid").and_then(|v| v.as_str()).unwrap_or("");
            let rule_val = payload.get("rule");
            if uuid.is_empty() || rule_val.is_none() {
                return json!({ "success": false, "message": "Parameter gpt_uuid / rule tidak valid." });
            }
            match serde_json::from_value::<PartitionRule>(rule_val.unwrap().clone()) {
                Ok(mut rule) => {
                    rule.gpt_uuid = uuid.to_string();
                    let mut cfg = load_config();
                    cfg.partition_rules.insert(uuid.to_string(), rule);
                    match save_config(&cfg) {
                        Ok(_) => {
                            invalidate_status_cache();
                            json!({ "success": true, "message": format!("Pengaturan partisi {} berhasil disimpan.", uuid) })
                        }
                        Err(e) => json!({ "success": false, "message": e }),
                    }
                }
                Err(e) => json!({ "success": false, "message": format!("Format rule tidak valid: {}", e) }),
            }
        }

        "save_global" => {
            let Some(gs_val) = payload.get("global_settings") else {
                return json!({ "success": false, "message": "Parameter global_settings tidak valid." });
            };
            let mut cfg = load_config();
            if let Ok(mut cur_map) = serde_json::to_value(&cfg.global_settings) {
                if let (Some(dst), Some(src)) = (cur_map.as_object_mut(), gs_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                if let Ok(merged) = serde_json::from_value::<GlobalSettings>(cur_map) {
                    cfg.global_settings = merged;
                    return match save_config(&cfg) {
                        Ok(_) => json!({ "success": true, "message": "Global settings berhasil disimpan." }),
                        Err(e) => json!({ "success": false, "message": e }),
                    };
                }
            }
            json!({ "success": false, "message": "Gagal memproses global_settings." })
        }

        "set_mount_profile" => {
            let prof = payload.get("profile").and_then(|v| v.as_str()).unwrap_or("normal");
            let res = set_mount_profile(prof);
            invalidate_status_cache();
            res
        }

        "mount_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("ro");
            mount_image_or_archive(fp, mode)
        }

        "mount_image_overlay" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            mount_image_overlay(fp)
        }

        "unmount_image" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let oa = payload.get("overlay_action").and_then(|v| v.as_str()).unwrap_or("discard");
            unmount_image_or_archive(id, oa)
        }

        "inspect_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            inspect_image(fp)
        }

        "convert_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let tf = payload.get("target_format").and_then(|v| v.as_str()).unwrap_or("");
            let op = payload.get("output_path").and_then(|v| v.as_str());
            convert_image(fp, tf, op)
        }

        "benchmark_partition" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            benchmark_partition(id)
        }

        "set_symlink_pin" => {
            let uuid = payload
                .get("gpt_uuid")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sym = payload.get("symlink_path").and_then(|v| v.as_str()).unwrap_or("");
            set_symlink_pin(uuid, sym)
        }

        "unlock_encrypted" => {
            let target = payload
                .get("target")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let pw = payload.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let rk = payload.get("recovery_key").and_then(|v| v.as_str()).unwrap_or("");
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("rw");
            let enc_type = payload.get("encryption_type").and_then(|v| v.as_str()).unwrap_or("");
            unlock_encrypted_volume(target, pw, rk, mode, enc_type)
        }

        "pin_recent_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            toggle_pin_recent_image(fp)
        }

        "remove_recent_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            remove_recent_image(fp)
        }

        "clear_recent_images" => clear_recent_images(),

        "export_debug_bundle" => export_debug_bundle(),

        "logs" => json!({ "success": true, "recent_logs": read_recent_logs(200) }),

        "open_finder" | "open_explorer" => {
            let mp = payload.get("mount_point").and_then(|v| v.as_str()).unwrap_or("");
            if !mp.is_empty() && Path::new(mp).is_dir() {
                #[cfg(windows)]
                {
                    let _ = Command::new("explorer.exe").arg(mp).spawn();
                }
                json!({ "success": true, "message": format!("Membuka {} di File Explorer.", mp) })
            } else {
                json!({ "success": false, "message": format!("Folder/Drive '{}' bukan direktori mount yang valid.", mp) })
            }
        }

        "install_system" | "install_drivers" => {
            let script = project_root().join("scripts").join("install-drivers.ps1");
            if script.exists() {
                if !crate::engines::is_elevated() && cfg!(windows) {
                    if launch_elevated_powershell(&format!(
                        "-NoProfile -ExecutionPolicy Bypass -File \"{}\"",
                        script.display()
                    )) {
                        return json!({
                            "success": true,
                            "message": "Prompt UAC Administrator Windows dibuka untuk memasang Drivers & UniMountService."
                        });
                    }
                }
                match Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        &script.to_string_lossy(),
                    ])
                    .output()
                {
                    Ok(o) => {
                        invalidate_engine_caches();
                        json!({
                            "success": o.status.success(),
                            "message": if o.status.success() {
                                "Drivers (WinFsp / Non-WSL Stack) & UniMount Windows Service berhasil dipasang!".to_string()
                            } else {
                                String::from_utf8_lossy(&o.stderr).trim().to_string()
                            }
                        })
                    }
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                }
            } else {
                json!({
                    "success": false,
                    "message": "Jalankan installer MSI UniMount atau `winget install WinFsp.WinFsp` sebagai Administrator."
                })
            }
        }

        "disable_fast_startup" => {
            #[cfg(windows)]
            {
                if !crate::engines::is_elevated() {
                    if launch_elevated_powershell(
                        "-NoProfile -Command \"reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' /v HiberbootEnabled /t REG_DWORD /d 0 /f\"",
                    ) {
                        invalidate_engine_caches();
                        return json!({
                            "success": true,
                            "message": "Prompt UAC dibuka untuk menonaktifkan Windows Fast Startup (HiberbootEnabled=0)."
                        });
                    }
                }
                let out = Command::new("reg.exe")
                    .args([
                        "add",
                        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                        "/v",
                        "HiberbootEnabled",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "0",
                        "/f",
                    ])
                    .output();
                invalidate_engine_caches();
                match out {
                    Ok(o) if o.status.success() => json!({
                        "success": true,
                        "message": "Windows Fast Startup dinonaktifkan (HiberbootEnabled=0). Partisi NTFS kini 100% aman untuk dual-boot!"
                    }),
                    Ok(o) => json!({
                        "success": false,
                        "message": String::from_utf8_lossy(&o.stderr).trim().to_string()
                    }),
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                }
            }
            #[cfg(not(windows))]
            {
                json!({ "success": false, "message": "Only applicable on Windows." })
            }
        }

        _ => json!({
            "success": false,
            "message": format!("Action tidak dikenal: {}", action)
        }),
    }
}

#[cfg(windows)]
fn launch_elevated_powershell(args: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

    let to_wide = |s: &str| -> Vec<u16> {
        let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    };
    let verb = to_wide("runas");
    let file = to_wide("powershell.exe");
    let params = to_wide(args);
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = 1; // SW_SHOWNORMAL
    unsafe { ShellExecuteExW(&mut sei) != 0 }
}

#[cfg(not(windows))]
fn launch_elevated_powershell(_args: &str) -> bool {
    false
}

