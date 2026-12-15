//! Unified HTTP API & CLI Action Dispatcher (100% Parity with macOS `unimountd.rb`)

use crate::benchmark::benchmark_partition;
use crate::config::{
    clear_recent_images, load_config, remove_recent_image, set_mount_profile,
    toggle_pin_recent_image, update_config,
};
use crate::crypto::unlock_encrypted_volume;
use crate::diagnostics::export_debug_bundle;
use crate::doctor::{
    check_partition_health, inspect_locking_processes, kill_locks_and_eject, repair_partition,
};
use crate::engines::{
    detect_daemon_status, detect_engines, detect_image_engines, invalidate_engine_caches,
    is_elevated, project_root, running_in_session_zero,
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
use crate::security::{extract_drive_root_letter, hidden_command};
use crate::win32_disk::{
    find_partition, invalidate_status_cache, scan_partitions, set_partition_readonly_attr,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;

pub fn handle_action(action: &str, payload: &Value) -> Value {
    match action {
        "status" => {
            let force_eng = payload
                .get("refresh_engines")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if force_eng {
                invalidate_engine_caches();
            }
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
                "engines": detect_engines(force_eng),
                "partitions": scan_partitions(false),
                "image_engines": detect_image_engines(),
                "mounted_images": load_mounted_images(),
                "recent_images": cfg.recent_images,
                "recent_logs": read_recent_logs(80),
                "install_jobs": crate::installer_jobs::list_install_jobs()
            })
        }

        "refresh_engines" => {
            invalidate_engine_caches();
            let eng = detect_engines(true);
            json!({
                "success": true,
                "engines": eng,
                "image_engines": detect_image_engines()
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
            if part.is_host_os_drive || extract_drive_root_letter(&part.mount_point) == Some('C') {
                return json!({
                    "success": false,
                    "message": "DILINDUNGI: Write-Blocker tidak boleh diaktifkan pada partisi sistem aktif Windows (C:\\)."
                });
            }

            let forensic = load_config()
                .global_settings
                .mount_profile
                .eq_ignore_ascii_case("forensic");
            if forensic && !enabled {
                return json!({
                    "success": false,
                    "write_blocked": true,
                    "message": "DITOLAK: Global Forensic Profile sedang aktif. Ubah profile ke Normal terlebih dahulu untuk menonaktifkan Write-Blocker."
                });
            }

            // Apply kernel-level Windows Read-Only attribute FIRST so we never lie on failure
            if let Err(e) = set_partition_readonly_attr(&part, enabled) {
                log("WARN", &format!("[WRITE-BLOCKER] Kernel RO attribute failed on {}: {}", part.bsd_name, e));
                return json!({
                    "success": false,
                    "message": format!(
                        "Gagal menerapkan atribut Write-Blocker kernel pada {}: {}",
                        part.resolved_name, e
                    )
                });
            }

            let part_uuid = part.gpt_uuid.clone();
            let part_fs = part.filesystem.clone();
            let default_rule = part.rule.clone();
            if let Err(e) = update_config(|cfg| {
                let mut rule = cfg
                    .partition_rules
                    .get(&part_uuid)
                    .cloned()
                    .unwrap_or_else(|| default_rule.clone());
                rule.gpt_uuid = part_uuid.clone();
                rule.filesystem = part_fs.clone();
                rule.write_blocker = enabled;
                rule.mount_mode = if enabled { "ro" } else { "rw" }.to_string();
                cfg.partition_rules.insert(part_uuid.clone(), rule);
            }) {
                return json!({ "success": false, "message": e });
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
            let uuid = payload.get("gpt_uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
            let Some(rule_obj) = payload.get("rule").and_then(|v| v.as_object()) else {
                return json!({ "success": false, "message": "Parameter gpt_uuid / rule tidak valid." });
            };
            if uuid.is_empty() {
                return json!({ "success": false, "message": "Parameter gpt_uuid tidak valid." });
            }

            let part = find_partition(uuid, false);
            if let Some(ref p) = part {
                if p.is_host_os_drive || extract_drive_root_letter(&p.mount_point) == Some('C') {
                    return json!({
                        "success": false,
                        "message": "DILINDUNGI: Aturan mount partisi sistem Windows (C:\\) tidak dapat diubah."
                    });
                }
            }

            let forensic = load_config()
                .global_settings
                .mount_profile
                .eq_ignore_ascii_case("forensic");
            if forensic
                && (rule_obj.get("mount_mode").and_then(|v| v.as_str()) == Some("rw")
                    || rule_obj.get("write_blocker").and_then(|v| v.as_bool()) == Some(false))
            {
                return json!({
                    "success": false,
                    "write_blocked": true,
                    "message": "DITOLAK (Forensic Profile Aktif): Tidak dapat mengatur mode R/W atau membuka Write-Blocker."
                });
            }

            if rule_obj.get("auto_mount_boot").and_then(|v| v.as_bool()) == Some(true)
                && rule_obj.get("ignored").and_then(|v| v.as_bool()) != Some(true)
            {
                let target_fs = rule_obj
                    .get("filesystem")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string())
                    .or_else(|| part.as_ref().map(|p| p.filesystem.clone()))
                    .unwrap_or_default();
                let target_mode = rule_obj
                    .get("mount_mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("rw");
                let prereq = check_windows_mount_prereqs(&target_fs, target_mode);
                if prereq["ready"].as_bool() != Some(true) {
                    return json!({
                        "success": false,
                        "missing_engine": true,
                        "prereqs": prereq,
                        "message": prereq["message"].as_str().unwrap_or(
                            "Cannot enable Auto-Mount on Boot: required Windows Non-WSL driver(s) are not installed."
                        )
                    });
                }
            }

            let uuid_s = uuid.to_string();
            let incoming = rule_obj.clone();
            let mut result = json!({ "success": false, "message": "Gagal menyimpan rule." });
            if let Err(e) = update_config(|cfg| {
                let existing = cfg.partition_rules.get(&uuid_s).cloned().unwrap_or_default();
                if let Ok(mut merged_map) = serde_json::to_value(&existing) {
                    if let Some(dst) = merged_map.as_object_mut() {
                        for (k, v) in &incoming {
                            dst.insert(k.clone(), v.clone());
                        }
                        dst.insert("gpt_uuid".to_string(), Value::String(uuid_s.clone()));
                    }
                    match serde_json::from_value::<PartitionRule>(merged_map) {
                        Ok(mut merged_rule) => {
                            merged_rule.gpt_uuid = uuid_s.clone();
                            cfg.partition_rules.insert(uuid_s.clone(), merged_rule);
                            result = json!({
                                "success": true,
                                "message": format!("Pengaturan partisi {} berhasil disimpan.", uuid_s)
                            });
                        }
                        Err(e) => {
                            result = json!({
                                "success": false,
                                "message": format!("Format rule tidak valid: {}", e)
                            });
                        }
                    }
                }
            }) {
                return json!({ "success": false, "message": e });
            }
            if result["success"] == true {
                invalidate_status_cache();
            }
            result
        }

        "save_global" => {
            let Some(gs_obj) = payload.get("global_settings").and_then(|v| v.as_object()) else {
                return json!({ "success": false, "message": "Parameter global_settings tidak valid." });
            };
            if let Some(prof) = gs_obj.get("mount_profile").and_then(|v| v.as_str()) {
                if !matches!(prof.to_lowercase().as_str(), "normal" | "forensic" | "minimalist") {
                    return json!({
                        "success": false,
                        "message": "Nilai mount_profile tidak valid (hanya 'normal', 'forensic', atau 'minimalist')."
                    });
                }
            }
            if gs_obj.get("auto_mount_on_boot").and_then(|v| v.as_bool()) == Some(true) {
                let cfg = load_config();
                let mut blocked = Vec::new();
                for (uuid, rule) in &cfg.partition_rules {
                    if rule.enabled && !rule.ignored && rule.auto_mount_boot && !rule.filesystem.is_empty() {
                        let prereq = check_windows_mount_prereqs(&rule.filesystem, &rule.mount_mode);
                        if prereq["ready"].as_bool() != Some(true) {
                            blocked.push(format!("{}: {}", uuid, prereq["message"].as_str().unwrap_or("missing driver")));
                        }
                    }
                }
                if !blocked.is_empty() {
                    return json!({
                        "success": false,
                        "missing_engine": true,
                        "message": format!("Cannot enable Global Auto-Mount on Boot — install missing drivers first: {}", blocked.join(" | "))
                    });
                }
            }
            let incoming = gs_obj.clone();
            let mut result = json!({ "success": false, "message": "Gagal memproses global_settings." });
            if let Err(e) = update_config(|cfg| {
                if let Ok(mut cur_map) = serde_json::to_value(&cfg.global_settings) {
                    if let Some(dst) = cur_map.as_object_mut() {
                        for (k, v) in &incoming {
                            dst.insert(k.clone(), v.clone());
                        }
                    }
                    if let Ok(merged) = serde_json::from_value::<GlobalSettings>(cur_map) {
                        cfg.global_settings = merged;
                        result = json!({ "success": true, "message": "Global settings berhasil disimpan." });
                    }
                }
            }) {
                return json!({ "success": false, "message": e });
            }
            if result["success"] == true {
                invalidate_status_cache();
            }
            result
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
            let mp = payload.get("mount_point").and_then(|v| v.as_str()).unwrap_or("").trim();
            if mp.is_empty() || mp.starts_with(r"\\") || !Path::new(mp).is_dir() {
                return json!({
                    "success": false,
                    "message": format!("Folder/Drive '{}' bukan direktori mount lokal yang valid.", mp)
                });
            }
            if running_in_session_zero() {
                // LocalSystem service runs in Session 0; UI desktop client executes explorer.exe in interactive session
                return json!({
                    "success": true,
                    "delegated_to_client": true,
                    "mount_point": mp,
                    "message": format!("Membuka {} di File Explorer...", mp)
                });
            }
            #[cfg(windows)]
            {
                let _ = hidden_command("explorer.exe").arg(mp).spawn();
            }
            json!({ "success": true, "message": format!("Membuka {} di File Explorer.", mp) })
        }

        "install_engine" => {
            let eng = payload.get("engine").and_then(|v| v.as_str()).unwrap_or("");
            let label = payload.get("label").and_then(|v| v.as_str()).unwrap_or(eng);
            let include_opt = payload
                .get("include_optional")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            crate::installer_jobs::start_install_engine_job(eng, label, include_opt)
        }

        "install_job_status" => {
            let job_id = payload.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            let since = payload
                .get("since_line")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            crate::installer_jobs::get_install_job(job_id, since)
        }

        "install_jobs_list" => json!({
            "success": true,
            "jobs": crate::installer_jobs::list_install_jobs()
        }),

        "cancel_install_job" => {
            let job_id = payload.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            crate::installer_jobs::cancel_install_job(job_id)
        }

        "check_mount_prereqs" => {
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("ro");
            let fs = payload
                .get("filesystem")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
                .or_else(|| {
                    payload
                        .get("id")
                        .and_then(|v| v.as_str())
                        .and_then(|id| find_partition(id, false))
                        .map(|p| p.filesystem)
                })
                .unwrap_or_default();
            check_windows_mount_prereqs(&fs, mode)
        }

        "install_system" | "install_drivers" => {
            let include_opt = payload
                .get("include_optional")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if payload.get("async_job").and_then(|v| v.as_bool()) != Some(false) {
                let default_label = if include_opt {
                    "Non-WSL Drivers + Optional Tools (WinFsp/QEMU/VeraCrypt)"
                } else {
                    "WinFsp & Non-WSL Core Drivers Setup"
                };
                let label = payload
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or(default_label);
                return crate::installer_jobs::start_install_engine_job(
                    "install_system",
                    label,
                    include_opt,
                );
            }
            let script = project_root().join("scripts").join("install-drivers.ps1");
            if script.exists() {
                let mut ps_args = format!("-NoProfile -ExecutionPolicy Bypass -File \"{}\"", script.display());
                if include_opt {
                    ps_args.push_str(" -IncludeOptionalTools");
                }
                if !is_elevated() && !running_in_session_zero() && cfg!(windows) {
                    match run_elevated_powershell_wait(&ps_args) {
                        Ok(code) => {
                            invalidate_engine_caches();
                            let eng = detect_engines(true);
                            let winfsp_ok = eng
                                .pointer("/winfsp/installed")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            return json!({
                                "success": code == 0 && winfsp_ok,
                                "engines": eng,
                                "message": if code == 0 && winfsp_ok {
                                    "WinFsp & Drivers berhasil dipasang dan aktif!".to_string()
                                } else {
                                    format!("Installer selesai (kode {}), namun WinFsp belum terdeteksi. Cek koneksi internet atau pasang via `winget install WinFsp.WinFsp`.", code)
                                }
                            });
                        }
                        Err(e) => {
                            return json!({ "success": false, "message": e });
                        }
                    }
                }
                let mut args_vec = vec![
                    "-NoProfile".to_string(),
                    "-ExecutionPolicy".to_string(),
                    "Bypass".to_string(),
                    "-File".to_string(),
                    script.to_string_lossy().to_string(),
                ];
                if include_opt {
                    args_vec.push("-IncludeOptionalTools".to_string());
                }
                match hidden_command("powershell.exe").args(&args_vec).output() {
                    Ok(o) => {
                        invalidate_engine_caches();
                        let eng = detect_engines(true);
                        let winfsp_ok = eng
                            .pointer("/winfsp/installed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let ok = o.status.success() && winfsp_ok;
                        let err_msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        json!({
                            "success": ok,
                            "engines": eng,
                            "message": if ok {
                                "Drivers (WinFsp / Non-WSL Stack) & UniMount Windows Service berhasil dipasang!".to_string()
                            } else if !err_msg.is_empty() {
                                err_msg
                            } else {
                                "WinFsp belum terpasang (jalankan dari sesi Admin interaktif atau install `winget install WinFsp.WinFsp`).".to_string()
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
                if !is_elevated() {
                    if !running_in_session_zero()
                        && launch_elevated_powershell(
                            "-NoProfile -Command \"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' -Name HiberbootEnabled -Value 0 -Type DWord\"",
                        )
                    {
                        invalidate_engine_caches();
                        return json!({
                            "success": true,
                            "message": "Prompt UAC dibuka untuk menonaktifkan Windows Fast Startup (HiberbootEnabled=0)."
                        });
                    }
                    return json!({
                        "success": false,
                        "message": "Hak Administrator diperlukan untuk menonaktifkan Windows Fast Startup."
                    });
                }

                use std::ffi::OsStr;
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Foundation::ERROR_SUCCESS;
                use windows_sys::Win32::System::Registry::{
                    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
                    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE,
                };

                let to_w = |s: &str| -> Vec<u16> {
                    let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
                    v.push(0);
                    v
                };
                let key_w = to_w(r"SYSTEM\CurrentControlSet\Control\Session Manager\Power");
                let val_w = to_w("HiberbootEnabled");
                let zero: u32 = 0;
                let rc = unsafe {
                    let mut hkey: HKEY = std::ptr::null_mut();
                    let open_rc = RegCreateKeyExW(
                        HKEY_LOCAL_MACHINE,
                        key_w.as_ptr(),
                        0,
                        std::ptr::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_WRITE,
                        std::ptr::null(),
                        &mut hkey,
                        std::ptr::null_mut(),
                    );
                    if open_rc == ERROR_SUCCESS {
                        let set_rc = RegSetValueExW(
                            hkey,
                            val_w.as_ptr(),
                            0,
                            REG_DWORD,
                            &zero as *const u32 as *const u8,
                            std::mem::size_of::<u32>() as u32,
                        );
                        RegCloseKey(hkey);
                        set_rc
                    } else {
                        open_rc
                    }
                };
                invalidate_engine_caches();
                if rc == ERROR_SUCCESS {
                    json!({
                        "success": true,
                        "message": "Windows Fast Startup dinonaktifkan (HiberbootEnabled=0). Partisi NTFS kini 100% aman untuk dual-boot!"
                    })
                } else {
                    json!({
                        "success": false,
                        "message": format!("Gagal menulis registry HiberbootEnabled (Win32 error {}).", rc)
                    })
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

pub fn check_windows_mount_prereqs(filesystem: &str, mode: &str) -> Value {
    let fs = filesystem.trim().to_ascii_lowercase();
    let eng = detect_engines(false);
    let winfsp = eng.pointer("/winfsp/installed").and_then(|v| v.as_bool()).unwrap_or(false);
    let qemu = eng.pointer("/hvf_bridge_engine/qemu_installed").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut items: Vec<Value> = Vec::new();
    let mut add = |name: &str, installed: bool, required: bool, engine_id: &str, detail: &str| {
        items.push(json!({
            "name": name,
            "installed": installed,
            "required": required,
            "engine_id": engine_id,
            "detail": detail,
        }));
    };

    match fs.as_str() {
        "ntfs" | "exfat" | "fat32" | "fat16" | "refs" => {
            add("Windows Native Kernel Driver", true, true, "", "Built-in Windows filesystem");
        }
        "ext4" | "ext3" | "ext2" => {
            let ext_ok = eng.pointer("/ext4_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false) || qemu;
            add("WinFsp (MS-Signed Non-WSL Layer)", winfsp, true, "winfsp", if winfsp { "Installed" } else { "Install WinFsp" });
            add("EXT2/3/4 Engine (Ext2Fsd / WinFsp / QEMU WHPX)", ext_ok, true, "ext4", if ext_ok { "Ready" } else { "Install EXT4 Drivers" });
        }
        "btrfs" => {
            let btrfs_ok = eng.pointer("/btrfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false) || qemu;
            add("WinBtrfs Signed Kernel Driver (or QEMU WHPX)", btrfs_ok, true, "btrfs", if btrfs_ok { "Ready" } else { "Install WinBtrfs" });
        }
        "zfs" => {
            let zfs_ok = eng.pointer("/zfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false);
            add("OpenZFS on Windows", zfs_ok, true, "zfs", if zfs_ok { "Installed" } else { "Install OpenZFS" });
        }
        "ufs" | "ufs2" | "ffs" => {
            let ufs_ok = eng.pointer("/ufs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false) || qemu;
            add("WinFsp (MS-Signed Non-WSL Layer)", winfsp, true, "winfsp", if winfsp { "Installed" } else { "Install WinFsp" });
            add("FreeBSD UFS2 Engine (fuse-ufs / QEMU WHPX)", ufs_ok, true, "qemu", if ufs_ok { "Ready" } else { "Install QEMU WHPX" });
        }
        "apfs" | "hfs+" | "hfsx" | "hfs" => {
            let apple_ok = eng.pointer("/apfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false)
                || eng.pointer("/hfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false)
                || qemu;
            add("WinFsp (MS-Signed Non-WSL Layer)", winfsp, true, "winfsp", if winfsp { "Installed" } else { "Install WinFsp" });
            add("Apple APFS/HFS+ Engine (apfs-fuse / Paragon / WHPX)", apple_ok, true, "qemu", if apple_ok { "Ready" } else { "Install QEMU WHPX" });
        }
        "xfs" | "f2fs" => {
            add("WinFsp (MS-Signed Non-WSL Layer)", winfsp, true, "winfsp", if winfsp { "Installed" } else { "Install WinFsp" });
            add("QEMU WHPX Bridge", qemu, true, "qemu", if qemu { "Installed" } else { "Install QEMU WHPX" });
        }
        "luks" | "luks2" | "veracrypt" => {
            let vc = eng.pointer("/hvf_bridge_engine/veracrypt_binary").and_then(|v| v.as_str()).is_some();
            add("Crypto & QEMU WHPX (VeraCrypt / QEMU)", qemu || vc, true, "qemu", if qemu || vc { "Ready" } else { "Install QEMU / VeraCrypt" });
        }
        _ => {
            add("Windows Native / WinFsp Stack", true, true, "", "Standard Windows stack");
        }
    }

    let missing: Vec<String> = items
        .iter()
        .filter(|i| i["required"] == true && i["installed"] != true)
        .filter_map(|i| i["name"].as_str().map(|s| s.to_string()))
        .collect();
    let ready = missing.is_empty();
    let message = if ready {
        format!("All required Windows drivers for {} ({}) are installed.", fs.to_uppercase(), mode.to_uppercase())
    } else {
        format!(
            "Missing required Windows driver(s) for {} ({}): {}. Install them first before mounting.",
            fs.to_uppercase(),
            mode.to_uppercase(),
            missing.join(", ")
        )
    };
    json!({
        "success": true,
        "ready": ready,
        "filesystem": fs,
        "mode": mode.to_ascii_lowercase(),
        "items": items,
        "missing": missing,
        "message": message
    })
}

#[cfg(windows)]
pub fn run_elevated_powershell_wait(args: &str) -> Result<u32, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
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
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = 1; // SW_SHOWNORMAL
    unsafe {
        if ShellExecuteExW(&mut sei) == 0 {
            return Err("Prompt UAC dibatalkan atau gagal membuka PowerShell Administrator.".to_string());
        }
        if !sei.hProcess.is_null() {
            WaitForSingleObject(sei.hProcess, INFINITE);
            let mut exit_code: u32 = 1;
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
            Ok(exit_code)
        } else {
            Ok(0)
        }
    }
}

#[cfg(not(windows))]
pub fn run_elevated_powershell_wait(_args: &str) -> Result<u32, String> {
    Err("Not supported on non-Windows hosts.".to_string())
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

#[cfg(test)]
mod tests {
    use super::handle_action;
    use serde_json::json;

    #[test]
    fn unknown_action_returns_error_json() {
        let res = handle_action("nonexistent_action_xyz", &json!({}));
        assert_eq!(res["success"], false);
        assert!(res["message"].as_str().unwrap_or("").contains("nonexistent_action_xyz"));
    }

    #[test]
    fn save_rule_rejects_empty_uuid() {
        let res = handle_action("save_rule", &json!({ "gpt_uuid": "", "rule": {} }));
        assert_eq!(res["success"], false);
    }

    #[test]
    fn status_reports_windows_schema_and_detects_partitions_on_windows() {
        let res = handle_action("status", &json!({}));
        assert_eq!(res["success"], true);
        assert_eq!(res["platform"], "windows");
        assert!(res["engines"].is_object());
        assert!(res["partitions"].is_array());
        #[cfg(windows)]
        {
            let parts = res["partitions"].as_array().unwrap();
            assert!(!parts.is_empty(), "Even non-elevated Windows runs should discover mounted volumes");
            assert!(
                parts.iter().any(|p| p["is_host_os_drive"] == true),
                "Active Windows host OS drive (C:\\) must be flagged is_host_os_drive=true"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn toggle_write_blocker_refuses_host_os_drive() {
        let res = handle_action(
            "toggle_write_blocker",
            &json!({ "id": "C:", "enabled": true }),
        );
        assert_eq!(res["success"], false);
        let msg = res["message"].as_str().unwrap_or("");
        assert!(msg.contains("DILINDUNGI"), "Expected DILINDUNGI guard message, got: {}", msg);
    }
}

