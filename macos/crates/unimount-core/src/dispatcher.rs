//! Unified Action Dispatcher for UniMount macOS Native Edition
//!
//! 100% compatible with all 30 Ruby v1.0 actions + shared `app/ui/` + all macOS v2.0
//! Next-Gen actions (APFS Snapshots, Sparsebundle Doctor, Chain-of-Custody Hash,
//! ddrescue, USB Port Reset, Boot Switcher, FSEvents Audit, Keychain/TouchID, Capabilities).

use crate::apfs::{
    inspect_legacy_apple_storage, inspect_or_repair_sparsebundle, list_apfs_snapshots,
    mount_apfs_snapshot_ro, unmount_apfs_snapshot,
};
use crate::boot_switcher::{inspect_boot_environment, set_next_boot_volume};
use crate::config::{
    clear_recent_images, load_config, remove_recent_image, set_mount_profile,
    toggle_pin_recent_image, update_config,
};
use crate::crypto::unlock_encrypted_volume;
use crate::darwin_disk::{find_partition, invalidate_partition_cache, list_partitions};
use crate::diagnostics::export_debug_bundle;
use crate::doctor::run_system_doctor;
use crate::engines::{detect_engines, detect_image_engines};
use crate::forensics::{
    clear_mutation_events, hash_target_dual, list_ddrescue_jobs, list_mutation_events,
    start_ddrescue_clone,
};
use crate::images::{
    convert_image, inspect_image, list_mounted_images, mount_image, mount_image_overlay,
    unmount_image,
};
use crate::keychain::{biometric_status, delete_volume_secret};
use crate::libproc_locks::find_locks;
use crate::logging::{log, read_recent_logs};
use crate::models::{GlobalSettings, PartitionRule};
use crate::mount::{
    check_health, kill_locks_and_eject, mount_all_enabled, mount_partition, repair_partition,
    set_symlink_pin, toggle_write_blocker, unmount_all_managed, unmount_partition,
};
use crate::platform_probe::get_platform_capabilities;
use crate::prompt_state::refresh_prompt_state;
use crate::security::{is_root, is_trusted_root_script};
use crate::telemetry::{benchmark_partition, reset_usb_port};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub fn is_read_only_action(action: &str) -> bool {
    matches!(
        action,
        "status"
            | "get_platform_capabilities"
            | "health"
            | "doctor"
            | "lsof"
            | "locks"
            | "logs"
            | "inspect_image"
            | "list_apfs_snapshots"
            | "inspect_legacy_apple_storage"
            | "inspect_boot_environment"
            | "fsevents_mutations"
            | "ddrescue_jobs"
            | "biometric_status"
            | "install_job_status"
            | "install_jobs_list"
            | "check_mount_prereqs"
    )
}

pub fn build_status_snapshot(force_refresh: bool) -> Value {
    let cfg = load_config();
    let caps = get_platform_capabilities(force_refresh);
    // Do NOT strip system partitions server-side in Minimalist mode: the UI filters them
    // cleanly for the Drives view while still needing full partition metadata in Rules.
    let parts = list_partitions(force_refresh);
    let engines = detect_engines();
    let image_engines = detect_image_engines();
    let mounted_images = list_mounted_images();
    let recent_logs = read_recent_logs(80);
    let mutations = list_mutation_events(40);
    let clone_jobs = list_ddrescue_jobs();
    let root_now = is_root();

    json!({
        "success": true,
        "platform": crate::PLATFORM_NAME,
        "version": crate::VERSION,
        "engine_edition": "macos-rust-v2",
        "daemon_pid": std::process::id(),
        "is_root": root_now,
        "running_as_root": root_now,
        "capabilities": caps,
        "config": cfg,
        "mount_profile": cfg.global_settings.mount_profile,
        "engines": engines,
        "partitions": parts,
        "image_engines": image_engines,
        "mounted_images": mounted_images,
        "recent_images": cfg.recent_images,
        "recent_logs": recent_logs,
        "fsevents_mutations": mutations,
        "clone_jobs": clone_jobs,
        "install_jobs": crate::installer_jobs::list_install_jobs()
    })
}

pub fn handle_action(action: &str, payload: &Value) -> Value {
    let act = action.trim();
    let result = match act {
        "status" => {
            let force = payload
                .get("force")
                .or_else(|| payload.get("refresh_engines"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            build_status_snapshot(force)
        }
        "get_platform_capabilities" => json!({
            "success": true,
            "capabilities": get_platform_capabilities(true)
        }),
        "mount" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mode = payload.get("mode").and_then(|v| v.as_str());
            mount_partition(id, mode)
        }
        "unmount" | "eject" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let force = payload.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            unmount_partition(id, force)
        }
        "mount_all" => mount_all_enabled(),
        "unmount_all" => {
            let shutdown = payload
                .get("shutdown")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            unmount_all_managed(shutdown)
        }
        "health" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() {
                run_system_doctor()
            } else {
                let h = check_health(id);
                json!({
                    "success": true,
                    "healthy": h.healthy,
                    "clean": h.clean,
                    "hibernated": h.hibernated,
                    "dirty": h.dirty,
                    "requires_root": h.requires_root,
                    "status": h.status,
                    "message": h.message,
                    "health": h
                })
            }
        }
        "doctor" => run_system_doctor(),
        "lsof" | "locks" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(part) = find_partition(id) {
                if !part.mounted {
                    json!({ "success": true, "locks": [], "message": "Partition is not mounted." })
                } else {
                    let locks = find_locks(&part.mount_point);
                    json!({
                        "success": true,
                        "mount_point": part.mount_point,
                        "locks": locks,
                        "message": format!("Found {} active lock(s) via native Darwin libproc.", locks.len())
                    })
                }
            } else if Path::new(id).is_dir() {
                let locks = find_locks(id);
                json!({ "success": true, "mount_point": id, "locks": locks })
            } else {
                json!({ "success": false, "message": format!("Target '{}' not found.", id) })
            }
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
            let id = payload
                .get("gpt_uuid")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let enabled = payload
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            toggle_write_blocker(id, enabled)
        }
        "save_rule" => {
            let uuid = payload
                .get("gpt_uuid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if uuid.is_empty() {
                json!({ "success": false, "message": "Missing gpt_uuid." })
            } else if let Some(rule_val) = payload.get("rule") {
                match serde_json::from_value::<PartitionRule>(rule_val.clone()) {
                    Ok(mut rule) => {
                        rule.gpt_uuid = uuid.to_string();
                        // Sanitize custom_icon against path traversal
                        let clean_icon: String = rule
                            .custom_icon
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                            .take(32)
                            .collect();
                        rule.custom_icon = if clean_icon.is_empty() {
                            "auto".to_string()
                        } else {
                            clean_icon
                        };
                        if rule.auto_mount_boot && !rule.ignored && !rule.filesystem.is_empty() {
                            let prereq = check_macos_mount_prereqs(&rule.filesystem, &rule.mount_mode);
                            if prereq["ready"].as_bool() != Some(true) {
                                return json!({
                                    "success": false,
                                    "missing_engine": true,
                                    "prereqs": prereq,
                                    "message": prereq["message"].as_str().unwrap_or(
                                        "Cannot enable Auto-Mount on Boot: required macOS engine(s) are not installed."
                                    )
                                });
                            }
                        }
                        match update_config(|cfg| {
                            cfg.partition_rules.insert(uuid.to_string(), rule);
                        }) {
                            Ok(()) => {
                                invalidate_partition_cache();
                                json!({ "success": true, "message": "Partition rule saved." })
                            }
                            Err(e) => json!({ "success": false, "message": e }),
                        }
                    }
                    Err(e) => json!({ "success": false, "message": format!("Invalid rule schema: {}", e) }),
                }
            } else {
                json!({ "success": false, "message": "Missing rule payload." })
            }
        }
        "save_global" => {
            let gs_val = payload.get("global_settings").unwrap_or(payload);
            if gs_val.get("auto_mount_on_boot").and_then(|v| v.as_bool()) == Some(true) {
                let cfg = load_config();
                let mut blocked = Vec::new();
                for (uuid, rule) in &cfg.partition_rules {
                    if rule.enabled && !rule.ignored && rule.auto_mount_boot && !rule.filesystem.is_empty() {
                        let prereq = check_macos_mount_prereqs(&rule.filesystem, &rule.mount_mode);
                        if prereq["ready"].as_bool() != Some(true) {
                            blocked.push(format!("{}: {}", uuid, prereq["message"].as_str().unwrap_or("missing engine")));
                        }
                    }
                }
                if !blocked.is_empty() {
                    return json!({
                        "success": false,
                        "missing_engine": true,
                        "message": format!("Cannot enable Global Auto-Mount on Boot — install missing engines first: {}", blocked.join(" | "))
                    });
                }
            }
            match update_config(|cfg| -> Result<(), String> {
                let mut cur = serde_json::to_value(&cfg.global_settings).map_err(|e| e.to_string())?;
                if let (Some(co), Some(no)) = (cur.as_object_mut(), gs_val.as_object()) {
                    for (k, v) in no {
                        co.insert(k.clone(), v.clone());
                    }
                }
                let mut merged: GlobalSettings =
                    serde_json::from_value(cur).map_err(|e| format!("Invalid global_settings: {}", e))?;
                if !matches!(
                    merged.mount_profile.as_str(),
                    "normal" | "forensic" | "minimalist"
                ) {
                    merged.mount_profile = "normal".to_string();
                }
                cfg.global_settings = merged;
                Ok(())
            }) {
                Ok(Ok(())) => {
                    invalidate_partition_cache();
                    json!({ "success": true, "message": "Global settings updated." })
                }
                Ok(Err(e)) | Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "set_mount_profile" => {
            let prof = payload.get("profile").and_then(|v| v.as_str()).unwrap_or("normal");
            set_mount_profile(prof)
        }
        "set_symlink_pin" => {
            let id = payload
                .get("gpt_uuid")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sp = payload
                .get("symlink_path")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            set_symlink_pin(id, sp)
        }
        "benchmark_partition" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let res = benchmark_partition(id);
            serde_json::to_value(res).unwrap_or_else(|_| json!({ "success": false }))
        }
        "unlock_encrypted" => {
            let target = payload
                .get("target")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let pw = payload.get("password").and_then(|v| v.as_str());
            let rk = payload.get("recovery_key").and_then(|v| v.as_str());
            let et = payload.get("encryption_type").and_then(|v| v.as_str());
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("rw");
            let use_kc = payload
                .get("use_keychain")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let save_kc = payload
                .get("save_to_keychain")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            unlock_encrypted_volume(target, pw, rk, et, mode, use_kc, save_kc)
        }
        "mount_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("ro");
            mount_image(fp, mode)
        }
        "mount_image_overlay" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            mount_image_overlay(fp, false)
        }
        "mount_image_ram_overlay" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            mount_image_overlay(fp, true)
        }
        "unmount_image" => {
            let id = payload
                .get("id")
                .or_else(|| payload.get("file_path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let oa = payload
                .get("overlay_action")
                .and_then(|v| v.as_str())
                .unwrap_or("discard");
            unmount_image(id, oa)
        }
        "inspect_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            inspect_image(fp)
        }
        "convert_image" => {
            let fp = payload.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let fmt = payload
                .get("target_format")
                .and_then(|v| v.as_str())
                .unwrap_or("iso");
            let out = payload.get("output_path").and_then(|v| v.as_str());
            convert_image(fp, fmt, out)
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
        "export_debug_bundle" => {
            let snap = build_status_snapshot(false);
            export_debug_bundle(&snap)
        }
        "logs" => {
            let limit = payload
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(200)
                .clamp(10, 1000) as usize;
            let entries = read_recent_logs(limit);
            json!({ "success": true, "logs": entries, "recent_logs": entries })
        }
        "open_finder" => {
            let mp = payload
                .get("mount_point")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if mp.is_empty() || !Path::new(mp).is_dir() {
                json!({ "success": false, "message": "Invalid directory for Finder." })
            } else if is_root() {
                json!({
                    "success": true,
                    "delegated_to_client": true,
                    "mount_point": mp,
                    "message": "Delegated Finder open to desktop GUI client."
                })
            } else {
                let ok = Command::new("/usr/bin/open")
                    .arg(mp)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                json!({ "success": ok, "mount_point": mp })
            }
        }
        // === macOS v2.0 Next-Gen Forensic, APFS, Hardware & Boot Actions ===
        "hash_device" => {
            let target = payload
                .get("target")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let req_wb = payload
                .get("require_write_blocker")
                .or_else(|| payload.get("require_blkroset"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let report_owned: Option<String> = payload
                .get("report_path")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    if payload.get("save_report").and_then(|v| v.as_bool()) == Some(true) {
                        let (_, _, _, home) = crate::security::resolve_desktop_user();
                        Some(
                            home.join("Desktop")
                                .join(format!("unimount_hash_{}.json", chrono::Utc::now().timestamp()))
                                .to_string_lossy()
                                .to_string(),
                        )
                    } else {
                        None
                    }
                });
            let max_bytes = payload.get("max_bytes").and_then(|v| v.as_u64());
            let mut res = hash_target_dual(target, req_wb, report_owned.as_deref(), max_bytes);
            if let Some(wb) = res.get("write_blocker_verified").cloned() {
                res["blkroset_verified"] = wb;
            }
            res
        }
        "ddrescue_clone" => {
            let src = payload
                .get("source")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let dst = payload
                .get("dest")
                .or_else(|| payload.get("output_path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let map = payload.get("mapfile").and_then(|v| v.as_str());
            start_ddrescue_clone(src, dst, map)
        }
        "ddrescue_jobs" => json!({ "success": true, "jobs": list_ddrescue_jobs() }),
        "list_apfs_snapshots" => {
            let vol = payload.get("volume").and_then(|v| v.as_str()).unwrap_or("/System/Volumes/Data");
            let snaps = list_apfs_snapshots(vol);
            json!({ "success": true, "volume": vol, "snapshots": snaps })
        }
        "mount_apfs_snapshot" => {
            let vol = payload.get("volume").and_then(|v| v.as_str()).unwrap_or("/System/Volumes/Data");
            let snap = payload.get("snapshot").and_then(|v| v.as_str()).unwrap_or("");
            mount_apfs_snapshot_ro(vol, snap)
        }
        "unmount_apfs_snapshot" => {
            let mp = payload
                .get("mount_point")
                .or_else(|| payload.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            unmount_apfs_snapshot(mp)
        }
        "repair_sparsebundle" => {
            let path = payload.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let fix = payload
                .get("fix_locks")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            inspect_or_repair_sparsebundle(path, fix)
        }
        "inspect_legacy_apple_storage" => {
            let mut v = inspect_legacy_apple_storage();
            v["success"] = json!(true);
            v
        }
        "reset_usb_port" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            reset_usb_port(id)
        }
        "inspect_boot_environment" => inspect_boot_environment(),
        "set_next_boot_volume" => {
            let mp = payload
                .get("mount_point")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let legacy = payload
                .get("legacy_bootcamp")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            set_next_boot_volume(mp, legacy)
        }
        "fsevents_mutations" => {
            let limit = payload
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(100) as usize;
            json!({ "success": true, "mutations": list_mutation_events(limit) })
        }
        "clear_fsevents_mutations" => {
            clear_mutation_events();
            json!({ "success": true, "message": "Cleared FSEvents mutation audit ring." })
        }
        "biometric_status" => {
            let mut v = biometric_status();
            v["success"] = json!(true);
            v
        }
        "delete_keychain_secret" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match delete_volume_secret(id) {
                Ok(()) => json!({ "success": true, "message": "Removed saved Keychain secret." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "install_system" | "compile_fuse2fs" | "install_openzfs" => {
            if payload.get("async_job").and_then(|v| v.as_bool()) != Some(false) {
                let default_label = match act {
                    "install_system" => "macOS Drivers & Root Daemon Setup",
                    "compile_fuse2fs" => "Compile fuse2fs (EXT4 Read-Write)",
                    "install_openzfs" => "OpenZFS on macOS",
                    _ => act,
                };
                let label = payload
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or(default_label);
                crate::installer_jobs::start_install_engine_job(act, label)
            } else {
                run_trusted_setup_script(act)
            }
        }
        "install_engine" => {
            if payload.get("async_job").and_then(|v| v.as_bool()) != Some(false) {
                let engine = payload
                    .get("engine")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let label = payload
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or(engine);
                crate::installer_jobs::start_install_engine_job(engine, label)
            } else {
                handle_install_engine(payload)
            }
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
                        .and_then(find_partition)
                        .map(|p| p.filesystem)
                })
                .unwrap_or_default();
            check_macos_mount_prereqs(&fs, mode)
        }
        _ => json!({
            "success": false,
            "message": format!("Unknown action '{}'.", act)
        }),
    };

    if !is_read_only_action(act) {
        refresh_prompt_state();
    }
    result
}

fn run_trusted_setup_script(action: &str) -> Value {
    let script_name = match action {
        "install_system" => "install-macos-rust.sh",
        "compile_fuse2fs" => "compile-fuse2fs.sh",
        "install_openzfs" => "install-openzfs.sh",
        "install_freebsd_bridge" => "build-freebsd-bridge.sh",
        _ => return json!({ "success": false, "message": "Invalid setup action." }),
    };
    let candidates = [
        Path::new("/Library/Application Support/UniMount/scripts").join(script_name),
        Path::new("/Applications/UniMount.app/Contents/Resources/scripts").join(script_name),
    ];
    if is_root() {
        for c in &candidates {
            if is_trusted_root_script(c) {
                log("INFO", &format!("[SETUP] Executing trusted root script: {}", c.display()));
                return match Command::new("/bin/sh").arg(c).output() {
                    Ok(o) if o.status.success() => json!({
                        "success": true,
                        "output": String::from_utf8_lossy(&o.stdout).trim(),
                        "message": format!("{} completed successfully.", script_name)
                    }),
                    Ok(o) => json!({
                        "success": false,
                        "message": String::from_utf8_lossy(&o.stderr).trim()
                    }),
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                };
            }
        }
    } else {
        // User Mode (non-root fallback): elevate via native macOS admin prompt
        for c in &candidates {
            if c.is_file() {
                let escaped = c.to_string_lossy().replace('\'', "'\\''");
                let apple_script = format!(
                    "do shell script \"/bin/sh '{}'\" with administrator privileges",
                    escaped
                );
                return match Command::new("/usr/bin/osascript")
                    .args(["-e", &apple_script])
                    .output()
                {
                    Ok(o) if o.status.success() => json!({
                        "success": true,
                        "output": String::from_utf8_lossy(&o.stdout).trim(),
                        "message": format!("{} completed with administrator privileges.", script_name)
                    }),
                    Ok(o) => json!({
                        "success": false,
                        "message": String::from_utf8_lossy(&o.stderr).trim()
                    }),
                    Err(e) => json!({ "success": false, "message": e.to_string() }),
                };
            }
        }
    }
    json!({
        "success": false,
        "message": format!(
            "SECURITY BLOCK: Trusted script '{}' not found under /Library/Application Support/UniMount/scripts or /Applications/UniMount.app.",
            script_name
        )
    })
}

pub fn check_macos_mount_prereqs(filesystem: &str, mode: &str) -> Value {
    let fs = filesystem.trim().to_ascii_lowercase();
    let rw = mode.eq_ignore_ascii_case("rw");
    let eng = detect_engines();
    let fuse_ok = eng.pointer("/fuse_t/available").and_then(|v| v.as_bool()).unwrap_or(false)
        || (eng.pointer("/macfuse/installed").and_then(|v| v.as_bool()).unwrap_or(false)
            && !eng.pointer("/macfuse/needs_reboot").and_then(|v| v.as_bool()).unwrap_or(false));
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
        "apfs" | "hfs+" | "hfsx" | "hfs" | "fat32" | "vfat" | "exfat" => {
            add("macOS Native Kernel Driver", true, true, "", "Built-in macOS filesystem");
        }
        "ntfs" => {
            if rw {
                let ntfs_ok = eng.pointer("/ntfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false);
                add("FUSE Layer (FUSE-T / macFUSE)", fuse_ok, true, "fuse_t", if fuse_ok { "Active" } else { "Install FUSE-T (Kext-less)" });
                add("ntfs-3g + ntfsprogs", ntfs_ok, true, "ntfs", if ntfs_ok { "Installed" } else { "Install ntfs-3g via Homebrew" });
            } else {
                add("macOS Native NTFS (Read-Only)", true, true, "", "Built-in macOS R/O driver");
            }
        }
        "ext4" | "ext3" | "ext2" => {
            let ext_ok = eng.pointer("/ext4_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false)
                && eng.pointer("/ext4_engine/fuse2fs_binary").and_then(|v| v.as_str()).is_some();
            add("FUSE Layer (FUSE-T / macFUSE)", fuse_ok, true, "fuse_t", if fuse_ok { "Active" } else { "Install FUSE-T (Kext-less)" });
            add("e2fsprogs + fuse2fs", ext_ok, true, "fuse2fs", if ext_ok { "Installed" } else { "Compile/Install fuse2fs" });
        }
        "ufs" | "ufs2" | "ffs" => {
            let ufs_ok = eng.pointer("/ufs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false);
            add("FUSE Layer (FUSE-T / macFUSE)", fuse_ok, true, "fuse_t", if fuse_ok { "Active" } else { "Install FUSE-T (Kext-less)" });
            add("fuse-ufs2-ng (CRC32C) / Micro-FreeBSD Bridge", ufs_ok, true, "fuse_ufs_ng", if ufs_ok { "Installed" } else { "Rebuild fuse-ufs2-ng or Setup Bridge" });
        }
        "zfs" => {
            let zfs_ok = eng.pointer("/zfs_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false);
            add("OpenZFS on macOS (zpool/zfs)", zfs_ok, true, "zfs", if zfs_ok { "Installed" } else { "Install OpenZFS" });
        }
        "btrfs" | "xfs" | "f2fs" => {
            let vm_ok = eng.pointer("/hvf_bridge_engine/qemu_binary").and_then(|v| v.as_str()).is_some()
                || eng.pointer("/hvf_bridge_engine/installed").and_then(|v| v.as_bool()).unwrap_or(false);
            add("QEMU / HVF Micro-Linux Bridge", vm_ok, true, "crypto", if vm_ok { "Ready" } else { "Install QEMU via Homebrew" });
        }
        "luks" | "luks2" | "bitlocker" | "veracrypt" => {
            let crypto_ok = eng.pointer("/hvf_bridge_engine/dislocker_binary").and_then(|v| v.as_str()).is_some()
                || eng.pointer("/hvf_bridge_engine/qemu_binary").and_then(|v| v.as_str()).is_some();
            add("Crypto & HVF Bridge (dislocker / QEMU)", crypto_ok, true, "crypto", if crypto_ok { "Ready" } else { "Install QEMU & Dislocker" });
        }
        _ => {
            add("macOS Base Mount Stack", true, true, "", "Standard macOS stack");
        }
    }

    let missing: Vec<String> = items
        .iter()
        .filter(|i| i["required"] == true && i["installed"] != true)
        .filter_map(|i| i["name"].as_str().map(|s| s.to_string()))
        .collect();
    let ready = missing.is_empty();
    let message = if ready {
        format!("All required macOS engines for {} ({}) are installed.", fs.to_uppercase(), mode.to_uppercase())
    } else {
        format!(
            "Missing required macOS engine(s) for {} ({}): {}. Install them first before mounting.",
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

/// Strictly allowlisted 1-Click External Engine installer on macOS (Homebrew + trusted scripts).
/// Zero shell interpolation: every brew formula/cask is statically allowlisted.
fn handle_install_engine(payload: &Value) -> Value {
    let engine = payload
        .get("engine")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    if engine == "zfs" {
        return run_trusted_setup_script("install_openzfs");
    }
    if engine == "freebsd_bridge" {
        return run_trusted_setup_script("install_freebsd_bridge");
    }
    if engine == "fuse_ufs_ng" {
        let candidates = [
            Path::new("/Library/Application Support/UniMount/vendor/fuse-ufs2-src"),
            Path::new("/Applications/UniMount.app/Contents/Resources/vendor/fuse-ufs2-src"),
        ];
        let Some(src_dir) = candidates.iter().find(|p| p.is_dir()) else {
            return json!({
                "success": false,
                "message": "vendor/fuse-ufs2-src not found. Rebuild from UniMount source: `cd vendor/fuse-ufs2-src && ./configure && make`."
            });
        };
        return match Command::new("/bin/sh")
            .args(["-c", "cd \"$1\" && ./configure && make", "--"])
            .arg(src_dir)
            .output()
        {
            Ok(o) if o.status.success() => json!({
                "success": true,
                "output": String::from_utf8_lossy(&o.stdout).trim(),
                "message": "Hardened fuse-ufs2-ng rebuilt successfully!"
            }),
            Ok(o) => json!({
                "success": false,
                "message": String::from_utf8_lossy(&o.stderr).trim()
            }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        };
    }

    let brew_args: &[&str] = match engine {
        "fuse_t" => &["install", "--cask", "macos-fuse-t/homebrew-cask/fuse-t"],
        "ntfs" => &["install", "gromgit/fuse/ntfs-3g-mac"],
        "crypto" => &["install", "dislocker", "qemu"],
        "qemu" => &["install", "qemu"],
        "forensics" => &["install", "ddrescue", "smartmontools"],
        _ => {
            return json!({
                "success": false,
                "message": format!("Unsupported or disallowed engine identifier '{}'.", engine)
            })
        }
    };

    let Some(brew) = crate::macho_guard::find_trusted_binary("brew") else {
        return json!({
            "success": false,
            "message": format!(
                "Homebrew not found. Install Homebrew from https://brew.sh then run: brew {}",
                brew_args.join(" ")
            )
        });
    };

    log(
        "INFO",
        &format!("[INSTALLER] 1-Click installing '{}' via {} {:?}", engine, brew.display(), brew_args),
    );
    // Homebrew explicitly refuses to execute as UID 0 (root); when invoked via
    // the root LaunchDaemon, drop privileges to the active console desktop user.
    let brew_out = if is_root() {
        let (uid, _, user, home) = crate::security::resolve_desktop_user();
        if uid >= 501 && !user.is_empty() && user != "root" {
            Command::new("/usr/bin/sudo")
                .args(["-u", &user, "-H", "--"])
                .arg(&brew)
                .args(brew_args)
                .env("HOME", &home)
                .output()
        } else {
            return json!({
                "success": false,
                "message": format!(
                    "Cannot run Homebrew as root (no console desktop user detected). Run manually as your user: {} {}",
                    brew.display(),
                    brew_args.join(" ")
                )
            });
        }
    } else {
        Command::new(&brew).args(brew_args).output()
    };
    match brew_out {
        Ok(o) if o.status.success() => json!({
            "success": true,
            "output": String::from_utf8_lossy(&o.stdout).trim(),
            "message": format!("SUKSES: Engine '{}' installed via Homebrew!", engine)
        }),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            json!({
                "success": false,
                "output": if err.is_empty() { out.clone() } else { err.clone() },
                "message": format!("Homebrew install failed for '{}': {}", engine, if err.is_empty() { out } else { err })
            })
        }
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

