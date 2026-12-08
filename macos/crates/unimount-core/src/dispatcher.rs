//! Unified Action Dispatcher for UniMount macOS Native Edition
//!
//! 100% compatible with all 30 Ruby v1.0 actions + shared `app/ui/` + all macOS v2.0
//! Next-Gen actions (APFS Snapshots, Sparsebundle Doctor, Chain-of-Custody Hash,
//! ddrescue, USB Port Reset, Boot Switcher, FSEvents Audit, Keychain/TouchID, Capabilities).

use crate::apfs::{
    inspect_legacy_apple_storage, inspect_or_repair_sparsebundle, list_apfs_snapshots,
    mount_apfs_snapshot_ro,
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
    )
}

pub fn build_status_snapshot(force_refresh: bool) -> Value {
    let cfg = load_config();
    let caps = get_platform_capabilities(force_refresh);
    let mut parts = list_partitions(force_refresh);
    if cfg.global_settings.mount_profile == "minimalist" {
        parts.retain(|p| !p.is_system_partition);
    }
    let engines = detect_engines();
    let image_engines = detect_image_engines();
    let mounted_images = list_mounted_images();
    let recent_logs = read_recent_logs(80);
    let mutations = list_mutation_events(40);

    json!({
        "success": true,
        "platform": crate::PLATFORM_NAME,
        "version": crate::VERSION,
        "engine_edition": "macos-rust-v2",
        "daemon_pid": std::process::id(),
        "is_root": is_root(),
        "capabilities": caps,
        "config": cfg,
        "mount_profile": cfg.global_settings.mount_profile,
        "engines": engines,
        "partitions": parts,
        "image_engines": image_engines,
        "mounted_images": mounted_images,
        "recent_images": cfg.recent_images,
        "recent_logs": recent_logs,
        "fsevents_mutations": mutations
    })
}

pub fn handle_action(action: &str, payload: &Value) -> Value {
    let act = action.trim();
    let result = match act {
        "status" => {
            let force = payload
                .get("force")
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
                json!({ "success": true, "health": h, "message": h.message })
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
            match update_config(|cfg| {
                if let Ok(mut cur) = serde_json::to_value(&cfg.global_settings) {
                    if let (Some(co), Some(no)) = (cur.as_object_mut(), gs_val.as_object()) {
                        for (k, v) in no {
                            co.insert(k.clone(), v.clone());
                        }
                    }
                    if let Ok(merged) = serde_json::from_value::<GlobalSettings>(cur) {
                        cfg.global_settings = merged;
                    }
                }
            }) {
                Ok(()) => {
                    invalidate_partition_cache();
                    json!({ "success": true, "message": "Global settings updated." })
                }
                Err(e) => json!({ "success": false, "message": e }),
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
            json!({ "success": true, "logs": read_recent_logs(limit) })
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
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let report = payload.get("report_path").and_then(|v| v.as_str());
            let max_bytes = payload.get("max_bytes").and_then(|v| v.as_u64());
            hash_target_dual(target, req_wb, report, max_bytes)
        }
        "ddrescue_clone" => {
            let src = payload.get("source").and_then(|v| v.as_str()).unwrap_or("");
            let dst = payload.get("dest").and_then(|v| v.as_str()).unwrap_or("");
            let map = payload.get("mapfile").and_then(|v| v.as_str());
            start_ddrescue_clone(src, dst, map)
        }
        "ddrescue_jobs" => json!({ "success": true, "jobs": list_ddrescue_jobs() }),
        "list_apfs_snapshots" => {
            let vol = payload.get("volume").and_then(|v| v.as_str()).unwrap_or("/");
            let snaps = list_apfs_snapshots(vol);
            json!({ "success": true, "volume": vol, "snapshots": snaps })
        }
        "mount_apfs_snapshot" => {
            let vol = payload.get("volume").and_then(|v| v.as_str()).unwrap_or("/");
            let snap = payload.get("snapshot").and_then(|v| v.as_str()).unwrap_or("");
            mount_apfs_snapshot_ro(vol, snap)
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
            run_trusted_setup_script(act)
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
        _ => return json!({ "success": false, "message": "Invalid setup action." }),
    };
    let candidates = [
        Path::new("/Library/Application Support/UniMount/scripts").join(script_name),
        Path::new("/Applications/UniMount.app/Contents/Resources/scripts").join(script_name),
    ];
    for c in candidates {
        if is_trusted_root_script(&c) {
            log("INFO", &format!("[SETUP] Executing trusted root script: {}", c.display()));
            return match Command::new("/bin/sh").arg(&c).output() {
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
    json!({
        "success": false,
        "message": format!(
            "SECURITY BLOCK: Trusted root-owned script '{}' not found under /Library/Application Support/UniMount/scripts or /Applications/UniMount.app.",
            script_name
        )
    })
}

