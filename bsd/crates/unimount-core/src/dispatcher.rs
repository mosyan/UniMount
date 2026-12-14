//! Unified JSON Action Dispatcher for UniMount BSD Family Daemon & CLI

use crate::benchmark::benchmark_partition;
use crate::bsd_disk::scan_partitions;
use crate::config::{load_config, load_mounted_images_raw, update_config};
use crate::crypto::unlock_encrypted_volume;
use crate::doctor::run_system_doctor;
use crate::engines::detect_engines;
use crate::forensics::hash_device_or_file;
use crate::images::{inspect_image, mount_image, unmount_image};
use crate::locks::list_locks;
use crate::logging::read_recent_logs;
use crate::models::{GlobalSettings, HealthResult, PartitionRule};
use crate::mount::{
    find_partition, kill_locks_and_eject, mount_all_enabled, mount_partition, unmount_all_managed,
    unmount_partition,
};
use crate::{detect_bsd_flavor, is_root, VERSION};
use serde_json::{json, Value};

pub fn dispatch_action(action: &str, payload: &Value) -> Value {
    match action {
        "status" => {
            let cfg = load_config();
            let partitions = scan_partitions();
            let mounted_images = load_mounted_images_raw();
            let engines = detect_engines();
            let flavor = detect_bsd_flavor();
            let root = is_root();
            let init_sys = match flavor {
                crate::BsdFlavor::OpenBsd => "rcctl",
                _ => "rc.d",
            };
            json!({
                "success": true,
                "version": VERSION,
                "platform": "bsd",
                "bsd_flavor": flavor.as_str(),
                "is_root": root,
                "daemon": {
                    "running": true,
                    "is_root": root,
                    "pid": std::process::id()
                },
                "system": {
                    "daemon_running": true,
                    "daemon_is_root": root,
                    "init_system": init_sys
                },
                "mount_profile": cfg.global_settings.mount_profile,
                "config": cfg,
                "engines": engines,
                "partitions": partitions,
                "mounted_images": mounted_images,
                "recent_images": cfg.recent_images
            })
        }
        "mount" => {
            let target = payload["gpt_uuid"]
                .as_str()
                .or_else(|| payload["bsd_name"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            let mode = payload["mode"].as_str();
            mount_partition(target, mode)
        }
        "unmount" | "eject" => {
            let target = payload["gpt_uuid"]
                .as_str()
                .or_else(|| payload["bsd_name"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            let force = payload["force"].as_bool().unwrap_or(false);
            unmount_partition(target, force)
        }
        "mount_all" => mount_all_enabled(),
        "unmount_all" => unmount_all_managed(),
        "kill_locks_and_eject" => {
            let target = payload["gpt_uuid"]
                .as_str()
                .or_else(|| payload["bsd_name"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            kill_locks_and_eject(target)
        }
        "lsof" | "locks" => {
            let mp = payload["mount_point"]
                .as_str()
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            let locks = list_locks(mp);
            json!({ "success": true, "mount_point": mp, "locks": locks })
        }
        "health" => {
            let target = payload["gpt_uuid"]
                .as_str()
                .or_else(|| payload["bsd_name"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            if let Some(p) = find_partition(target) {
                let clean = p.superblock_state == "clean";
                let dirty = !clean;
                let res = HealthResult {
                    healthy: clean,
                    clean,
                    hibernated: false,
                    dirty,
                    requires_root: !is_root(),
                    status: p.superblock_state.clone(),
                    message: format!("Superblock state for {} is '{}'.", p.bsd_name, p.superblock_state),
                };
                json!({ "success": true, "health": res })
            } else {
                json!({ "success": false, "message": format!("Partition '{}' not found.", target) })
            }
        }
        "doctor" => run_system_doctor(),
        "benchmark_partition" => {
            let target = payload["gpt_uuid"]
                .as_str()
                .or_else(|| payload["bsd_name"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            json!(benchmark_partition(target))
        }
        "unlock_encrypted" => {
            let target = payload["device_node"]
                .as_str()
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            let enc_type = payload["encryption_type"].as_str().unwrap_or("geli");
            let pw = payload["passphrase"].as_str().unwrap_or("");
            let ro = payload["mode"].as_str().map_or(false, |m| m.eq_ignore_ascii_case("ro"));
            unlock_encrypted_volume(target, enc_type, pw, ro)
        }
        "inspect_image" => {
            let path = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            inspect_image(path)
        }
        "mount_image" => {
            let path = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            let mode = payload["mode"].as_str().unwrap_or("ro");
            mount_image(path, mode)
        }
        "unmount_image" => {
            let id = payload["id"]
                .as_str()
                .or_else(|| payload["mount_point"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            unmount_image(id)
        }
        "hash_device" => {
            let path = payload["path"]
                .as_str()
                .or_else(|| payload["device_node"].as_str())
                .unwrap_or("");
            let max_bytes = payload["max_bytes"].as_u64();
            hash_device_or_file(path, max_bytes)
        }
        "save_rule" => {
            match serde_json::from_value::<PartitionRule>(payload["rule"].clone()) {
                Ok(rule) if !rule.gpt_uuid.trim().is_empty() => {
                    let uuid = rule.gpt_uuid.clone();
                    match update_config(|cfg| {
                        cfg.partition_rules.insert(uuid, rule);
                    }) {
                        Ok(()) => json!({ "success": true, "message": "Partition rule saved." }),
                        Err(e) => json!({ "success": false, "message": e }),
                    }
                }
                Ok(_) => json!({ "success": false, "message": "Missing rule.gpt_uuid." }),
                Err(e) => json!({ "success": false, "message": format!("Invalid rule: {}", e) }),
            }
        }
        "save_global" => {
            match serde_json::from_value::<GlobalSettings>(payload["global_settings"].clone()) {
                Ok(mut gs) => {
                    if !matches!(gs.mount_profile.as_str(), "normal" | "forensic" | "minimalist") {
                        gs.mount_profile = "normal".to_string();
                    }
                    match update_config(|cfg| {
                        cfg.global_settings = gs;
                    }) {
                        Ok(()) => json!({ "success": true, "message": "Global settings saved." }),
                        Err(e) => json!({ "success": false, "message": e }),
                    }
                }
                Err(e) => json!({ "success": false, "message": format!("Invalid global settings: {}", e) }),
            }
        }
        "set_mount_profile" => {
            let profile = payload["profile"].as_str().unwrap_or("normal");
            if !matches!(profile, "normal" | "forensic" | "minimalist") {
                return json!({ "success": false, "message": "Invalid profile (normal|forensic|minimalist)." });
            }
            match update_config(|cfg| {
                cfg.global_settings.mount_profile = profile.to_string();
            }) {
                Ok(()) => json!({ "success": true, "profile": profile, "message": format!("Mount profile set to '{}'.", profile) }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "install_system" | "install_engine" => {
            if !is_root() {
                return json!({
                    "success": false,
                    "message": "Root privileges required. Ensure root unimountd service is running."
                });
            }
            let flavor = detect_bsd_flavor();
            let (cmd_bin, args): (&str, Vec<&str>) = match flavor {
                crate::BsdFlavor::OpenBsd => ("pkg_add", vec!["-I", "ntfs_3g", "exfat-fuse", "e2fsprogs", "smartmontools"]),
                crate::BsdFlavor::NetBsd => ("pkgin", vec!["-y", "install", "fuse-ntfs-3g", "fuse-exfat", "e2fsprogs", "smartmontools"]),
                _ => ("pkg", vec!["install", "-y", "fusefs-ntfs", "fusefs-ext2", "fusefs-exfat", "fusefs-hfsfuse", "smartmontools"]),
            };
            match std::process::Command::new(cmd_bin).args(&args).output() {
                Ok(o) if o.status.success() => json!({
                    "success": true,
                    "message": format!("Installed/verified BSD FUSE engines via {} successfully.", cmd_bin)
                }),
                Ok(o) => json!({
                    "success": false,
                    "message": format!("{} exited with error: {}", cmd_bin, String::from_utf8_lossy(&o.stderr).trim())
                }),
                Err(e) => json!({ "success": false, "message": format!("Failed running {}: {}", cmd_bin, e) }),
            }
        }
        "open_finder" | "open_folder" => {
            let target = payload["path"]
                .as_str()
                .or_else(|| payload["mount_point"].as_str())
                .unwrap_or("");
            if target.trim().is_empty() {
                return json!({ "success": false, "message": "Missing path." });
            }
            let _ = std::process::Command::new("xdg-open").arg(target).spawn();
            json!({ "success": true, "message": format!("Opened {}.", target) })
        }
        "clear_recent_images" => {
            match update_config(|cfg| {
                cfg.recent_images.retain(|r| r.pinned);
            }) {
                Ok(()) => json!({ "success": true, "message": "Cleared unpinned recent images." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "pin_recent_image" => {
            let path = payload["file_path"].as_str().unwrap_or("");
            match update_config(|cfg| {
                if let Some(item) = cfg.recent_images.iter_mut().find(|r| r.file_path == path) {
                    item.pinned = !item.pinned;
                }
            }) {
                Ok(()) => json!({ "success": true, "message": "Updated pin status." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "remove_recent_image" => {
            let path = payload["file_path"].as_str().unwrap_or("");
            match update_config(|cfg| {
                cfg.recent_images.retain(|r| r.file_path != path);
            }) {
                Ok(()) => json!({ "success": true, "message": "Removed recent image." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "logs" => {
            let limit = payload["limit"].as_u64().unwrap_or(150).min(1000) as usize;
            json!({ "success": true, "logs": read_recent_logs(limit) })
        }
        other => json!({
            "success": false,
            "message": format!("Unsupported action '{}' on BSD daemon.", other)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dispatch_status_and_doctor() {
        let st = dispatch_action("status", &json!({}));
        assert_eq!(st["success"], true);
        assert_eq!(st["platform"], "bsd");
        let doc = dispatch_action("doctor", &json!({}));
        assert_eq!(doc["success"], true);
    }
}
