//! Complete JSON Action Dispatcher for UniMount Linux Native
//!
//! Maintains 100% API parity with `app/ui/app.js`, `unimount-cli`, and macOS/Windows daemons.

use crate::benchmark::benchmark_partition;
use crate::config::{
    clear_recent_images, load_config, remove_recent_image, set_mount_profile,
    toggle_pin_recent_image, update_config,
};
use crate::crypto::unlock_encrypted_volume_with_token;
use crate::diagnostics::export_debug_bundle;
use crate::doctor::{check_partition_health, repair_partition, system_doctor};
use crate::engines::{
    find_binary, invalidate_engine_caches, probe_engines, probe_image_engines,
};
use crate::images::{
    convert_image, inspect_image, list_mounted_images, mount_image, mount_image_overlay,
    unmount_image,
};
use crate::linux_disk::{invalidate_partition_cache, list_partitions, resolve_partition};
use crate::locks::find_mount_locks;
use crate::logging::{log, read_recent_logs};
use crate::models::PartitionRule;
use crate::mount::{
    apply_symlink_pin, kill_locks_and_eject, mount_all_managed, mount_partition,
    remove_symlink_pin, toggle_write_blocker, unmount_all_managed, unmount_partition,
};
use crate::security::{expand_user_path, is_root, validate_symlink_pin_path};
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub fn build_status_snapshot(refresh_engines: bool) -> Value {
    if refresh_engines {
        invalidate_engine_caches();
        invalidate_partition_cache();
    }
    let cfg = load_config();
    let engines = probe_engines(refresh_engines);
    let image_engines = probe_image_engines(refresh_engines);
    let partitions = list_partitions(refresh_engines);
    let mounted_images = list_mounted_images();
    let recent_logs = read_recent_logs(80);
    let alerts = crate::forensics::list_storage_alerts();

    // Update sub-2ms `/run/unimount/prompt.state` for Starship/Powerlevel10k/tmux/Waybar
    let p_state = crate::prompt_state::compute_prompt_state(
        &cfg.global_settings.mount_profile,
        &partitions,
        &mounted_images,
        alerts.len(),
    );
    crate::prompt_state::write_prompt_state(&p_state);

    json!({
        "success": true,
        "platform": crate::PLATFORM_NAME,
        "version": crate::VERSION,
        "daemon_pid": std::process::id(),
        "running_as_root": is_root(),
        "timestamp": Utc::now().to_rfc3339(),
        "mount_profile": cfg.global_settings.mount_profile,
        "config": cfg,
        "engines": engines,
        "partitions": partitions,
        "image_engines": image_engines,
        "mounted_images": mounted_images,
        "recent_images": cfg.recent_images,
        "lvm_vgs": crate::storage_linux::list_lvm_vgs(),
        "rescue_sessions": crate::rescue::list_rescue_sessions(),
        "mdadm_arrays": crate::forensics::list_mdadm_arrays(),
        "storage_alerts": alerts,
        "clone_jobs": crate::forensics::list_clone_jobs(),
        "remote_mounts": crate::remote::list_remote_mounts(),
        "virtiofs_bridges": crate::virtiofs::list_virtiofs_bridges(),
        "capabilities": crate::engines::probe_platform_capabilities(),
        "udev_guard": crate::udev_guard::udev_guard_status(),
        "mutation_audit_count": crate::mutation_audit::mutation_event_count(),
        "keyring": crate::keyring::keyring_status(),
        "install_jobs": crate::installer_jobs::list_install_jobs(),
        "recent_logs": recent_logs
    })
}

pub fn is_readonly_action(action: &str) -> bool {
    matches!(
        action,
        "status"
            | "health"
            | "doctor"
            | "lsof"
            | "locks"
            | "logs"
            | "inspect_image"
            | "list_rescue"
            | "lvm_list"
            | "btrfs_list"
            | "zfs_datasets"
            | "zfs_importable_pools"
            | "oci_list"
            | "raid_list"
            | "ddrescue_jobs"
            | "storage_alerts"
            | "remote_list"
            | "virtiofs_list"
            | "udev_guard_status"
            | "ptable_list"
            | "efi_list"
            | "mutation_audit_list"
            | "keyring_status"
            | "platform_capabilities"
            | "install_job_status"
            | "install_jobs_list"
            | "check_mount_prereqs"
    )
}

pub fn handle_action(action: &str, payload: &Value) -> Value {
    let act = action.trim();
    match act {
        "status" => {
            let refresh = payload["refresh_engines"].as_bool().unwrap_or(false);
            build_status_snapshot(refresh)
        }
        "refresh_engines" => {
            invalidate_engine_caches();
            json!({
                "success": true,
                "engines": probe_engines(true),
                "image_engines": probe_image_engines(true)
            })
        }
        "doctor" => {
            if let Some(id) = payload["id"].as_str().filter(|s| !s.trim().is_empty()) {
                check_partition_health(id)
            } else {
                system_doctor()
            }
        }
        "health" => {
            let id = payload["id"].as_str().unwrap_or("");
            if id.is_empty() {
                system_doctor()
            } else {
                check_partition_health(id)
            }
        }
        "mount" => {
            let id = payload["id"].as_str().unwrap_or("");
            let mode = payload["mode"].as_str();
            mount_partition(id, mode)
        }
        "unmount" => {
            let id = payload["id"].as_str().unwrap_or("");
            let force = payload["force"].as_bool().unwrap_or(false);
            unmount_partition(id, force)
        }
        "mount_all" => mount_all_managed(),
        "unmount_all" => {
            let shutdown = payload["shutdown"].as_bool().unwrap_or(false);
            unmount_all_managed(shutdown)
        }
        "lsof" | "locks" => {
            let id = payload["id"].as_str().unwrap_or("");
            let Some(part) = resolve_partition(id) else {
                return json!({ "success": false, "locks": [], "message": format!("Partition '{}' not found.", id) });
            };
            let locks = if part.mounted && !part.mount_point.is_empty() {
                find_mount_locks(&part.mount_point)
            } else {
                Vec::new()
            };
            json!({
                "success": true,
                "locks": locks,
                "requires_root": !is_root(),
                "mount_point": part.mount_point,
                "message": if !is_root() && locks.is_empty() {
                    format!("Found 0 visible locks on {} (run as root or via unimountd to inspect other users' processes).", part.resolved_name)
                } else {
                    format!("Found {} active lock(s) on {}", locks.len(), part.resolved_name)
                }
            })
        }
        "kill_locks_and_eject" => {
            let id = payload["id"].as_str().unwrap_or("");
            kill_locks_and_eject(id)
        }
        "repair" => {
            let id = payload["id"].as_str().unwrap_or("");
            repair_partition(id)
        }
        "toggle_write_blocker" => {
            let id = payload["gpt_uuid"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            let enabled = payload["enabled"].as_bool().unwrap_or(false);
            toggle_write_blocker(id, enabled)
        }
        "save_rule" => handle_save_rule(payload),
        "save_global" => handle_save_global(payload),
        "set_mount_profile" => {
            let profile = payload["profile"].as_str().unwrap_or("normal");
            let res = set_mount_profile(profile);
            let _ = crate::udev_guard::sync_udev_guard_from_config();
            invalidate_partition_cache();
            res
        }
        "udev_guard_sync" => crate::udev_guard::sync_udev_guard_from_config(),
        "udev_guard_status" => crate::udev_guard::udev_guard_status(),
        "zfs_importable_pools" => crate::zfs::list_importable_pools(),
        "zfs_import_altroot" => {
            let pool = payload["pool"].as_str().unwrap_or("");
            let ro = payload["readonly"].as_bool().unwrap_or(true);
            let rescue = payload["degraded_rescue"].as_bool().unwrap_or(false);
            crate::zfs::import_pool_altroot(pool, ro, rescue)
        }
        "zfs_export_pool" => {
            let pool = payload["pool"].as_str().unwrap_or("");
            crate::zfs::export_pool(pool)
        }
        "zfs_checkpoint" => {
            let pool = payload["pool"].as_str().unwrap_or("");
            let op = payload["op"]
                .as_str()
                .or_else(|| payload["checkpoint_action"].as_str())
                .unwrap_or("create");
            crate::zfs::zfs_checkpoint(pool, op)
        }
        "ptable_backup" => {
            let disk = payload["disk"]
                .as_str()
                .or_else(|| payload["device"].as_str())
                .unwrap_or("");
            crate::ptable_backup::backup_partition_table(disk)
        }
        "ptable_list" => crate::ptable_backup::list_partition_table_backups(),
        "ptable_restore" => {
            let backup = payload["backup"].as_str().unwrap_or("");
            let disk = payload["disk"]
                .as_str()
                .or_else(|| payload["device"].as_str())
                .unwrap_or("");
            crate::ptable_backup::restore_partition_table(backup, disk)
        }
        "efi_list" => crate::hardware_linux::efi_list_boot_entries(),
        "efi_set_next_boot" => {
            let boot_num = payload["boot_num"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            crate::hardware_linux::efi_set_next_boot(boot_num)
        }
        "scsi_rescan" => crate::hardware_linux::scsi_rescan_all(),
        "usb_reset" => {
            let dev = payload["device"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            crate::hardware_linux::usb_reset_device(dev)
        }
        "attach_loop_4kn" => {
            let img = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            let ro = payload["readonly"].as_bool().unwrap_or(true);
            crate::hardware_linux::attach_loop_4kn(img, ro)
        }
        "mutation_audit_list" => {
            let lim = payload["limit"].as_u64().unwrap_or(100) as usize;
            crate::mutation_audit::list_mutation_events(lim)
        }
        "mutation_audit_clear" => crate::mutation_audit::clear_mutation_events(),
        "keyring_status" => crate::keyring::keyring_status(),
        "keyring_store" => {
            let uuid = payload["uuid"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            let label = payload["label"].as_str().unwrap_or("");
            let secret = payload["password"]
                .as_str()
                .or_else(|| payload["secret"].as_str())
                .unwrap_or("")
                .to_string();
            crate::keyring::keyring_store_secret(uuid, label, secret)
        }
        "keyring_clear" => {
            let uuid = payload["uuid"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            crate::keyring::keyring_clear_secret(uuid)
        }
        "platform_capabilities" => crate::engines::probe_platform_capabilities(),
        "ensure_kernel_module" => {
            let module = payload["module"].as_str().unwrap_or("");
            match crate::engines::ensure_kernel_module(module) {
                Ok(loaded) => json!({ "success": loaded, "module": module, "loaded": loaded }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "set_symlink_pin" => handle_set_symlink_pin(payload),
        "benchmark_partition" => {
            let id = payload["id"].as_str().unwrap_or("");
            benchmark_partition(id)
        }
        "mount_image" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            let mode = payload["mode"].as_str().unwrap_or("ro");
            mount_image(file_path, mode)
        }
        "mount_image_overlay" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            mount_image_overlay(file_path)
        }
        "mount_image_ram_overlay" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            crate::images::mount_image_ram_overlay(file_path)
        }
        "zfs_datasets" => crate::zfs::list_zfs_datasets(),
        "zfs_unlock_mount" => {
            let ds = payload["dataset"].as_str().unwrap_or("");
            let pw = payload["password"].as_str().unwrap_or("").to_string();
            let ro = payload["mode"]
                .as_str()
                .map(|m| m.eq_ignore_ascii_case("ro"))
                .unwrap_or(false);
            crate::zfs::unlock_and_mount_zfs_hierarchy(ds, pw, ro)
        }
        "oci_list" => json!({
            "success": true,
            "layers": crate::containers::list_container_overlays()
        }),
        "oci_mount" => {
            let target = payload["target"].as_str().unwrap_or("");
            crate::containers::mount_container_target(target)
        }
        "hash_device" => {
            let target = payload["id"]
                .as_str()
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            let require_wb = payload["require_blkroset"].as_bool().unwrap_or(true);
            let save = payload["save_report"].as_bool().unwrap_or(false);
            crate::forensics::hash_block_device(target, require_wb, save)
        }
        "raid_list" => json!({
            "success": true,
            "arrays": crate::forensics::list_mdadm_arrays()
        }),
        "raid_assemble_ro" => crate::forensics::assemble_raid_forensic_ro(),
        "raid_stop" => {
            let md = payload["device"].as_str().or_else(|| payload["id"].as_str()).unwrap_or("");
            crate::forensics::stop_raid_array(md)
        }
        "ddrescue_clone" => {
            let id = payload["id"].as_str().unwrap_or("");
            let out = payload["output_path"].as_str().unwrap_or("");
            let mount_ro = payload["auto_mount_ro"].as_bool().unwrap_or(false);
            crate::forensics::start_ddrescue_clone(id, out, mount_ro)
        }
        "ddrescue_jobs" => json!({
            "success": true,
            "jobs": crate::forensics::list_clone_jobs()
        }),
        "storage_alerts" => json!({
            "success": true,
            "alerts": crate::forensics::list_storage_alerts()
        }),
        "remote_list" => json!({
            "success": true,
            "remotes": crate::remote::list_remote_mounts()
        }),
        "remote_mount_sshfs" => {
            let spec = payload["spec"].as_str().unwrap_or("");
            let key = payload["identity_file"].as_str();
            let ro = payload["mode"]
                .as_str()
                .map(|m| m.eq_ignore_ascii_case("ro"))
                .unwrap_or(false);
            crate::remote::mount_sshfs(spec, key, ro)
        }
        "remote_attach_nbd" => {
            let host = payload["host"].as_str().unwrap_or("");
            let port_u64 = payload["port"].as_u64().unwrap_or(10809);
            if port_u64 == 0 || port_u64 > 65535 {
                return json!({ "success": false, "message": "Invalid NBD port (must be 1..65535)." });
            }
            let port = port_u64 as u16;
            let export = payload["export_name"].as_str();
            let ro = payload["mode"]
                .as_str()
                .map(|m| m.eq_ignore_ascii_case("ro"))
                .unwrap_or(false);
            crate::remote::attach_nbd_remote(host, port, export, ro)
        }
        "remote_unmount" => {
            let target = payload["target"].as_str().or_else(|| payload["id"].as_str()).unwrap_or("");
            crate::remote::unmount_remote_mount(target)
        }
        "iscsi_discover" => {
            let portal = payload["portal"].as_str().unwrap_or("");
            crate::remote::iscsi_discover(portal)
        }
        "iscsi_login" => {
            let portal = payload["portal"].as_str().unwrap_or("");
            let iqn = payload["iqn"].as_str().unwrap_or("");
            crate::remote::iscsi_login(portal, iqn)
        }
        "iscsi_logout" => {
            let iqn = payload["iqn"].as_str().unwrap_or("");
            crate::remote::iscsi_logout(iqn)
        }
        "rbd_map" => {
            let spec = payload["spec"].as_str().unwrap_or("");
            let ro = payload["mode"]
                .as_str()
                .map(|m| m.eq_ignore_ascii_case("ro"))
                .unwrap_or(false);
            crate::remote::rbd_map(spec, ro)
        }
        "rbd_unmap" => {
            let target = payload["target"].as_str().or_else(|| payload["spec"].as_str()).unwrap_or("");
            crate::remote::rbd_unmap(target)
        }
        "virtiofs_list" => json!({
            "success": true,
            "bridges": crate::virtiofs::list_virtiofs_bridges()
        }),
        "virtiofs_start" => {
            let target = payload["id"].as_str().or_else(|| payload["target"].as_str()).unwrap_or("");
            let tag = payload["tag"].as_str();
            crate::virtiofs::start_virtiofs_bridge(target, tag)
        }
        "virtiofs_stop" => {
            let target = payload["id"].as_str().or_else(|| payload["target"].as_str()).unwrap_or("");
            crate::virtiofs::stop_virtiofs_bridge(target)
        }
        "unmount_image" => {
            let id = payload["id"].as_str().unwrap_or("");
            let ov = payload["overlay_action"].as_str();
            unmount_image(id, ov)
        }
        "inspect_image" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            inspect_image(file_path)
        }
        "convert_image" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            let target_format = payload["target_format"].as_str().unwrap_or("qcow2");
            let output_path = payload["output_path"].as_str();
            convert_image(file_path, target_format, output_path)
        }
        "pin_recent_image" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            toggle_pin_recent_image(file_path)
        }
        "remove_recent_image" => {
            let file_path = payload["file_path"].as_str().unwrap_or("");
            remove_recent_image(file_path)
        }
        "clear_recent_images" => clear_recent_images(),
        "unlock_encrypted" => {
            let target = payload["target"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            let password = payload["password"].as_str().unwrap_or("").to_string();
            let recovery_key = payload["recovery_key"].as_str().unwrap_or("").to_string();
            let mode = payload["mode"].as_str().unwrap_or("rw");
            let enc_type = payload["encryption_type"].as_str();
            let token_mode = payload["token_mode"].as_str();
            unlock_encrypted_volume_with_token(target, password, recovery_key, mode, enc_type, token_mode)
        }
        "setup_steam_ntfs" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::gaming::setup_steam_ntfs_library(id)
        }
        "bridge_flatpak" => {
            let mp = payload["mount_point"]
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| {
                    payload["id"]
                        .as_str()
                        .and_then(resolve_partition)
                        .map(|p| p.mount_point)
                })
                .unwrap_or_default();
            let app_id = payload["app_id"].as_str();
            crate::gaming::bridge_flatpak_permission(&mp, app_id)
        }
        "fstrim_partition" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::gaming::run_safe_fstrim(id)
        }
        "mount_rescue" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::rescue::mount_os_rescue(id)
        }
        "launch_rescue_terminal" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::rescue::launch_rescue_terminal(id)
        }
        "mount_cow_sandbox" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::mount::mount_partition_cow_sandbox(id)
        }
        "cleanup_rescue" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::rescue::cleanup_os_rescue(id)
        }
        "list_rescue" => json!({
            "success": true,
            "sessions": crate::rescue::list_rescue_sessions()
        }),
        "lvm_list" => json!({
            "success": true,
            "volume_groups": crate::storage_linux::list_lvm_vgs()
        }),
        "lvm_activate" => {
            let vg = payload["vg"].as_str();
            crate::storage_linux::activate_lvm_vgs(vg)
        }
        "btrfs_list" => {
            let id = payload["id"].as_str().unwrap_or("");
            crate::storage_linux::list_btrfs_subvolumes(id)
        }
        "btrfs_mount" => {
            let id = payload["id"].as_str().unwrap_or("");
            let subvol = payload["subvol"].as_str().unwrap_or("");
            let ro = payload["mode"]
                .as_str()
                .map(|m| m.eq_ignore_ascii_case("ro"))
                .unwrap_or(false);
            crate::storage_linux::mount_btrfs_subvolume(id, subvol, ro)
        }
        "btrfs_clone" => {
            let id = payload["id"].as_str().unwrap_or("");
            let snap = payload["snapshot"].as_str().unwrap_or("");
            let new_name = payload["new_name"].as_str().unwrap_or("");
            crate::storage_linux::clone_btrfs_snapshot(id, snap, new_name)
        }
        "fstab_sync" => {
            let dry_run = payload["dry_run"].as_bool().unwrap_or(false);
            let lazy = payload["lazy"].as_bool().unwrap_or(false);
            crate::fstab::sync_safe_fstab(dry_run, lazy)
        }
        "fstab_rollback" => crate::fstab::rollback_fstab(),
        "export_debug_bundle" => {
            let snap = build_status_snapshot(false);
            export_debug_bundle(&snap)
        }
        "logs" => {
            let limit = payload["limit"].as_u64().unwrap_or(200).clamp(1, 2000) as usize;
            let lines = read_recent_logs(limit);
            json!({
                "success": true,
                "logs": lines,
                "recent_logs": lines
            })
        }
        "open_finder" | "open_explorer" | "open_file_manager" => {
            let mp = payload["mount_point"].as_str().unwrap_or("");
            if mp.is_empty() || !Path::new(mp).is_dir() {
                return json!({ "success": false, "message": format!("Directory not found: {}", mp) });
            }
            // If running as root, drop to invoking desktop user (`runuser`/`su`) or delegate to desktop client
            if is_root() {
                let (uid, _, user, _) = crate::security::resolve_desktop_user();
                let has_display = std::env::var_os("DISPLAY").is_some()
                    || std::env::var_os("WAYLAND_DISPLAY").is_some();
                if !has_display {
                    return json!({
                        "success": true,
                        "delegated_to_client": true,
                        "mount_point": mp,
                        "message": "Delegated file manager launch to desktop client."
                    });
                }
                if uid >= 1000 && !user.is_empty() {
                    if let Some(runuser) = find_binary("runuser") {
                        if let Some(xdg) = find_binary("xdg-open") {
                            if let Ok(mut child) = Command::new(runuser).args(["-u", &user, "--", &xdg, mp]).spawn() {
                                std::thread::spawn(move || { let _ = child.wait(); });
                            }
                            return json!({ "success": true, "message": format!("Opened {} as {} in File Manager.", mp, user) });
                        }
                    }
                }
            }
            if let Some(xdg) = find_binary("xdg-open") {
                if let Ok(mut child) = Command::new(xdg).arg(mp).spawn() {
                    std::thread::spawn(move || { let _ = child.wait(); });
                }
                json!({ "success": true, "message": format!("Opened {} in File Manager.", mp) })
            } else {
                json!({ "success": false, "message": "xdg-open not found." })
            }
        }
        "install_system" | "install_drivers" => {
            if payload["async_job"].as_bool() == Some(true) {
                let opt = payload["include_optional"].as_bool().unwrap_or(false);
                let eng = if opt { "install_system_optional" } else { "install_system" };
                let label = payload["label"]
                    .as_str()
                    .unwrap_or("Linux Filesystem Tools & unimountd Service");
                crate::installer_jobs::start_install_engine_job(eng, label)
            } else {
                handle_install_system(payload)
            }
        }
        "install_engine" => {
            if payload["async_job"].as_bool().unwrap_or(true) {
                let engine = payload["engine"].as_str().unwrap_or("");
                let label = payload["label"].as_str().unwrap_or(engine);
                crate::installer_jobs::start_install_engine_job(engine, label)
            } else {
                handle_install_engine(payload)
            }
        }
        "install_job_status" => {
            let job_id = payload["job_id"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            let since = payload["since_line"].as_u64().unwrap_or(0) as usize;
            crate::installer_jobs::get_install_job(job_id, since)
        }
        "install_jobs_list" => json!({
            "success": true,
            "jobs": crate::installer_jobs::list_install_jobs()
        }),
        "cancel_install_job" => {
            let job_id = payload["job_id"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .unwrap_or("");
            crate::installer_jobs::cancel_install_job(job_id)
        }
        "check_mount_prereqs" => {
            let mode = payload["mode"].as_str().unwrap_or("ro");
            let fs = payload["filesystem"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
                .or_else(|| {
                    payload["id"]
                        .as_str()
                        .and_then(resolve_partition)
                        .map(|p| p.filesystem)
                })
                .unwrap_or_default();
            let suj = payload["ufs2_has_suj"].as_bool().unwrap_or(false);
            check_linux_mount_prereqs(&fs, mode, suj)
        }
        other => json!({
            "success": false,
            "message": format!("Unknown action '{}'", other)
        }),
    }
}

fn handle_save_rule(payload: &Value) -> Value {
    let raw_id = payload["gpt_uuid"]
        .as_str()
        .or_else(|| payload["id"].as_str())
        .unwrap_or("")
        .trim();
    if raw_id.is_empty() {
        return json!({ "success": false, "message": "Missing gpt_uuid." });
    }
    let resolved_part = resolve_partition(raw_id);
    if let Some(ref part) = resolved_part {
        if part.is_host_os_drive {
            return json!({
                "success": false,
                "message": "PROTECTED: Cannot modify mount rules for the active Linux Host OS partition."
            });
        }
    }
    let uuid = resolved_part
        .as_ref()
        .map(|p| p.gpt_uuid.to_uppercase())
        .unwrap_or_else(|| raw_id.to_uppercase());

    let cfg = load_config();
    let rule_val = &payload["rule"];
    if cfg.global_settings.mount_profile == "forensic"
        && (rule_val["mount_mode"].as_str() == Some("rw")
            || rule_val["write_blocker"].as_bool() == Some(false))
    {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": "Forensic Mode active: Cannot set mount mode to R/W or disable Write-Blocker."
        });
    }

    // Engine Prerequisite Gate: refuse enabling Auto-Boot if required engines for (filesystem, mode) are missing!
    if rule_val["auto_mount_boot"].as_bool() == Some(true)
        && rule_val["ignored"].as_bool() != Some(true)
    {
        let target_fs = rule_val["filesystem"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .or_else(|| resolved_part.as_ref().map(|p| p.filesystem.clone()))
            .unwrap_or_default();
        let target_mode = rule_val["mount_mode"].as_str().unwrap_or("rw");
        let prereq = check_linux_mount_prereqs(&target_fs, target_mode, false);
        if prereq["ready"].as_bool() != Some(true) {
            return json!({
                "success": false,
                "missing_engine": true,
                "prereqs": prereq,
                "message": prereq["message"].as_str().unwrap_or(
                    "Cannot enable Auto-Mount on Boot: required filesystem engine(s) are not installed."
                )
            });
        }
    }

    // Validate symlink_path upfront so invalid paths return an explicit error instead of being silently dropped
    let mut validated_symlink: Option<String> = None;
    if let Some(v) = rule_val["symlink_path"].as_str() {
        let expanded = expand_user_path(v);
        if let Err(e) = validate_symlink_pin_path(v, &expanded) {
            return json!({ "success": false, "message": e });
        }
        validated_symlink = Some(v.trim().to_string());
    }

    // Route write_blocker transitions through toggle_write_blocker() so kernel BLKROSET is enforced live
    if let Some(wb_req) = rule_val["write_blocker"].as_bool() {
        let prev_wb = resolved_part
            .as_ref()
            .map(|p| p.rule.write_blocker)
            .unwrap_or_else(|| {
                cfg.partition_rules
                    .get(&uuid)
                    .map(|r| r.write_blocker)
                    .unwrap_or(false)
            });
        if wb_req != prev_wb && resolved_part.is_some() {
            let wb_res = toggle_write_blocker(&uuid, wb_req);
            if wb_res["success"].as_bool() != Some(true) {
                return wb_res;
            }
        }
    }

    let old_rule_opt = resolved_part.as_ref().map(|p| p.rule.clone());
    let res = update_config(|c| {
        let fs_hint = rule_val["filesystem"].as_str().unwrap_or("");
        let entry = c
            .partition_rules
            .entry(uuid.clone())
            .or_insert_with(|| PartitionRule::default_for(&uuid, fs_hint));

        if !fs_hint.is_empty() {
            entry.filesystem = fs_hint.to_string();
        }
        if let Some(v) = rule_val["enabled"].as_bool() {
            entry.enabled = v;
        }
        if let Some(v) = rule_val["auto_mount_boot"].as_bool() {
            entry.auto_mount_boot = v;
        }
        if let Some(v) = rule_val["mount_mode"].as_str() {
            if matches!(v, "rw" | "ro") {
                entry.mount_mode = v.to_string();
            }
        }
        if let Some(v) = rule_val["auto_mount_policy"].as_str() {
            if v == "ignore" {
                entry.ignored = true;
                entry.auto_mount_policy = Some("ignore".to_string());
            } else if matches!(v, "rw" | "ro" | "ask") {
                entry.ignored = false;
                entry.auto_mount_policy = Some(v.to_string());
            }
        }
        if let Some(v) = rule_val["naming_mode"].as_str() {
            if matches!(v, "auto_gparted" | "custom") {
                entry.naming_mode = v.to_string();
            }
        }
        if let Some(v) = rule_val["custom_name"].as_str() {
            entry.custom_name = v.trim().to_string();
        }
        if let Some(v) = rule_val["safe_ro_fallback"].as_bool() {
            entry.safe_ro_fallback = v;
        }
        if let Some(v) = rule_val["anti_macos_junk"].as_bool() {
            entry.anti_macos_junk = v;
        }
        if let Some(v) = rule_val["disable_spotlight"].as_bool() {
            entry.disable_spotlight = v;
        }
        if let Some(v) = rule_val["run_fsck_premount"].as_bool() {
            entry.run_fsck_premount = v;
        }
        if let Some(v) = rule_val["linux_uid"].as_u64() {
            entry.linux_uid = v as u32;
        }
        if let Some(v) = rule_val["linux_gid"].as_u64() {
            entry.linux_gid = v as u32;
        }
        if let Some(v) = rule_val["idmap_current_user"].as_bool() {
            entry.idmap_current_user = v;
        }
        if let Some(v) = rule_val["selinux_container_context"].as_bool() {
            entry.selinux_container_context = v;
        }
        if let Some(v) = rule_val["steam_ntfs_guard"].as_bool() {
            entry.steam_ntfs_guard = v;
        }
        if let Some(v) = rule_val["custom_icon"].as_str() {
            entry.custom_icon = v.to_string();
        }
        if let Some(v) = rule_val["ignored"].as_bool() {
            entry.ignored = v;
        }
        if let Some(v) = rule_val["write_blocker"].as_bool() {
            entry.write_blocker = v;
            if v {
                entry.mount_mode = "ro".to_string();
            }
        }
        if let Some(ref sym) = validated_symlink {
            entry.symlink_path = sym.clone();
        }
        if let Some(v) = rule_val["notes"].as_str() {
            entry.notes = v.to_string();
        }
        entry.clone()
    });

    invalidate_partition_cache();
    let _ = crate::udev_guard::sync_udev_guard_from_config();
    match res {
        Ok(new_rule) => {
            if validated_symlink.is_some() {
                if let Some(old_r) = old_rule_opt {
                    remove_symlink_pin(&old_r);
                }
                if let Some(ref part) = resolved_part {
                    if part.mounted && !part.mount_point.is_empty() && !new_rule.symlink_path.is_empty() {
                        apply_symlink_pin(&new_rule, &part.mount_point);
                    }
                }
            }
            json!({ "success": true, "message": format!("SUKSES: Partition rule saved for {}.", uuid) })
        }
        Err(e) => json!({ "success": false, "message": e }),
    }
}

fn handle_save_global(payload: &Value) -> Value {
    let gs = &payload["global_settings"];
    // Engine Prerequisite Gate: if enabling global Auto-Mount on Boot, verify every auto-boot partition has its engines ready
    if gs["auto_mount_on_boot"].as_bool() == Some(true) {
        let cfg = load_config();
        let mut blocked = Vec::new();
        for (uuid, rule) in &cfg.partition_rules {
            if rule.enabled && !rule.ignored && rule.auto_mount_boot && !rule.filesystem.is_empty() {
                let prereq = check_linux_mount_prereqs(&rule.filesystem, &rule.mount_mode, false);
                if prereq["ready"].as_bool() != Some(true) {
                    blocked.push(format!(
                        "{} ({}): {}",
                        uuid,
                        rule.filesystem,
                        prereq["message"].as_str().unwrap_or("missing engine")
                    ));
                }
            }
        }
        if !blocked.is_empty() {
            return json!({
                "success": false,
                "missing_engine": true,
                "message": format!(
                    "Cannot enable Global Auto-Mount on Boot — install missing engines first: {}",
                    blocked.join(" | ")
                )
            });
        }
    }
    let res = update_config(|c| {
        if let Some(v) = gs["auto_mount_on_boot"].as_bool() {
            c.global_settings.auto_mount_on_boot = v;
        }
        if let Some(v) = gs["safe_unmount_on_shutdown"].as_bool() {
            c.global_settings.safe_unmount_on_shutdown = v;
        }
        if let Some(v) = gs["unmount_on_sleep"].as_bool() {
            c.global_settings.unmount_on_sleep = v;
        }
        if let Some(v) = gs["anti_macos_junk"].as_bool() {
            c.global_settings.anti_macos_junk = v;
            c.global_settings.anti_linux_indexer = v;
        }
        if let Some(v) = gs["anti_windows_junk"].as_bool() {
            c.global_settings.anti_windows_junk = v;
        }
        if let Some(v) = gs["disable_spotlight_indexing"].as_bool() {
            c.global_settings.disable_spotlight_indexing = v;
        }
        if let Some(v) = gs["safe_ro_fallback_on_dirty"].as_bool() {
            c.global_settings.safe_ro_fallback_on_dirty = v;
        }
        if let Some(v) = gs["default_linux_uid"].as_u64() {
            c.global_settings.default_linux_uid = v as u32;
        }
        if let Some(v) = gs["default_linux_gid"].as_u64() {
            c.global_settings.default_linux_gid = v as u32;
        }
    });

    match res {
        Ok(()) => json!({ "success": true, "message": "SUKSES: Global Safety Guard settings saved." }),
        Err(e) => json!({ "success": false, "message": e }),
    }
}

fn handle_set_symlink_pin(payload: &Value) -> Value {
    let id = payload["gpt_uuid"]
        .as_str()
        .or_else(|| payload["id"].as_str())
        .unwrap_or("");
    let raw_path = payload["symlink_path"].as_str().unwrap_or("").trim();

    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({ "success": false, "message": "PROTECTED: Cannot set symlink pin on active Host OS drive." });
    }

    let expanded = expand_user_path(raw_path);
    if let Err(e) = validate_symlink_pin_path(raw_path, &expanded) {
        return json!({ "success": false, "message": e });
    }

    // Remove old symlink before updating
    remove_symlink_pin(&part.rule);

    let key = part.gpt_uuid.to_uppercase();
    let res = update_config(|c| {
        let entry = c
            .partition_rules
            .entry(key.clone())
            .or_insert_with(|| PartitionRule::default_for(&key, &part.filesystem));
        entry.symlink_path = raw_path.to_string();
        entry.clone()
    });

    invalidate_partition_cache();
    let _ = crate::udev_guard::sync_udev_guard_from_config();
    match res {
        Ok(rule) => {
            if part.mounted && !part.mount_point.is_empty() && !raw_path.is_empty() {
                apply_symlink_pin(&rule, &part.mount_point);
            }
            json!({
                "success": true,
                "symlink_path": raw_path,
                "message": if raw_path.is_empty() {
                    format!("Symlink pin cleared for {}.", part.resolved_name)
                } else {
                    format!("SUKSES: Symlink pin set to {} for {}.", expanded.display(), part.resolved_name)
                }
            })
        }
        Err(e) => json!({ "success": false, "message": e }),
    }
}

fn handle_install_system(payload: &Value) -> Value {
    let include_optional = payload["include_optional"].as_bool().unwrap_or(false);
    // SECURITY GUARD (C1): Only permit trusted root-owned absolute system scripts (no CWD-relative paths!).
    let candidate_scripts = [
        "/usr/share/unimount/install-deps.sh",
        "/usr/local/share/unimount/install-deps.sh",
    ];
    let Some(script) = candidate_scripts
        .iter()
        .find(|p| crate::security::is_trusted_root_script(Path::new(p)))
    else {
        return json!({
            "success": false,
            "message": "Trusted root-owned setup script not found at /usr/share/unimount/install-deps.sh. Install via your distro package manager or `sudo unimount setup`."
        });
    };

    let mut args: Vec<&str> = Vec::new();
    if include_optional {
        args.push("--optional");
    }

    // Invoke script directly so Polkit `org.freedesktop.policykit.exec.path` matches cleanly (H8).
    let output = if is_root() {
        Command::new(script).args(&args).output()
    } else if let Some(pkexec) = find_binary("pkexec") {
        let mut pk_args = vec![*script];
        pk_args.extend(args);
        Command::new(pkexec).args(&pk_args).output()
    } else {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Polkit (`pkexec`) not found. Run `sudo unimount setup` in terminal."
        });
    };

    invalidate_engine_caches();
    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            log("INFO", "[INSTALLER] Linux dependencies & service setup completed.");
            json!({
                "success": true,
                "output": text,
                "message": "SUKSES: Linux filesystem tools & unimountd service configured!"
            })
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            json!({
                "success": false,
                "output": err,
                "message": format!("Setup exited with status {:?}: {}", out.status.code(), err)
            })
        }
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Mandatory Pre-Mount & Auto-Boot Engine Prerequisite Check on Linux.
/// Returns `{ ready, filesystem, mode, items: [...], missing: [...], message }`.
pub fn check_linux_mount_prereqs(filesystem: &str, mode: &str, ufs2_has_suj: bool) -> Value {
    let fs = filesystem.trim().to_ascii_lowercase();
    let rw = mode.eq_ignore_ascii_case("rw");
    let eng = probe_engines(false);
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
        "ext4" | "ext3" | "ext2" | "fat32" | "vfat" | "fat16" | "fat12" | "befs" | "haiku" => {
            add("Linux Kernel Native Driver", true, true, "", "Built-in kernel filesystem");
        }
        "btrfs" | "xfs" | "f2fs" => {
            add("Linux Kernel Native Driver", true, true, "", "Built-in kernel filesystem");
        }
        "exfat" => {
            let kern = eng["kernel_fs"]["installed"].as_bool().unwrap_or(true);
            add("Linux Kernel exFAT / exfatprogs", kern, true, "ntfs", if kern { "Ready" } else { "Install exfatprogs" });
        }
        "ntfs" => {
            let kern_ntfs3 = eng["ntfs_engine"]["kernel_ntfs3"].as_bool().unwrap_or(false);
            let ntfs3g = eng["ntfs_engine"]["ntfs3g_installed"].as_bool().unwrap_or(false);
            add(
                "NTFS Driver (kernel ntfs3 / ntfs-3g)",
                kern_ntfs3 || ntfs3g,
                true,
                "ntfs",
                if ntfs3g { "ntfs-3g installed" } else if kern_ntfs3 { "kernel ntfs3" } else { "Missing" },
            );
            if rw {
                add(
                    "ntfs-3g / ntfs-3g.probe (Fast Startup & R/W Guard)",
                    ntfs3g,
                    true,
                    "ntfs",
                    if ntfs3g { "Installed" } else { "Required for safe NTFS R/W Fast Startup probe" },
                );
            }
        }
        "apfs" => {
            let fuse3 = eng["fuse3"]["installed"].as_bool().unwrap_or(false);
            let apfs_ok = eng["apfs_engine"]["apfs_fuse_installed"].as_bool().unwrap_or(false)
                || eng["apfs_engine"]["fsapfsmount_installed"].as_bool().unwrap_or(false)
                || eng["apfs_engine"]["installed"].as_bool().unwrap_or(false);
            add("FUSE3 Layer (fusermount3)", fuse3, true, "install_system", if fuse3 { "Active" } else { "Missing" });
            add("apfs-fuse / libfsapfs (Apple APFS)", apfs_ok, true, "apfs_fuse", if apfs_ok { "Installed" } else { "Not built — click 1-Click Build apfs-fuse" });
        }
        "hfs+" | "hfsplus" | "hfsx" | "hfs" => {
            let hfs_ok = eng["hfs_engine"]["hfsprogs_installed"].as_bool().unwrap_or(false)
                || eng["hfs_engine"]["installed"].as_bool().unwrap_or(false);
            add("HFS+ Kernel & hfsprogs (Journal Guard)", hfs_ok, true, "hfs", if hfs_ok { "Ready" } else { "Install hfsprogs" });
        }
        "ufs" | "ufs2" | "ffs" => {
            let tier1 = eng["ufs_engine"]["fuse_ufs_ng_capable"].as_bool().unwrap_or(false);
            let tier2 = eng["ufs_engine"]["freebsd_bridge"]["ready"].as_bool().unwrap_or(false);
            let ro_ok = eng["ufs_engine"]["installed"].as_bool().unwrap_or(false) || tier1 || tier2;
            if !rw {
                add("UFS2 Reader (Kernel UFS / fuse-ufs2-ng / Bridge)", ro_ok, true, "fuse_ufs_ng", if ro_ok { "Ready (Safe R/O)" } else { "Build fuse-ufs2-ng" });
            } else if ufs2_has_suj {
                add("Tier 2 Micro-FreeBSD Bridge (Native SU+J R/W)", tier2, true, "freebsd_bridge", if tier2 { "Ready" } else { "Required for FreeBSD SU+J R/W" });
            } else {
                add(
                    "Hardened fuse-ufs2-ng (CRC32C) or Micro-FreeBSD Bridge",
                    tier1 || tier2,
                    true,
                    "fuse_ufs_ng",
                    if tier1 { "Tier 1 CRC32C Ready" } else if tier2 { "Tier 2 Bridge Ready" } else { "Build fuse-ufs2-ng or Setup Micro-FreeBSD Bridge" },
                );
            }
        }
        "zfs" => {
            let zfs_ok = eng["zfs_engine"]["installed"].as_bool().unwrap_or(false);
            add("OpenZFS (zfs / zpool)", zfs_ok, true, "zfs", if zfs_ok { "Installed" } else { "Install zfsutils-linux" });
        }
        "luks" | "luks2" | "bitlocker" | "veracrypt" => {
            let crypto_ok = eng["crypto_engine"]["cryptsetup_binary"].as_str().is_some();
            add("cryptsetup (dm-crypt LUKS2/BitLocker/VeraCrypt)", crypto_ok, true, "crypto", if crypto_ok { "Installed" } else { "Install cryptsetup" });
        }
        _ => {
            add("Linux Kernel / FUSE3 Stack", true, true, "", "Standard Linux mount stack");
        }
    }

    let missing: Vec<String> = items
        .iter()
        .filter(|i| i["required"] == true && i["installed"] != true)
        .filter_map(|i| i["name"].as_str().map(|s| s.to_string()))
        .collect();
    let ready = missing.is_empty();
    let message = if ready {
        format!("All required engines for {} ({}) are installed and ready.", fs.to_uppercase(), mode.to_uppercase())
    } else {
        format!(
            "Missing required engine(s) for {} ({}): {}. Install them first before mounting.",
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

/// Strictly allowlisted package-manager mapping for 1-Click External Engine installation on Linux
/// across all 7 major distro package managers (`apt-get`, `dnf`, `yum`, `pacman`, `zypper`, `apk`, `xbps-install`).
/// Zero shell interpolation: every command and package name is statically compiled.
pub fn resolve_linux_engine_packages(engine: &str, pm: &str) -> Option<Vec<&'static str>> {
    match (engine, pm) {
        // 1. Windows NTFS & exFAT / FAT
        ("ntfs", "apt-get") => Some(vec!["install", "-y", "ntfs-3g", "exfatprogs", "dosfstools"]),
        ("ntfs", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "ntfs-3g", "exfatprogs", "dosfstools"]),
        ("ntfs", "dnf") => Some(vec!["install", "-y", "ntfs-3g", "exfatprogs", "dosfstools"]),
        ("ntfs", "yum") => Some(vec!["install", "-y", "ntfs-3g", "exfatprogs", "dosfstools"]),
        ("ntfs", "zypper") => Some(vec!["--non-interactive", "install", "ntfs-3g", "exfatprogs", "dosfstools"]),
        ("ntfs", "apk") => Some(vec!["add", "--no-cache", "ntfs-3g", "exfatprogs", "dosfstools"]),
        ("ntfs", "xbps-install") => Some(vec!["-Sy", "ntfs-3g", "exfatprogs", "dosfstools"]),

        // 2. Apple HFS+/HFSX Tools (apfs-fuse has its own 1-Click Source Builder `apfs_fuse`)
        ("apfs" | "hfs" | "apfs_hfs", "apt-get") => Some(vec!["install", "-y", "hfsprogs"]),
        ("apfs" | "hfs" | "apfs_hfs", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "hfsprogs"]),
        ("apfs" | "hfs" | "apfs_hfs", "dnf") => Some(vec!["install", "-y", "hfsplus-tools"]),
        ("apfs" | "hfs" | "apfs_hfs", "yum") => Some(vec!["install", "-y", "hfsplus-tools"]),
        ("apfs" | "hfs" | "apfs_hfs", "zypper") => Some(vec!["--non-interactive", "install", "hfsutils"]),
        ("apfs" | "hfs" | "apfs_hfs", "apk") => Some(vec!["add", "--no-cache", "hfsprogs"]),
        ("apfs" | "hfs" | "apfs_hfs", "xbps-install") => Some(vec!["-Sy", "hfsprogs"]),

        // 3. Cross-OS UID/GID Mapper (`bindfs` fallback for Kernel < 5.12 & non-idmap FS)
        ("bindfs", "apt-get") => Some(vec!["install", "-y", "bindfs"]),
        ("bindfs", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "bindfs"]),
        ("bindfs", "dnf") => Some(vec!["install", "-y", "bindfs"]),
        ("bindfs", "yum") => Some(vec!["install", "-y", "bindfs"]),
        ("bindfs", "zypper") => Some(vec!["--non-interactive", "install", "bindfs"]),
        ("bindfs", "apk") => Some(vec!["add", "--no-cache", "bindfs"]),
        ("bindfs", "xbps-install") => Some(vec!["-Sy", "bindfs"]),

        // 4. OpenZFS
        ("zfs", "apt-get") => Some(vec!["install", "-y", "zfsutils-linux"]),
        ("zfs", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "zfs-utils"]),
        ("zfs", "dnf") => Some(vec!["install", "-y", "zfs"]),
        ("zfs", "yum") => Some(vec!["install", "-y", "zfs"]),
        ("zfs", "zypper") => Some(vec!["--non-interactive", "install", "zfs"]),
        ("zfs", "apk") => Some(vec!["add", "--no-cache", "zfs"]),
        ("zfs", "xbps-install") => Some(vec!["-Sy", "zfs"]),

        // 5. Unified Crypto (`cryptsetup` handles LUKS2 + native BitLocker `bitlk` + VeraCrypt `tcrypt`;
        //    `dislocker` is added only on distros where it exists in official repos — omitted on Arch AUR!)
        ("crypto", "apt-get") => Some(vec!["install", "-y", "cryptsetup", "dislocker"]),
        ("crypto", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "cryptsetup"]),
        ("crypto", "dnf") => Some(vec!["install", "-y", "cryptsetup", "dislocker"]),
        ("crypto", "yum") => Some(vec!["install", "-y", "cryptsetup"]),
        ("crypto", "zypper") => Some(vec!["--non-interactive", "install", "cryptsetup", "dislocker"]),
        ("crypto", "apk") => Some(vec!["add", "--no-cache", "cryptsetup"]),
        ("crypto", "xbps-install") => Some(vec!["-Sy", "cryptsetup"]),

        // 6. Virtual Disks, QEMU-NBD & Micro-FreeBSD Bridge Prerequisites (includes NFS client)
        ("qemu", "apt-get") => Some(vec!["install", "-y", "qemu-utils", "qemu-system-x86", "nfs-common", "genisoimage", "gddrescue", "smartmontools"]),
        ("qemu", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "qemu-base", "nfs-utils", "cdrtools", "ddrescue", "smartmontools"]),
        ("qemu", "dnf") => Some(vec!["install", "-y", "qemu-img", "qemu-system-x86-core", "nfs-utils", "genisoimage", "ddrescue", "smartmontools"]),
        ("qemu", "yum") => Some(vec!["install", "-y", "qemu-img", "qemu-kvm", "nfs-utils", "genisoimage", "ddrescue", "smartmontools"]),
        ("qemu", "zypper") => Some(vec!["--non-interactive", "install", "qemu-tools", "qemu-x86", "nfs-client", "mkisofs", "ddrescue", "smartmontools"]),
        ("qemu", "apk") => Some(vec!["add", "--no-cache", "qemu-img", "qemu-system-x86_64", "nfs-utils", "xorriso", "ddrescue", "smartmontools"]),
        ("qemu", "xbps-install") => Some(vec!["-Sy", "qemu", "nfs-utils", "xorriso", "ddrescue", "smartmontools"]),

        // 7. Forensics Suite (`ddrescue`, `smartmontools`, `ewfmount` E01, `affuse` AFF)
        ("forensics", "apt-get") => Some(vec!["install", "-y", "gddrescue", "smartmontools", "ewf-tools", "afflib-tools"]),
        ("forensics", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "ddrescue", "smartmontools"]),
        ("forensics", "dnf") => Some(vec!["install", "-y", "ddrescue", "smartmontools", "ewftools", "afftools"]),
        ("forensics", "yum") => Some(vec!["install", "-y", "ddrescue", "smartmontools"]),
        ("forensics", "zypper") => Some(vec!["--non-interactive", "install", "ddrescue", "smartmontools", "libewf-tools"]),
        ("forensics", "apk") => Some(vec!["add", "--no-cache", "ddrescue", "smartmontools"]),
        ("forensics", "xbps-install") => Some(vec!["-Sy", "ddrescue", "smartmontools"]),

        // 8. Disk Images & Archive Mounting (`squashfuse`, `erofs`, `wimtools`, `dmg2img`, `simg2img`, `iat`, `archivemount`)
        ("images", "apt-get") => Some(vec!["install", "-y", "squashfuse", "erofs-utils", "wimtools", "dmg2img", "android-sdk-libsparse-utils", "iat", "archivemount", "libarchive-tools", "p7zip-full"]),
        ("images", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "squashfuse", "erofs-utils", "wimlib", "libarchive", "7zip"]),
        ("images", "dnf") => Some(vec!["install", "-y", "squashfuse", "erofs-utils", "wimlib-utils", "dmg2img", "android-tools", "bsdtar", "p7zip"]),
        ("images", "yum") => Some(vec!["install", "-y", "squashfuse", "bsdtar", "p7zip"]),
        ("images", "zypper") => Some(vec!["--non-interactive", "install", "squashfuse", "erofs-utils", "wimtools", "bsdtar", "7zip"]),
        ("images", "apk") => Some(vec!["add", "--no-cache", "squashfuse", "erofs-utils", "libarchive-tools", "7zip"]),
        ("images", "xbps-install") => Some(vec!["-Sy", "squashfuse", "erofs-utils", "bsdtar", "7zip"]),

        // 9. Remote Storage Protocols (`sshfs`, `nbd-client`, `open-iscsi`, `cifs-utils`, `nfs`)
        ("remote", "apt-get") => Some(vec!["install", "-y", "sshfs", "nbd-client", "open-iscsi", "cifs-utils", "nfs-common"]),
        ("remote", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "sshfs", "nbd", "open-iscsi", "cifs-utils", "nfs-utils"]),
        ("remote", "dnf") => Some(vec!["install", "-y", "fuse-sshfs", "nbd", "iscsi-initiator-utils", "cifs-utils", "nfs-utils"]),
        ("remote", "yum") => Some(vec!["install", "-y", "fuse-sshfs", "iscsi-initiator-utils", "cifs-utils", "nfs-utils"]),
        ("remote", "zypper") => Some(vec!["--non-interactive", "install", "sshfs", "nbd", "open-iscsi", "cifs-utils", "nfs-client"]),
        ("remote", "apk") => Some(vec!["add", "--no-cache", "sshfs", "nbd-client", "open-iscsi", "cifs-utils", "nfs-utils"]),
        ("remote", "xbps-install") => Some(vec!["-Sy", "fuse-sshfs", "nbd", "open-iscsi", "cifs-utils", "nfs-utils"]),

        // 10. Linux Storage & Multi-Boot Utilities (`btrfs`, `xfs`, `f2fs`, `lvm2`, `mdadm`, `efibootmgr`, `sgdisk`, `secret-tool`)
        ("linux_fs", "apt-get") => Some(vec!["install", "-y", "btrfs-progs", "xfsprogs", "f2fs-tools", "lvm2", "mdadm", "efibootmgr", "gdisk", "libsecret-tools"]),
        ("linux_fs", "pacman") => Some(vec!["-S", "--noconfirm", "--needed", "btrfs-progs", "xfsprogs", "f2fs-tools", "lvm2", "mdadm", "efibootmgr", "gptfdisk", "libsecret"]),
        ("linux_fs", "dnf") => Some(vec!["install", "-y", "btrfs-progs", "xfsprogs", "f2fs-tools", "lvm2", "mdadm", "efibootmgr", "gdisk", "libsecret"]),
        ("linux_fs", "yum") => Some(vec!["install", "-y", "btrfs-progs", "xfsprogs", "lvm2", "mdadm", "efibootmgr", "gdisk", "libsecret"]),
        ("linux_fs", "zypper") => Some(vec!["--non-interactive", "install", "btrfsprogs", "xfsprogs", "f2fs-tools", "lvm2", "mdadm", "efibootmgr", "gptfdisk", "libsecret-tools"]),
        ("linux_fs", "apk") => Some(vec!["add", "--no-cache", "btrfs-progs", "xfsprogs", "f2fs-tools", "lvm2", "mdadm", "efibootmgr", "gptfdisk", "libsecret"]),
        ("linux_fs", "xbps-install") => Some(vec!["-Sy", "btrfs-progs", "xfsprogs", "f2fs-tools", "lvm2", "mdadm", "efibootmgr", "gptfdisk", "libsecret"]),

        _ => None,
    }
}

fn run_trusted_builder_script(
    script_name: &str,
    success_msg: &str,
    manual_hint: &str,
) -> Value {
    let candidates = [
        format!("/usr/share/unimount/scripts/{}", script_name),
        format!("/usr/local/share/unimount/scripts/{}", script_name),
    ];
    let Some(script) = candidates
        .iter()
        .find(|p| crate::security::is_trusted_root_script(Path::new(p)))
    else {
        return json!({
            "success": false,
            "message": manual_hint
        });
    };
    log(
        "INFO",
        &format!("[INSTALLER] Running trusted 1-Click builder script {}", script),
    );
    let output = if is_root() {
        Command::new(script).output()
    } else if let Some(pkexec) = find_binary("pkexec") {
        Command::new(pkexec).arg(script).output()
    } else {
        return json!({
            "success": false,
            "requires_root": true,
            "message": format!("Polkit (`pkexec`) not found. {}", manual_hint)
        });
    };
    invalidate_engine_caches();
    match output {
        Ok(out) if out.status.success() => json!({
            "success": true,
            "output": String::from_utf8_lossy(&out.stdout).trim(),
            "message": success_msg
        }),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            json!({
                "success": false,
                "output": if err.is_empty() { stdout.clone() } else { err.clone() },
                "message": if err.is_empty() { stdout } else { err }
            })
        }
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

fn handle_install_engine(payload: &Value) -> Value {
    let engine = payload["engine"].as_str().unwrap_or("").trim();

    if engine == "freebsd_bridge" {
        return run_trusted_builder_script(
            "build-freebsd-bridge.sh",
            "SUKSES: Tier 2 Micro-FreeBSD Bridge image + cloud-init seed ISO ready for native FreeBSD SU+J R/W!",
            "Run `sudo ./scripts/build-freebsd-bridge.sh` from the UniMount source directory to download & prepare the official FreeBSD 15.1 Micro-FreeBSD Bridge image.",
        );
    }
    if engine == "apfs_fuse" {
        return run_trusted_builder_script(
            "build-apfs-fuse-linux.sh",
            "SUKSES: Compiled & installed `/usr/local/bin/apfs-fuse` for Apple APFS & FileVault Read-Only mounting!",
            "Run `sudo ./scripts/build-apfs-fuse-linux.sh` from the UniMount source directory to build and install `apfs-fuse`.",
        );
    }
    if engine == "fuse_ufs_ng" {
        return run_trusted_builder_script(
            "build-fuse-ufs2-ng-linux.sh",
            "SUKSES: Compiled & installed hardened FreeBSD 12-15 CRC32C `fuse-ufs2-ng` at `/usr/local/bin/fuse-ufs`!",
            "Run `sudo ./scripts/build-fuse-ufs2-ng-linux.sh` from the UniMount source directory to build hardened `fuse-ufs2-ng`.",
        );
    }

    let pm_candidates = ["apt-get", "dnf", "yum", "pacman", "zypper", "apk", "xbps-install"];
    let Some((pm_name, pm_bin)) = pm_candidates
        .iter()
        .find_map(|name| find_binary(name).map(|b| (*name, b)))
    else {
        return json!({
            "success": false,
            "message": "No supported Linux package manager (apt-get/dnf/yum/pacman/zypper/apk/xbps-install) detected."
        });
    };

    let Some(args) = resolve_linux_engine_packages(engine, pm_name) else {
        return json!({
            "success": false,
            "message": format!("Unsupported or disallowed engine identifier '{}'.", engine)
        });
    };

    log(
        "INFO",
        &format!("[INSTALLER] 1-Click installing engine '{}' via {} {:?}", engine, pm_name, args),
    );

    let output = if is_root() {
        let mut cmd = Command::new(&pm_bin);
        if pm_name == "apt-get" {
            cmd.env("DEBIAN_FRONTEND", "noninteractive");
        }
        cmd.args(&args).output()
    } else if let Some(pkexec) = find_binary("pkexec") {
        let mut pk_args = vec![pm_bin.as_str()];
        pk_args.extend(args.iter().copied());
        Command::new(pkexec).args(&pk_args).output()
    } else {
        return json!({
            "success": false,
            "requires_root": true,
            "message": format!("Polkit (`pkexec`) not found. Run: sudo {} {}", pm_name, args.join(" "))
        });
    };

    invalidate_engine_caches();
    match output {
        Ok(out) if out.status.success() => json!({
            "success": true,
            "output": String::from_utf8_lossy(&out.stdout).trim(),
            "message": format!("SUKSES: Engine '{}' installed via {}!", engine, pm_name)
        }),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            json!({
                "success": false,
                "output": if err.is_empty() { stdout.clone() } else { err.clone() },
                "message": format!("Failed installing '{}' via {}: {}", engine, pm_name, if err.is_empty() { stdout } else { err })
            })
        }
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_install_engine_allowlist_and_command_plan() {
        assert_eq!(
            resolve_linux_engine_packages("ntfs", "apt-get").unwrap(),
            vec!["install", "-y", "ntfs-3g", "exfatprogs", "dosfstools"]
        );
        // Arch pacman omits AUR-only `dislocker` because cryptsetup natively handles BitLocker `bitlk`
        assert_eq!(
            resolve_linux_engine_packages("crypto", "pacman").unwrap(),
            vec!["-S", "--noconfirm", "--needed", "cryptsetup"]
        );
        assert!(resolve_linux_engine_packages("bindfs", "apk").is_some());
        assert!(resolve_linux_engine_packages("images", "xbps-install").is_some());
        assert!(resolve_linux_engine_packages("remote", "yum").is_some());
        assert!(resolve_linux_engine_packages("forensics", "apt-get").unwrap().contains(&"ewf-tools"));
        assert!(resolve_linux_engine_packages("qemu", "dnf").is_some());
        assert!(resolve_linux_engine_packages("zfs", "zypper").is_some());
        // Injection attempts MUST be strictly rejected
        assert!(resolve_linux_engine_packages("ntfs; rm -rf /", "apt-get").is_none());
        assert!(resolve_linux_engine_packages("", "apt-get").is_none());
        assert!(resolve_linux_engine_packages("ntfs", "sh").is_none());
    }
}
