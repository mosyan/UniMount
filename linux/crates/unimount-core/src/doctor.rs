//! System Environment Doctor, Per-Partition Health Check & Safe Disk Repair

use crate::config::load_config;
use crate::engines::{detect_distro_id, detect_init_system, find_binary, probe_engines, probe_image_engines};
use crate::linux_disk::{invalidate_partition_cache, resolve_partition};
use crate::logging::log;
use crate::models::HealthResult;
use crate::mount::{
    clear_crash_guard_uuid, is_crash_guarded_uuid, probe_ntfs_rw_safety, unmount_partition,
};
use crate::security::is_root;
use serde_json::{json, Value};
use std::process::Command;

/// Global `unimount doctor` environment diagnostic report.
pub fn system_doctor() -> Value {
    let engines = probe_engines(true);
    let img_engines = probe_image_engines(true);
    let (distro_id, distro_name) = detect_distro_id();
    let init = detect_init_system();

    let mut checks = Vec::new();
    let daemon_running = engines["system_daemon"]["running"].as_bool().unwrap_or(false);
    let daemon_root = engines["system_daemon"]["running_as_root"].as_bool().unwrap_or(false);
    checks.push(json!({
        "name": "Privileged Daemon (unimountd)",
        "ok": daemon_running && daemon_root,
        "detail": if daemon_running { format!("Running (root={}, init={})", daemon_root, init) } else { format!("Stopped (init={})", init) }
    }));
    checks.push(json!({
        "name": "Native Kernel Filesystems (EXT4/Btrfs/XFS/NTFS3/exFAT)",
        "ok": engines["kernel_fs"]["installed"].as_bool().unwrap_or(false),
        "detail": format!(
            "ext4={}, btrfs={}, xfs={}, ntfs3={}, exfat={}",
            engines["kernel_fs"]["ext4"],
            engines["kernel_fs"]["btrfs"],
            engines["kernel_fs"]["xfs"],
            engines["kernel_fs"]["ntfs3"],
            engines["kernel_fs"]["exfat"]
        )
    }));
    checks.push(json!({
        "name": "FUSE3 Layer (/dev/fuse + fusermount3)",
        "ok": engines["fuse3"]["installed"].as_bool().unwrap_or(false),
        "detail": engines["fuse3"]["binary"].as_str().unwrap_or("missing")
    }));
    checks.push(json!({
        "name": "Windows NTFS Engine (ntfs3 / ntfs-3g)",
        "ok": engines["ntfs_engine"]["installed"].as_bool().unwrap_or(false),
        "detail": engines["ntfs_engine"]["binary"].as_str().unwrap_or("missing")
    }));
    checks.push(json!({
        "name": "Unified Crypto Engine (cryptsetup LUKS2/BitLocker/VeraCrypt)",
        "ok": engines["crypto_engine"]["installed"].as_bool().unwrap_or(false),
        "detail": engines["crypto_engine"]["cryptsetup_binary"].as_str().unwrap_or("missing")
    }));
    checks.push(json!({
        "name": "Apple APFS / HFS+ Support",
        "ok": engines["apfs_engine"]["installed"].as_bool().unwrap_or(false) || engines["hfs_engine"]["installed"].as_bool().unwrap_or(false),
        "detail": format!(
            "apfs-fuse={}, libfsapfs={}, hfsprogs={}",
            engines["apfs_engine"]["apfs_fuse_installed"],
            engines["apfs_engine"]["fsapfsmount_installed"],
            engines["hfs_engine"]["hfsprogs_installed"]
        )
    }));
    checks.push(json!({
        "name": "FreeBSD UFS2 Dual-Tier Safe-RW (CRC32C + Micro-FreeBSD Bridge)",
        "ok": engines["ufs_engine"]["installed"].as_bool().unwrap_or(false),
        "detail": format!(
            "tier1_crc32c={}, tier2_bridge={}, accel={}",
            engines["ufs_engine"]["fuse_ufs_ng_capable"],
            engines["ufs_engine"]["freebsd_bridge"]["ready"],
            engines["ufs_engine"]["freebsd_bridge"]["accel"].as_str().unwrap_or("none")
        )
    }));
    checks.push(json!({
        "name": "Cross-OS UID/GID Mapper (Kernel idmap + bindfs)",
        "ok": engines["bindfs_engine"]["idmap_kernel"].as_bool().unwrap_or(false)
            || engines["bindfs_engine"]["installed"].as_bool().unwrap_or(false),
        "detail": format!(
            "kernel_idmap={}, bindfs={}",
            engines["bindfs_engine"]["idmap_kernel"],
            engines["bindfs_engine"]["installed"]
        )
    }));
    let udev_guard = crate::udev_guard::udev_guard_status();
    checks.push(json!({
        "name": "Host udisks2/udev Auto-Mount Guard",
        "ok": udev_guard["udevadm_available"].as_bool().unwrap_or(false),
        "detail": format!(
            "active={}, forensic={}",
            udev_guard["active"],
            udev_guard["forensic_active"]
        )
    }));
    checks.push(json!({
        "name": "Zero-Copy Virtual Disks (losetup + qemu-nbd + qemu-img)",
        "ok": img_engines["losetup"].as_bool().unwrap_or(false),
        "detail": format!("losetup={}, qemu-nbd={}, qemu-img={}", img_engines["losetup"], img_engines["qemu_nbd"], img_engines["qemu_img"])
    }));

    let healthy = checks.iter().take(4).all(|c| c["ok"].as_bool().unwrap_or(false));
    json!({
        "success": true,
        "healthy": healthy,
        "platform": "linux",
        "distro_id": distro_id,
        "distro_name": distro_name,
        "init_system": init,
        "running_as_root": is_root(),
        "checks": checks,
        "engines": engines,
        "image_engines": img_engines,
        "message": if healthy {
            "UniMount Linux environment is healthy and ready."
        } else {
            "Some optional drivers or the root daemon require setup. Run `unimount setup`."
        }
    })
}

/// Non-destructive partition health / dirty-bit / hibernation inspection.
pub fn check_partition_health(id: &str) -> Value {
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "healthy": false, "message": format!("Partition '{}' not found.", id) });
    };

    if is_crash_guarded_uuid(&part.gpt_uuid) {
        // For UFS2 volumes, re-verify live CRC32C health when running as root so a volume
        // repaired in FreeBSD can cleanly clear its Crash-Recovery Guard!
        if part.filesystem == "ufs" && is_root() {
            let ufs = crate::ufs2::inspect_ufs2_health(&part.device_node);
            if ufs.valid_ufs2 && ufs.healthy && ufs.status == "clean" {
                clear_crash_guard_uuid(&part.gpt_uuid);
                log(
                    "INFO",
                    &format!(
                        "[CRASH-GUARD] Cleared guard for {} after live UFS2 CRC32C health verification passed.",
                        part.resolved_name
                    ),
                );
            } else {
                return json!({
                    "success": true,
                    "healthy": false,
                    "clean": false,
                    "hibernated": false,
                    "dirty": true,
                    "status": if ufs.valid_ufs2 { ufs.status.clone() } else { "dirty".to_string() },
                    "ufs2_health": ufs,
                    "message": format!(
                        "{} remains flagged by Crash-Recovery Guard ({}). Run `fsck_ufs -n -f` in FreeBSD before mounting R/W.",
                        part.resolved_name,
                        if ufs.reasons.is_empty() { "unclean unmount".to_string() } else { ufs.reasons.join(", ") }
                    )
                });
            }
        } else {
            let hr = HealthResult {
                healthy: false,
                clean: false,
                hibernated: false,
                dirty: true,
                requires_root: false,
                status: "dirty".to_string(),
                message: format!(
                    "{} was flagged by Crash-Recovery Guard after an unclean shutdown. Run Repair or mount Read-Only.",
                    part.resolved_name
                ),
            };
            return json!({
                "success": true,
                "healthy": hr.healthy,
                "clean": hr.clean,
                "hibernated": hr.hibernated,
                "dirty": hr.dirty,
                "status": hr.status,
                "message": hr.message
            });
        }
    }

    if part.filesystem == "ntfs" {
        if !is_root() {
            return json!({
                "success": true,
                "healthy": part.superblock_state == "clean",
                "clean": part.superblock_state == "clean",
                "requires_root": true,
                "status": part.superblock_state,
                "message": "Root privileges needed for deep NTFS dirty/hibernation probe."
            });
        }
        let (clean, hibernated, msg) = probe_ntfs_rw_safety(&part.device_node);
        return json!({
            "success": true,
            "healthy": clean,
            "clean": clean,
            "hibernated": hibernated,
            "dirty": !clean && !hibernated,
            "status": if clean { "clean" } else if hibernated { "hibernated" } else { "dirty" },
            "message": if msg.is_empty() { format!("{} NTFS volume is clean.", part.resolved_name) } else { msg }
        });
    }

    if part.filesystem == "ufs" {
        if !is_root() {
            return json!({
                "success": true,
                "healthy": part.superblock_state == "clean",
                "clean": part.superblock_state == "clean",
                "dirty": part.superblock_state != "clean",
                "requires_root": true,
                "status": part.superblock_state,
                "message": "Root privileges needed for deep FreeBSD UFS2 CRC32C superblock & cylinder-group health scan."
            });
        }
        let ufs = crate::ufs2::inspect_ufs2_health(&part.device_node);
        if ufs.valid_ufs2 {
            return json!({
                "success": true,
                "healthy": ufs.healthy,
                "clean": ufs.status == "clean",
                "hibernated": false,
                "dirty": !ufs.healthy,
                "status": ufs.status,
                "ufs2_health": ufs,
                "message": if ufs.healthy {
                    format!(
                        "{} UFS2 is CLEAN (fs_ckhash OK, {}/{} CG CRC32C hashes verified, SU+J={}). {}",
                        part.resolved_name, ufs.cgs_scanned, ufs.fs_ncg, ufs.has_suj, ufs.advice
                    )
                } else {
                    format!(
                        "{} UFS2 health FAILED ({}): {}",
                        part.resolved_name,
                        ufs.reasons.join(", "),
                        ufs.advice
                    )
                }
            });
        }
    }

    if matches!(part.filesystem.as_str(), "ext2" | "ext3" | "ext4") {
        if is_root() && !part.mounted {
            if let Some(e2fsck) = find_binary("e2fsck") {
                if let Ok(out) = Command::new(e2fsck).args(["-n", &part.device_node]).output() {
                    let ok = out.status.success();
                    let detail = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return json!({
                        "success": true,
                        "healthy": ok,
                        "clean": ok,
                        "dirty": !ok,
                        "status": if ok { "clean" } else { "dirty" },
                        "message": if ok {
                            format!("{} ({}) passed read-only e2fsck -n check.", part.resolved_name, part.filesystem.to_uppercase())
                        } else {
                            format!("{} has filesystem inconsistencies:\n{}", part.resolved_name, detail)
                        }
                    });
                }
            }
        }
        let clean = part.superblock_state == "clean";
        return json!({
            "success": true,
            "healthy": clean,
            "clean": clean,
            "dirty": !clean,
            "status": part.superblock_state,
            "message": if clean {
                format!("{} superblock state is CLEAN.", part.resolved_name)
            } else {
                format!("{} superblock reports '{}'.", part.resolved_name, part.superblock_state)
            }
        });
    }

    json!({
        "success": true,
        "healthy": true,
        "clean": true,
        "dirty": false,
        "hibernated": false,
        "status": "clean",
        "message": format!("{} ({}) appears healthy.", part.resolved_name, part.filesystem.to_uppercase())
    })
}

/// Safe non-destructive repair (`ntfsfix -d`, `e2fsck -p`, `fsck.exfat -p`, `fsck.vfat -p`, `fsck.hfsplus -f`).
/// Strictly refused if Write-Blocker or Forensic profile is active, or on Host OS drive.
pub fn repair_partition(id: &str) -> Value {
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };

    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!("FORENSIC WRITE-BLOCKER ACTIVE: Refused repair on {} (0-bit write protection).", part.resolved_name)
        });
    }

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("PROTECTED: Offline repair is blocked on live Linux Host OS partition ({}). Use read-only Health check instead.", part.device_node)
        });
    }

    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to run filesystem repair."
        });
    }

    if part.mounted {
        let um = unmount_partition(&part.gpt_uuid, false);
        if um["success"].as_bool() != Some(true) {
            return um;
        }
    }

    // DATA-SAFETY GUARD: Never run `ntfsfix -d` on a hibernated Windows Fast Startup volume
    if part.filesystem == "ntfs" {
        let (_, hibernated, msg) = probe_ntfs_rw_safety(&part.device_node);
        if hibernated {
            return json!({
                "success": false,
                "hibernated": true,
                "message": format!(
                    "ABORTED REPAIR: {} ({})! Boot Windows and perform a full shutdown (`shutdown /s /t 0`) or disable Fast Startup before repairing.",
                    msg, part.resolved_name
                )
            });
        }
    }

    let (tool_name, args): (&str, Vec<&str>) = match part.filesystem.as_str() {
        "ntfs" => ("ntfsfix", vec!["-d", &part.device_node]),
        "ext2" | "ext3" | "ext4" => ("e2fsck", vec!["-p", &part.device_node]),
        "exfat" => ("fsck.exfat", vec!["-p", &part.device_node]),
        "fat32" | "fat16" | "fat12" => ("fsck.vfat", vec!["-p", &part.device_node]),
        "hfs+" | "hfsx" => ("fsck.hfsplus", vec!["-f", &part.device_node]),
        "xfs" => ("xfs_repair", vec![&part.device_node]),
        "ufs" => {
            let ufs = crate::ufs2::inspect_ufs2_health(&part.device_node);
            return json!({
                "success": false,
                "ufs2_health": ufs,
                "message": "SAFETY GUARD: Native FreeBSD UFS2 repair (`fsck_ufs`) is not safely available on Linux. Boot FreeBSD (or single-partition FreeBSD Live ISO in QEMU/KVM), ALWAYS run `fsck_ufs -n -f` (read-only dry-run) first — never blind `fsck_ufs -y` if `DUPS/BAD IN ROOT INODE` appears!"
            });
        }
        other => {
            return json!({
                "success": false,
                "message": format!("Automated repair is not supported for filesystem '{}'.", other)
            });
        }
    };

    let Some(bin) = find_binary(tool_name) else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": format!("Repair tool `{}` is not installed.", tool_name)
        });
    };

    match Command::new(&bin).args(&args).output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(99);
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .trim()
            .to_string();
            // `e2fsck`/`fsck.vfat`/`fsck.exfat` exit 0 = clean, 1 = errors corrected;
            // `ntfsfix`/`xfs_repair`/`fsck.hfsplus` require strict exit 0 for success!
            let ok = if matches!(tool_name, "e2fsck" | "fsck.vfat" | "fsck.exfat") {
                code == 0 || code == 1
            } else {
                code == 0
            };
            if ok {
                clear_crash_guard_uuid(&part.gpt_uuid);
                invalidate_partition_cache();
                log(
                    "INFO",
                    &format!("[REPAIR] SUKSES: {} repaired {} (exit {})", tool_name, part.device_node, code),
                );
            } else {
                log(
                    "ERROR",
                    &format!("[REPAIR] {} failed on {} (exit {}): {}", tool_name, part.device_node, code, combined),
                );
            }
            json!({
                "success": ok,
                "exit_code": code,
                "output": combined,
                "message": if ok {
                    format!("SUKSES: {} completed cleanly on {} (exit {}).", tool_name, part.resolved_name, code)
                } else {
                    format!("{} exited with code {} on {}.", tool_name, code, part.resolved_name)
                }
            })
        }
        Err(e) => json!({ "success": false, "message": format!("Failed executing {}: {}", tool_name, e) }),
    }
}
