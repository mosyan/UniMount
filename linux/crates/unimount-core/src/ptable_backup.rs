//! Partition Table Time-Machine (`sfdisk` / `sgdisk` atomic GPT & MBR snapshots)
//!
//! Linux equivalent of FreeBSD `gpart backup`: captures atomic partition table backups
//! under `/var/lib/unimount/ptable-backups/` (`0600`) prior to rescue/repair operations
//! and allows safe listing & verified restoration (strictly blocking Host OS drives and
//! Forensic Write-Blocker Mode).

use crate::config::atomic_write_mode;
use crate::engines::find_binary;
use crate::linux_disk::{detect_host_os_devices, read_active_mounts};
use crate::logging::{log, system_data_dir};
use crate::security::is_root;
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn ptable_backups_dir() -> PathBuf {
    system_data_dir().join("ptable-backups")
}

/// Normalize a disk or partition device path (`/dev/sda1` -> `/dev/sda`, `/dev/nvme0n1p3` -> `/dev/nvme0n1`,
/// `/dev/mmcblk0p2` -> `/dev/mmcblk0`). Returns `None` if unsafe or invalid.
pub fn resolve_parent_disk_device(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("/dev/") || trimmed.contains("..") {
        return None;
    }
    let kname = trimmed.strip_prefix("/dev/")?;
    if kname.is_empty()
        || !kname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    // Check sysfs partition link first if running on live Linux
    let part_sys = format!("/sys/class/block/{}/partition", kname);
    if Path::new(&part_sys).exists() {
        let dev_dir = Path::new("/sys/class/block").join(kname);
        if let Ok(canon) = fs::canonicalize(&dev_dir) {
            if let Some(parent_name) = canon.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) {
                return Some(format!("/dev/{}", parent_name));
            }
        }
    }
    // Pure string heuristic fallback (also enables deterministic unit testing)
    if (kname.starts_with("nvme") || kname.starts_with("mmcblk") || kname.starts_with("loop"))
        && kname.contains('p')
    {
        if let Some(idx) = kname.rfind('p') {
            if idx > 0 && kname[idx + 1..].chars().all(|c| c.is_ascii_digit()) {
                return Some(format!("/dev/{}", &kname[..idx]));
            }
        }
    } else if (kname.starts_with("sd") || kname.starts_with("vd") || kname.starts_with("hd"))
        && kname.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false)
    {
        let stripped = kname.trim_end_matches(|c: char| c.is_ascii_digit());
        if !stripped.is_empty() {
            return Some(format!("/dev/{}", stripped));
        }
    }
    Some(format!("/dev/{}", kname))
}

/// Capture an atomic GPT/MBR partition table snapshot for `disk_or_part` using `sfdisk -d`
/// (and binary `sgdisk --backup` when `sgdisk` is available).
pub fn backup_partition_table(disk_or_part: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to capture raw partition table snapshot."
        });
    }
    let Some(disk_dev) = resolve_parent_disk_device(disk_or_part) else {
        return json!({
            "success": false,
            "message": format!("Invalid block device path '{}'.", disk_or_part)
        });
    };
    if !Path::new(&disk_dev).exists() {
        return json!({
            "success": false,
            "message": format!("Block device {} does not exist.", disk_dev)
        });
    }

    let dir = ptable_backups_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        return json!({ "success": false, "message": format!("Failed creating backup dir: {}", e) });
    }

    let kname = disk_dev.trim_start_matches("/dev/");
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let mut saved_files = Vec::new();
    let mut errors = Vec::new();

    if let Some(sfdisk) = find_binary("sfdisk") {
        match Command::new(&sfdisk).args(["-d", &disk_dev]).output() {
            Ok(out) if out.status.success() => {
                let dump = String::from_utf8_lossy(&out.stdout).to_string();
                let out_path = dir.join(format!("{}-{}.sfdisk", kname, ts));
                if let Err(e) = atomic_write_mode(&out_path, &dump, 0o600) {
                    errors.push(format!("sfdisk write failed: {}", e));
                } else {
                    saved_files.push(out_path.to_string_lossy().to_string());
                }
            }
            Ok(out) => errors.push(format!(
                "sfdisk -d failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => errors.push(format!("sfdisk error: {}", e)),
        }
    }

    if let Some(sgdisk) = find_binary("sgdisk") {
        let gpt_path = dir.join(format!("{}-{}.gpt", kname, ts));
        let gpt_arg = format!("--backup={}", gpt_path.display());
        if let Ok(out) = Command::new(&sgdisk).args([&gpt_arg, &disk_dev]).output() {
            if out.status.success() && gpt_path.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&gpt_path, fs::Permissions::from_mode(0o600));
                }
                saved_files.push(gpt_path.to_string_lossy().to_string());
            }
        }
    }

    if saved_files.is_empty() {
        return json!({
            "success": false,
            "errors": errors,
            "message": format!("Failed capturing partition table backup for {}: {}", disk_dev, errors.join("; "))
        });
    }

    log(
        "INFO",
        &format!(
            "[PTABLE-BACKUP] Saved partition table snapshot for {} -> {:?}",
            disk_dev, saved_files
        ),
    );
    json!({
        "success": true,
        "disk": disk_dev,
        "files": saved_files,
        "message": format!("SUKSES: Captured partition table Time-Machine snapshot for {} ({} file(s)).", disk_dev, saved_files.len())
    })
}

/// List all saved Partition Table Time-Machine snapshots under `/var/lib/unimount/ptable-backups/`.
pub fn list_partition_table_backups() -> Value {
    let dir = ptable_backups_dir();
    let mut items = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let format = if name.ends_with(".sfdisk") {
                "sfdisk"
            } else if name.ends_with(".gpt") {
                "sgdisk_gpt"
            } else {
                continue;
            };
            items.push(json!({
                "name": name,
                "path": path.to_string_lossy(),
                "format": format,
                "size_bytes": size,
            }));
        }
    }
    items.sort_by(|a, b| {
        b["name"]
            .as_str()
            .unwrap_or("")
            .cmp(a["name"].as_str().unwrap_or(""))
    });
    json!({
        "success": true,
        "directory": dir.to_string_lossy(),
        "backups": items,
        "message": format!("Found {} partition table snapshot(s).", items.len())
    })
}

/// Restore a verified Partition Table Time-Machine snapshot onto a non-Host-OS target disk.
/// Strictly rejects path traversal, Host OS disks, and Forensic Write-Blocker Mode.
pub fn restore_partition_table(backup_file: &str, target_disk: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to restore a partition table snapshot."
        });
    }
    let cfg = crate::config::load_config();
    if cfg.global_settings.mount_profile == "forensic" {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": "FORENSIC GUARD: Partition table restore is strictly blocked in Forensic Write-Blocker Mode."
        });
    }
    let Some(disk_dev) = resolve_parent_disk_device(target_disk) else {
        return json!({ "success": false, "message": format!("Invalid target disk '{}'.", target_disk) });
    };
    let kname = disk_dev.trim_start_matches("/dev/");
    let host_os = detect_host_os_devices(&read_active_mounts());
    if host_os.contains(kname) {
        return json!({
            "success": false,
            "protected": true,
            "message": format!("SECURITY GUARD: Refused restoring partition table onto live Host OS disk {}!", disk_dev)
        });
    }

    let base_dir = match fs::canonicalize(ptable_backups_dir()) {
        Ok(p) => p,
        Err(_) => {
            return json!({ "success": false, "message": "No partition table backup directory found." })
        }
    };
    let candidate = if backup_file.contains('/') {
        PathBuf::from(backup_file)
    } else {
        base_dir.join(backup_file)
    };
    let Ok(canon) = fs::canonicalize(&candidate) else {
        return json!({ "success": false, "message": format!("Backup snapshot '{}' not found.", backup_file) });
    };
    if !canon.starts_with(&base_dir) || !canon.is_file() {
        return json!({
            "success": false,
            "message": "SECURITY GUARD: Refused restore from path outside UniMount ptable-backups directory."
        });
    }

    let name = canon.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.ends_with(".gpt") {
        let Some(sgdisk) = find_binary("sgdisk") else {
            return json!({ "success": false, "missing_engine": true, "message": "`sgdisk` (`gdisk`) is required to restore `.gpt` backups." });
        };
        let load_arg = format!("--load-backup={}", canon.display());
        match Command::new(sgdisk).args([&load_arg, &disk_dev]).output() {
            Ok(out) if out.status.success() => {
                log("WARN", &format!("[PTABLE-RESTORE] Restored GPT snapshot {:?} -> {}", canon, disk_dev));
                json!({ "success": true, "disk": disk_dev, "message": format!("SUKSES: Restored GPT partition table from {} onto {}.", name, disk_dev) })
            }
            Ok(out) => json!({ "success": false, "message": String::from_utf8_lossy(&out.stderr).trim() }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        }
    } else if name.ends_with(".sfdisk") {
        let Some(sfdisk) = find_binary("sfdisk") else {
            return json!({ "success": false, "missing_engine": true, "message": "`sfdisk` is required to restore `.sfdisk` backups." });
        };
        let Ok(dump) = fs::read(&canon) else {
            return json!({ "success": false, "message": "Failed reading backup file." });
        };
        let mut child = match Command::new(sfdisk)
            .args([&disk_dev])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return json!({ "success": false, "message": e.to_string() }),
        };
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(&dump);
        }
        match child.wait_with_output() {
            Ok(out) if out.status.success() => {
                log("WARN", &format!("[PTABLE-RESTORE] Restored sfdisk snapshot {:?} -> {}", canon, disk_dev));
                json!({ "success": true, "disk": disk_dev, "message": format!("SUKSES: Restored partition table from {} onto {}.", name, disk_dev) })
            }
            Ok(out) => json!({ "success": false, "message": String::from_utf8_lossy(&out.stderr).trim() }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        }
    } else {
        json!({ "success": false, "message": "Unsupported backup snapshot format (expected .sfdisk or .gpt)." })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_parent_disk_device() {
        assert_eq!(resolve_parent_disk_device("/dev/sda1").as_deref(), Some("/dev/sda"));
        assert_eq!(resolve_parent_disk_device("/dev/nvme0n1p3").as_deref(), Some("/dev/nvme0n1"));
        assert_eq!(resolve_parent_disk_device("/dev/mmcblk0p2").as_deref(), Some("/dev/mmcblk0"));
        assert_eq!(resolve_parent_disk_device("/dev/vdb").as_deref(), Some("/dev/vdb"));
        assert!(resolve_parent_disk_device("/etc/passwd").is_none());
        assert!(resolve_parent_disk_device("/dev/../etc/shadow").is_none());
    }
}
