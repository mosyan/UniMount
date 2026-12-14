//! OpenZFS & FreeBSD Boot Environment (`bectl`) Deep Integration:
//! - Safe foreign pool import with `zpool import -R /var/run/unimount/zfs/<pool> -N` (altroot anti-collision)
//! - 1-Click `zpool checkpoint` before R/W operations + rewind/discard safety net
//! - Degraded Pool Rescue import (`zpool import -f -F -X -m -o readonly=on`)
//! - `bectl list -H` Boot Environment inspector & safe R/O mount/unmount
//! - Non-root dataset delegation (`zfs allow`)

use crate::logging::log;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootEnvironment {
    pub name: String,
    pub active: String,
    pub mountpoint: String,
    pub space: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZfsDatasetInfo {
    pub name: String,
    pub used: u64,
    pub available: u64,
    pub referenced: u64,
    pub mountpoint: String,
    pub canmount: String,
    pub encryption: String,
    pub keystatus: String,
}

fn validate_pool_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err("Invalid ZFS pool name length.".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!("Unsafe ZFS pool name '{}'.", name));
    }
    Ok(())
}

pub fn parse_bectl_list(output: &str) -> Vec<BootEnvironment> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() >= 5 {
            out.push(BootEnvironment {
                name: cols[0].trim().to_string(),
                active: cols[1].trim().to_string(),
                mountpoint: cols[2].trim().to_string(),
                space: cols[3].trim().to_string(),
                created: cols[4].trim().to_string(),
            });
        } else {
            let ws: Vec<&str> = trimmed.split_whitespace().collect();
            if ws.len() >= 5 {
                out.push(BootEnvironment {
                    name: ws[0].to_string(),
                    active: ws[1].to_string(),
                    mountpoint: ws[2].to_string(),
                    space: ws[3].to_string(),
                    created: ws[4..].join(" "),
                });
            }
        }
    }
    out
}

pub fn parse_zfs_datasets(output: &str) -> Vec<ZfsDatasetInfo> {
    let mut out = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 8 {
            out.push(ZfsDatasetInfo {
                name: cols[0].to_string(),
                used: cols[1].parse().unwrap_or(0),
                available: cols[2].parse().unwrap_or(0),
                referenced: cols[3].parse().unwrap_or(0),
                mountpoint: cols[4].to_string(),
                canmount: cols[5].to_string(),
                encryption: cols[6].to_string(),
                keystatus: cols[7].to_string(),
            });
        }
    }
    out
}

/// List all ZFS datasets on the host with machine-readable properties (`zfs list -Hp`).
pub fn list_zfs_datasets() -> Value {
    match Command::new("/sbin/zfs")
        .args([
            "list",
            "-Hp",
            "-o",
            "name,used,avail,refer,mountpoint,canmount,encryption,keystatus",
        ])
        .output()
    {
        Ok(o) if o.status.success() => {
            let datasets = parse_zfs_datasets(&String::from_utf8_lossy(&o.stdout));
            json!({ "success": true, "datasets": datasets })
        }
        Ok(o) => json!({
            "success": false,
            "datasets": [],
            "message": String::from_utf8_lossy(&o.stderr).trim()
        }),
        Err(e) => json!({ "success": false, "datasets": [], "message": e.to_string() }),
    }
}

/// Safely import a foreign ZFS pool using `-R /var/run/unimount/zfs/<pool> -N` (altroot + no auto-mount)
/// so foreign `/` or `/usr` datasets can NEVER overwrite the running host OS!
/// Supports `rescue_mode` (`-f -F -X -m -o readonly=on`) and `create_checkpoint` before R/W access.
pub fn import_pool_altroot(
    pool: &str,
    read_only: bool,
    rescue_mode: bool,
    create_checkpoint: bool,
) -> Value {
    if let Err(e) = validate_pool_name(pool) {
        return json!({ "success": false, "message": e });
    }
    let altroot = format!("/var/run/unimount/zfs/{}", pool);
    if let Err(e) = fs::create_dir_all(&altroot) {
        return json!({ "success": false, "message": format!("mkdir {} failed: {}", altroot, e) });
    }

    let mut args = vec!["import".to_string(), "-R".to_string(), altroot.clone(), "-N".to_string()];
    if rescue_mode {
        args.extend([
            "-f".to_string(),
            "-F".to_string(),
            "-X".to_string(),
            "-m".to_string(),
            "-o".to_string(),
            "readonly=on".to_string(),
        ]);
    } else if read_only {
        args.extend(["-o".to_string(), "readonly=on".to_string()]);
    }
    args.push(pool.to_string());

    match Command::new("/sbin/zpool").args(&args).output() {
        Ok(o) if o.status.success() => {
            let mut checkpoint_created = false;
            if create_checkpoint && !read_only && !rescue_mode {
                if let Ok(cp) = Command::new("/sbin/zpool")
                    .args(["checkpoint", pool])
                    .output()
                {
                    checkpoint_created = cp.status.success();
                }
            }
            log(
                "INFO",
                &format!(
                    "Imported ZFS pool {} safely under altroot {} (ro={}, rescue={}, checkpoint={})",
                    pool, altroot, read_only, rescue_mode, checkpoint_created
                ),
            );
            json!({
                "success": true,
                "pool": pool,
                "altroot": altroot,
                "read_only": read_only || rescue_mode,
                "rescue_mode": rescue_mode,
                "checkpoint_created": checkpoint_created,
                "message": format!("Safely imported ZFS pool '{}' under isolated altroot {} (-N).", pool, altroot)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("zpool import {} failed: {}", pool, String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Create, discard, or rewind a `zpool checkpoint` safety net.
pub fn zpool_checkpoint_action(pool: &str, mode: &str) -> Value {
    if let Err(e) = validate_pool_name(pool) {
        return json!({ "success": false, "message": e });
    }
    let args: Vec<&str> = match mode {
        "create" => vec!["checkpoint", pool],
        "discard" => vec!["checkpoint", "-d", pool],
        "rewind" => vec!["import", "--rewind-to-checkpoint", pool],
        _ => {
            return json!({
                "success": false,
                "message": format!("Unsupported checkpoint mode '{}'. Use create|discard|rewind.", mode)
            })
        }
    };
    match Command::new("/sbin/zpool").args(&args).output() {
        Ok(o) if o.status.success() => {
            log("INFO", &format!("zpool checkpoint {} on {}", mode, pool));
            json!({
                "success": true,
                "pool": pool,
                "mode": mode,
                "message": format!("zpool checkpoint '{}' succeeded for pool '{}'.", mode, pool)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("zpool checkpoint {} failed: {}", mode, String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// List FreeBSD Boot Environments via `bectl list -H`.
pub fn bectl_list() -> Value {
    match Command::new("/sbin/bectl").args(["list", "-H"]).output() {
        Ok(o) if o.status.success() => {
            let bes = parse_bectl_list(&String::from_utf8_lossy(&o.stdout));
            json!({ "success": true, "boot_environments": bes })
        }
        Ok(o) => json!({
            "success": false,
            "boot_environments": [],
            "message": String::from_utf8_lossy(&o.stderr).trim()
        }),
        Err(e) => json!({ "success": false, "boot_environments": [], "message": e.to_string() }),
    }
}

/// Mount or unmount a FreeBSD Boot Environment via `bectl mount` / `bectl umount`.
pub fn bectl_mount_action(be_name: &str, unmount: bool) -> Value {
    if let Err(e) = validate_pool_name(be_name) {
        return json!({ "success": false, "message": e });
    }
    let args: Vec<&str> = if unmount {
        vec!["umount", be_name]
    } else {
        vec!["mount", be_name]
    };
    match Command::new("/sbin/bectl").args(&args).output() {
        Ok(o) if o.status.success() => {
            let mp = String::from_utf8_lossy(&o.stdout).trim().to_string();
            json!({
                "success": true,
                "boot_environment": be_name,
                "mount_point": mp,
                "message": if unmount {
                    format!("Unmounted Boot Environment '{}'.", be_name)
                } else {
                    format!("Mounted Boot Environment '{}' at {}.", be_name, mp)
                }
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("bectl failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Delegate non-root mount/unmount permissions on a ZFS dataset (`zfs allow -u <user> mount,unmount <dataset>`).
pub fn zfs_allow_user(dataset: &str, user: &str) -> Value {
    if dataset.is_empty() || user.is_empty() || !user.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return json!({ "success": false, "message": "Invalid dataset or username." });
    }
    match Command::new("/sbin/zfs")
        .args(["allow", "-u", user, "mount,unmount", dataset])
        .output()
    {
        Ok(o) if o.status.success() => json!({
            "success": true,
            "dataset": dataset,
            "user": user,
            "message": format!("Delegated mount,unmount on '{}' to user '{}'.", dataset, user)
        }),
        Ok(o) => json!({
            "success": false,
            "message": format!("zfs allow failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bectl_list() {
        let sample = "default\tNR\t/\t12.4G\t2026-10-01 12:00\n15.0-backup\t-\t-\t842M\t2026-11-15 08:30\n";
        let bes = parse_bectl_list(sample);
        assert_eq!(bes.len(), 2);
        assert_eq!(bes[0].name, "default");
        assert_eq!(bes[0].active, "NR");
        assert_eq!(bes[0].mountpoint, "/");
        assert_eq!(bes[1].name, "15.0-backup");
    }

    #[test]
    fn test_parse_zfs_datasets() {
        let sample = "zroot/ROOT/default\t123456\t987654\t123456\t/\tnoauto\taes-256-gcm\tavailable\n";
        let ds = parse_zfs_datasets(sample);
        assert_eq!(ds.len(), 1);
        assert_eq!(ds[0].name, "zroot/ROOT/default");
        assert_eq!(ds[0].canmount, "noauto");
        assert_eq!(ds[0].encryption, "aes-256-gcm");
    }
}
