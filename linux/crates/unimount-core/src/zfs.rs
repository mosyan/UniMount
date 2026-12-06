//! OpenZFS Native Encryption & Boot Environment Inspector (ZFSBootMenu / Ubuntu ZSys)
//!
//! Detects ZFS datasets with `canmount=noauto` and native encryption (`keystatus=unavailable`),
//! unlocks keys strictly via `stdin` pipe (zero `argv` exposure + memory zeroization),
//! and mounts Boot Environment dataset hierarchies in parent-before-child order.

use crate::engines::find_binary;
use crate::linux_disk::{default_mount_base, invalidate_partition_cache};
use crate::logging::log;
use crate::naming::sanitize_volume_name;
use crate::security::{is_root, zeroize_string};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZfsDatasetInfo {
    pub name: String,
    pub mounted: bool,
    pub mountpoint: String,
    pub canmount: String,
    pub encryption: String,
    pub keystatus: String,
    pub is_boot_env: bool,
    pub locked: bool,
}

/// Parse `zfs list -H -o name,mounted,mountpoint,canmount,encryption,keystatus` TSV output.
pub fn parse_zfs_list_output(stdout: &str) -> Vec<ZfsDatasetInfo> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let name = cols[0].trim().to_string();
        let mounted = cols[1].trim() == "yes";
        let mountpoint = cols[2].trim().to_string();
        let canmount = cols[3].trim().to_string();
        let encryption = cols[4].trim().to_string();
        let keystatus = cols[5].trim().to_string();
        let is_boot_env = canmount == "noauto"
            && (name.contains("/ROOT/") || mountpoint == "/" || name.contains("/boot"));
        let locked = encryption != "off" && encryption != "-" && keystatus == "unavailable";
        out.push(ZfsDatasetInfo {
            name,
            mounted,
            mountpoint,
            canmount,
            encryption,
            keystatus,
            is_boot_env,
            locked,
        });
    }
    out
}

/// Enumerate all imported OpenZFS datasets including Boot Environments & locked native encryption datasets.
pub fn list_zfs_datasets() -> Value {
    let Some(zfs) = find_binary("zfs") else {
        return json!({
            "success": true,
            "installed": false,
            "datasets": [],
            "message": "OpenZFS (`zfs`) is not installed."
        });
    };
    let Ok(out) = Command::new(zfs)
        .args([
            "list",
            "-H",
            "-o",
            "name,mounted,mountpoint,canmount,encryption,keystatus",
        ])
        .output()
    else {
        return json!({ "success": false, "datasets": [], "message": "Failed executing zfs list." });
    };
    if !out.status.success() {
        return json!({
            "success": true,
            "installed": true,
            "datasets": [],
            "message": String::from_utf8_lossy(&out.stderr).trim()
        });
    }
    let datasets = parse_zfs_list_output(&String::from_utf8_lossy(&out.stdout));
    json!({
        "success": true,
        "installed": true,
        "datasets": datasets,
        "message": format!("Found {} OpenZFS dataset(s).", datasets.len())
    })
}

fn is_valid_zfs_dataset(name: &str) -> bool {
    let s = name.trim();
    !s.is_empty()
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | ':'))
}

fn load_zfs_key_stdin(zfs_bin: &str, dataset: &str, passphrase: &str) -> Result<(), String> {
    let mut child = Command::new(zfs_bin)
        .args(["load-key", dataset])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(passphrase.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Unlock native ZFS encryption key (via stdin pipe) and mount a Boot Environment / dataset hierarchy
/// safely under UniMount's mount base without conflicting with the live Host OS root `/`.
pub fn unlock_and_mount_zfs_hierarchy(
    root_dataset: &str,
    mut passphrase: String,
    readonly: bool,
) -> Value {
    let res = unlock_and_mount_zfs_inner(root_dataset, &passphrase, readonly);
    zeroize_string(&mut passphrase);
    res
}

fn unlock_and_mount_zfs_inner(root_dataset: &str, passphrase: &str, readonly: bool) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required for ZFS load-key & Boot Environment mount."
        });
    }
    let ds = root_dataset.trim();
    if !is_valid_zfs_dataset(ds) {
        return json!({ "success": false, "message": format!("Invalid ZFS dataset name '{}'.", ds) });
    }
    let Some(zfs) = find_binary("zfs") else {
        return json!({ "success": false, "missing_engine": true, "message": "OpenZFS (`zfs`) is not installed." });
    };

    let list_val = list_zfs_datasets();
    let all_ds: Vec<ZfsDatasetInfo> = serde_json::from_value(list_val["datasets"].clone()).unwrap_or_default();
    let mut targets: Vec<ZfsDatasetInfo> = all_ds
        .into_iter()
        .filter(|d| d.name == ds || d.name.starts_with(&format!("{}/", ds)))
        .collect();
    if targets.is_empty() {
        return json!({ "success": false, "message": format!("ZFS dataset '{}' not found (import pool first).", ds) });
    }
    // Sort shallowest parent dataset before child datasets
    targets.sort_by_key(|d| d.name.matches('/').count());

    // 1. Load encryption keys for any locked datasets in the hierarchy
    for d in &targets {
        if d.locked {
            if passphrase.is_empty() {
                return json!({
                    "success": false,
                    "requires_password": true,
                    "message": format!("ZFS dataset '{}' is encrypted (keystatus=unavailable). Provide passphrase.", d.name)
                });
            }
            if let Err(e) = load_zfs_key_stdin(&zfs, &d.name, passphrase) {
                return json!({
                    "success": false,
                    "message": format!("zfs load-key failed on '{}': {}", d.name, e)
                });
            }
        }
    }

    let cfg = crate::config::load_config();
    let effective_ro = readonly || cfg.global_settings.mount_profile == "forensic";

    // 2. Mount hierarchy safely under `<mount_base>/ZFS_<sanitized_root>` (never colliding with host `/`)
    let base_dir = default_mount_base().join(format!("ZFS_{}", sanitize_volume_name(&ds.replace('/', "_"))));
    let _ = fs::create_dir_all(&base_dir);
    let mut mounted_paths = Vec::new();
    let mut errors = Vec::new();

    for d in &targets {
        if d.mounted || d.canmount == "off" || d.mountpoint == "none" || d.mountpoint == "legacy" {
            continue;
        }
        // Reject path traversal in ZFS mountpoint property
        if std::path::Path::new(&d.mountpoint)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            errors.push(format!("Blocked unsafe mountpoint '{}' on {}", d.mountpoint, d.name));
            continue;
        }
        let rel = if d.mountpoint == "/" {
            String::new()
        } else {
            d.mountpoint.trim_start_matches('/').to_string()
        };
        let target_mp = if rel.is_empty() {
            base_dir.clone()
        } else {
            base_dir.join(&rel)
        };
        let _ = fs::create_dir_all(&target_mp);
        let mp_str = target_mp.to_string_lossy().to_string();
        let opts = if effective_ro { "zfsutil,ro" } else { "zfsutil,rw" };

        // CRITICAL: NEVER fall back to bare `zfs mount <name>`, which would mount a foreign BE
        // directly over the live Host OS root `/`! Always mount explicitly inside `base_dir`.
        match Command::new("mount")
            .args(["-t", "zfs", "-o", opts, &d.name, &mp_str])
            .output()
        {
            Ok(o) if o.status.success() => {
                mounted_paths.push(format!("{} -> {}", d.name, mp_str));
            }
            Ok(o) => {
                errors.push(format!("{}: {}", d.name, String::from_utf8_lossy(&o.stderr).trim()));
            }
            Err(e) => errors.push(format!("{}: {}", d.name, e)),
        }
    }

    if mounted_paths.is_empty() {
        let _ = fs::remove_dir(&base_dir);
        return json!({
            "success": false,
            "errors": errors,
            "message": format!(
                "Failed mounting ZFS hierarchy '{}': {}",
                ds,
                if errors.is_empty() { "no mountable datasets".to_string() } else { errors.join("; ") }
            )
        });
    }

    invalidate_partition_cache();
    log(
        "INFO",
        &format!(
            "[ZFS] Mounted ZFS hierarchy '{}' ({} dataset(s)) at {:?}",
            ds,
            mounted_paths.len(),
            base_dir
        ),
    );
    json!({
        "success": true,
        "mount_point": base_dir.to_string_lossy(),
        "mounted_datasets": mounted_paths,
        "message": format!(
            "SUKSES: Unlocked & mounted ZFS hierarchy '{}' ({} dataset(s)) at {}",
            ds,
            mounted_paths.len(),
            base_dir.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_zfs_list_output() {
        let sample = "\
rpool/ROOT/ubuntu\tno\t/\tnoauto\taes-256-gcm\tunavailable
rpool/ROOT/ubuntu/var\tno\t/var\tnoauto\taes-256-gcm\tunavailable
tank/data\tyes\t/tank/data\ton\toff\t-
";
        let ds = parse_zfs_list_output(sample);
        assert_eq!(ds.len(), 3);
        assert!(ds[0].is_boot_env);
        assert!(ds[0].locked);
        assert!(!ds[2].locked);
        assert!(ds[2].mounted);
    }
}
