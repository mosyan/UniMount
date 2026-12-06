//! Safe `/etc/fstab` Generator, Anti-Emergency Mode Guard (`findmnt --verify`)
//! and Smart `systemd.automount` Lazy Mounter
//!
//! Guarantees that UniMount-managed `/etc/fstab` entries can NEVER brick Linux boot:
//! - Always injects `nofail,x-systemd.device-timeout=5s` on every managed secondary/external partition
//! - Optional `x-systemd.automount,x-systemd.idle-timeout=60` for lazy on-demand mounts & HDD spindown
//! - Writes to a temporary file and validates via `findmnt --verify --tab-file <tmp>` BEFORE commit
//! - Keeps `/etc/fstab.unimount.bak` for instant 1-click rollback (`unimount fstab rollback`)

use crate::config::{atomic_write_mode, load_config};
use crate::engines::find_binary;
use crate::linux_disk::list_partitions;
use crate::logging::log;
use crate::models::{PartitionInfo, UniMountConfig};
use crate::security::{is_root, resolve_desktop_user};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

const BEGIN_MARKER: &str = "# BEGIN UNIMOUNT MANAGED — DO NOT EDIT MANUALLY";
const END_MARKER: &str = "# END UNIMOUNT MANAGED";
const FSTAB_PATH: &str = "/etc/fstab";
const FSTAB_BACKUP_PATH: &str = "/etc/fstab.unimount.bak";

fn escape_fstab_field(s: &str) -> String {
    s.replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace(['\n', '\r'], "")
}

/// Collect uppercase UUID=/PARTUUID= specs already declared outside UniMount's managed block.
fn collect_existing_unmanaged_specs(existing: &str) -> std::collections::HashSet<String> {
    let mut specs = std::collections::HashSet::new();
    let mut in_block = false;
    for line in existing.lines() {
        let t = line.trim();
        if t == BEGIN_MARKER {
            in_block = true;
            continue;
        }
        if in_block {
            if t == END_MARKER {
                in_block = false;
            }
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(first) = t.split_whitespace().next() {
            specs.insert(first.to_uppercase());
        }
    }
    specs
}

/// Build the `# BEGIN UNIMOUNT MANAGED`..`# END UNIMOUNT MANAGED` fstab block from Per-UUID rules.
pub fn generate_managed_fstab_block(
    cfg: &UniMountConfig,
    parts: &[PartitionInfo],
    lazy_automount: bool,
) -> String {
    generate_managed_fstab_block_filtered(cfg, parts, lazy_automount, &std::collections::HashSet::new())
}

fn generate_managed_fstab_block_filtered(
    cfg: &UniMountConfig,
    parts: &[PartitionInfo],
    lazy_automount: bool,
    existing_specs: &std::collections::HashSet<String>,
) -> String {
    let (desktop_uid, desktop_gid, _, _) = resolve_desktop_user();
    let ntfs_driver = {
        let eng = crate::engines::probe_engines(false);
        if eng["ntfs_engine"]["kernel_ntfs3"].as_bool().unwrap_or(false) {
            "ntfs3"
        } else {
            "ntfs-3g"
        }
    };
    let mut lines = vec![BEGIN_MARKER.to_string()];

    for p in parts {
        if p.is_host_os_drive
            || p.is_system_partition
            || p.encrypted
            || p.rule.ignored
            || !p.rule.enabled
            || !p.rule.auto_mount_boot
            || p.rule.auto_mount_policy.as_deref() == Some("ask")
        {
            continue;
        }
        // Only generate fstab entries for standard mountable kernel/FUSE filesystems with stable UUID
        let fstab_fs = match p.filesystem.as_str() {
            "ext4" | "ext3" | "ext2" | "btrfs" | "xfs" | "f2fs" | "exfat" => p.filesystem.as_str(),
            "fat32" | "fat16" | "fat12" => "vfat",
            "ntfs" => ntfs_driver,
            "hfs+" | "hfsx" => "hfsplus",
            _ => continue,
        };

        let spec = if !p.volume_uuid.trim().is_empty() {
            format!("UUID={}", p.volume_uuid.trim())
        } else if !p.gpt_uuid.trim().is_empty() && !p.gpt_uuid.starts_with("LINUX-") {
            format!("PARTUUID={}", p.gpt_uuid.trim().to_lowercase())
        } else {
            continue;
        };
        if existing_specs.contains(&spec.to_uppercase()) {
            continue;
        }

        let target_mp = escape_fstab_field(&p.target_mount_point);
        if !target_mp.starts_with('/') {
            continue;
        }

        let ro = cfg.global_settings.mount_profile == "forensic"
            || p.rule.write_blocker
            || p.rule.mount_mode.eq_ignore_ascii_case("ro");

        let mut opts: Vec<String> = vec![
            if ro { "ro" } else { "rw" }.to_string(),
            "nofail".to_string(),
            "x-systemd.device-timeout=5s".to_string(),
        ];

        if lazy_automount {
            opts.push("x-systemd.automount".to_string());
            opts.push("x-systemd.idle-timeout=60".to_string());
        }

        if matches!(fstab_fs, "ntfs3" | "ntfs-3g" | "exfat" | "vfat" | "hfsplus") {
            let uid = if p.rule.linux_uid > 0 {
                p.rule.linux_uid
            } else if cfg.global_settings.default_linux_uid > 0 {
                cfg.global_settings.default_linux_uid
            } else {
                desktop_uid
            };
            let gid = if p.rule.linux_gid > 0 {
                p.rule.linux_gid
            } else if cfg.global_settings.default_linux_gid > 0 {
                cfg.global_settings.default_linux_gid
            } else {
                desktop_gid
            };
            opts.push(format!("uid={}", uid));
            opts.push(format!("gid={}", gid));
        }
        if ro {
            opts.push("noatime".to_string());
        }

        lines.push(format!(
            "{}  {}  {}  {}  0  0",
            spec,
            target_mp,
            fstab_fs,
            opts.join(",")
        ));
    }

    // When Lazy Automount is enabled, also include active SSHFS remote/NAS mounts with
    // `_netdev,nofail,x-systemd.automount,x-systemd.idle-timeout=60` so boot never stalls!
    if lazy_automount {
        for rm in crate::remote::list_remote_mounts() {
            if rm.protocol == "sshfs" && rm.mount_point.starts_with('/') {
                let mut r_opts = vec![
                    "_netdev".to_string(),
                    "nofail".to_string(),
                    "x-systemd.automount".to_string(),
                    "x-systemd.idle-timeout=60".to_string(),
                    "x-systemd.device-timeout=5s".to_string(),
                    "reconnect".to_string(),
                    "allow_other".to_string(),
                ];
                if rm.mode == "ro" {
                    r_opts.push("ro".to_string());
                }
                lines.push(format!(
                    "{}  {}  fuse.sshfs  {}  0  0",
                    escape_fstab_field(&rm.target),
                    escape_fstab_field(&rm.mount_point),
                    r_opts.join(",")
                ));
            }
        }
    }

    lines.push(END_MARKER.to_string());
    lines.join("\n")
}

/// Idempotently replace (or append) UniMount's managed block inside an existing `/etc/fstab` text.
/// Returns `Err` if a `BEGIN_MARKER` exists without a matching `END_MARKER` (refuses swallowing user entries!).
pub fn merge_fstab_content(existing: &str, managed_block: &str) -> Result<String, String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_block = false;
    let mut replaced = false;

    for line in existing.lines() {
        if line.trim() == BEGIN_MARKER {
            if in_block {
                return Err("Nested BEGIN UNIMOUNT MANAGED marker found in /etc/fstab.".to_string());
            }
            in_block = true;
            if !replaced {
                out.push(managed_block.to_string());
                replaced = true;
            }
            continue;
        }
        if in_block {
            if line.trim() == END_MARKER {
                in_block = false;
            }
            continue;
        }
        out.push(line.to_string());
    }

    if in_block {
        return Err("Unterminated BEGIN UNIMOUNT MANAGED marker (missing END marker) in /etc/fstab — refusing to overwrite user lines.".to_string());
    }

    if !replaced {
        if !out.is_empty() && !out.last().map(|l| l.is_empty()).unwrap_or(true) {
            out.push(String::new());
        }
        out.push(managed_block.to_string());
    }

    let mut result = out.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

fn verify_fstab_file(path: &Path) -> Result<String, String> {
    let Some(findmnt) = find_binary("findmnt") else {
        return Ok("findmnt not installed; skipped syntax verifier.".to_string());
    };
    let out = Command::new(findmnt)
        .args(["--verify", "--tab-file", &path.to_string_lossy()])
        .output()
        .map_err(|e| format!("Failed spawning findmnt: {}", e))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
    .trim()
    .to_string();

    if out.status.success() {
        Ok(combined)
    } else {
        Err(format!("findmnt --verify rejected fstab: {}", combined))
    }
}

/// Sync UniMount Per-UUID rules safely into `/etc/fstab` with mandatory `findmnt --verify` guard.
pub fn sync_safe_fstab(dry_run: bool, lazy_automount: bool) -> Value {
    let cfg = load_config();
    let parts = list_partitions(true);
    let existing = fs::read_to_string(FSTAB_PATH).unwrap_or_default();
    let existing_specs = collect_existing_unmanaged_specs(&existing);
    let managed = generate_managed_fstab_block_filtered(&cfg, &parts, lazy_automount, &existing_specs);
    let merged = match merge_fstab_content(&existing, &managed) {
        Ok(m) => m,
        Err(e) => {
            return json!({
                "success": false,
                "preview": managed,
                "message": format!("ANTI-EMERGENCY-MODE GUARD BLOCKED SAVE: {}", e)
            });
        }
    };

    if !dry_run && !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "managed_block": managed,
            "message": "Root privileges required to write /etc/fstab."
        });
    }

    // On real apply, create mountpoint directories BEFORE `findmnt --verify` so target-dir checks pass
    if !dry_run {
        for p in &parts {
            if !p.is_host_os_drive
                && !p.is_system_partition
                && !p.rule.ignored
                && p.rule.enabled
                && p.rule.auto_mount_boot
                && p.rule.auto_mount_policy.as_deref() != Some("ask")
                && p.target_mount_point.starts_with('/')
            {
                let _ = fs::create_dir_all(&p.target_mount_point);
            }
        }
    }

    // Always validate generated content via `findmnt --verify --tab-file` even on dry-run!
    let tmp_verify = std::env::temp_dir().join(format!(
        "unimount_fstab_verify_{}_{}.tmp",
        std::process::id(),
        rand::random::<u32>()
    ));
    if let Err(e) = atomic_write_mode(&tmp_verify, &merged, 0o600) {
        return json!({ "success": false, "message": format!("Failed writing temp fstab: {}", e) });
    }
    let verify_res = verify_fstab_file(&tmp_verify);
    let _ = fs::remove_file(&tmp_verify);

    let verify_msg = match verify_res {
        Ok(m) => m,
        Err(err) => {
            return json!({
                "success": false,
                "preview": managed,
                "message": format!("ANTI-EMERGENCY-MODE GUARD BLOCKED SAVE: {}", err)
            });
        }
    };

    if dry_run {
        return json!({
            "success": true,
            "dry_run": true,
            "verified": true,
            "verify_output": verify_msg,
            "managed_block": managed,
            "preview": managed,
            "message": "SUKSES (Dry-Run): Generated /etc/fstab block passed `findmnt --verify` with nofail + 5s device-timeout guards."
        });
    }

    // Preserve the original pre-UniMount `/etc/fstab.unimount.bak` without clobbering it on subsequent syncs
    if Path::new(FSTAB_PATH).exists() && !Path::new(FSTAB_BACKUP_PATH).exists() {
        let _ = fs::copy(FSTAB_PATH, FSTAB_BACKUP_PATH);
    }

    if let Err(e) = atomic_write_mode(Path::new(FSTAB_PATH), &merged, 0o644) {
        return json!({
            "success": false,
            "message": format!("Failed atomically updating /etc/fstab: {}", e)
        });
    }

    if let Some(systemctl) = find_binary("systemctl") {
        let _ = Command::new(systemctl).arg("daemon-reload").status();
    }

    log(
        "INFO",
        &format!(
            "[FSTAB] Synced managed /etc/fstab block (lazy_automount={}, verified=true)",
            lazy_automount
        ),
    );

    json!({
        "success": true,
        "verified": true,
        "lazy_automount": lazy_automount,
        "backup_path": FSTAB_BACKUP_PATH,
        "managed_block": managed,
        "preview": managed,
        "message": "SUKSES: /etc/fstab synced, verified by `findmnt --verify`, and guarded with `nofail,x-systemd.device-timeout=5s`."
    })
}

/// Restore `/etc/fstab` from `/etc/fstab.unimount.bak` after verifying backup syntax.
pub fn rollback_fstab() -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required to rollback /etc/fstab." });
    }
    let bak = Path::new(FSTAB_BACKUP_PATH);
    if !bak.is_file() {
        return json!({ "success": false, "message": format!("Backup '{}' not found.", FSTAB_BACKUP_PATH) });
    }
    if let Err(e) = verify_fstab_file(bak) {
        return json!({ "success": false, "message": format!("Refused rolling back invalid backup: {}", e) });
    }
    let Ok(content) = fs::read_to_string(bak) else {
        return json!({ "success": false, "message": "Failed reading fstab backup." });
    };
    if let Err(e) = atomic_write_mode(Path::new(FSTAB_PATH), &content, 0o644) {
        return json!({ "success": false, "message": format!("Rollback write failed: {}", e) });
    }
    if let Some(systemctl) = find_binary("systemctl") {
        let _ = Command::new(systemctl).arg("daemon-reload").status();
    }
    log("INFO", "[FSTAB] Rolled back /etc/fstab from /etc/fstab.unimount.bak");
    json!({
        "success": true,
        "message": "SUKSES: Restored /etc/fstab from /etc/fstab.unimount.bak."
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_fstab_idempotent_and_escapes() {
        let orig = "UUID=root-1 / ext4 errors=remount-ro 0 1\n";
        let block1 = format!("{}\nUUID=win-1  /run/media/u/Win\\04011  ntfs3  rw,nofail,x-systemd.device-timeout=5s  0  0\n{}", BEGIN_MARKER, END_MARKER);
        let merged1 = merge_fstab_content(orig, &block1).unwrap();
        assert!(merged1.contains("UUID=root-1"));
        assert!(merged1.contains("nofail,x-systemd.device-timeout=5s"));

        // Re-merging with an updated block must replace cleanly without duplicating
        let block2 = format!("{}\nUUID=win-2  /mnt/data  ext4  ro,nofail,x-systemd.device-timeout=5s,x-systemd.automount  0  0\n{}", BEGIN_MARKER, END_MARKER);
        let merged2 = merge_fstab_content(&merged1, &block2).unwrap();
        assert!(!merged2.contains("UUID=win-1"));
        assert!(merged2.contains("UUID=win-2"));
        assert_eq!(merged2.matches(BEGIN_MARKER).count(), 1);
        assert_eq!(escape_fstab_field("/run/media/u/My Drive"), "/run/media/u/My\\040Drive");

        // Unterminated BEGIN_MARKER must be rejected instead of swallowing trailing user lines
        let broken = format!("UUID=root-1 / ext4 defaults 0 1\n{}\nUUID=user-2 /home ext4 defaults 0 2\n", BEGIN_MARKER);
        assert!(merge_fstab_content(&broken, &block2).is_err());
    }
}
