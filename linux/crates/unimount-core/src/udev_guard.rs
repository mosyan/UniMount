//! Dynamic Host Auto-Mount Guard (udev / udisks2 equivalent of macOS `unimount-da-guard`)
//!
//! Writes volatile udev rules under `/run/udev/rules.d/99-unimount-guard.rules` (which
//! automatically vanish on reboot) to prevent desktop automounters (`udisks2`, GNOME/KDE/XFCE
//! GVFS/Solid) from racing to mount UniMount-managed partitions or replaying journals on
//! newly attached block devices while **Forensic Write-Blocker Mode** is active.

use crate::config::atomic_write;
use crate::engines::find_binary;
use crate::linux_disk::detect_host_os_devices;
use crate::logging::log;
use crate::security::is_root;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const UDEV_GUARD_RULES_PATH: &str = "/run/udev/rules.d/99-unimount-guard.rules";

fn is_safe_uuid_token(uuid: &str) -> bool {
    let s = uuid.trim();
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
}

fn is_safe_kname_token(kname: &str) -> bool {
    let s = kname.trim();
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Pure renderer for `/run/udev/rules.d/99-unimount-guard.rules`.
///
/// - When `forensic_mode` is true: disables `udisks2` auto-mount (`UDISKS_AUTO=0`, `UDISKS_IGNORE=1`)
///   and enforces kernel-level `blockdev --setro` on all newly plugged non-host-OS block devices.
/// - For each UUID in `managed_uuids`: sets `ENV{UDISKS_AUTO}="0"` so desktop automounters do not
///   race with UniMount on sibling OS or managed partitions.
pub fn render_udev_guard_rules(
    forensic_mode: bool,
    managed_uuids: &[String],
    host_os_knames: &HashSet<String>,
) -> String {
    let mut lines = vec![
        "# Managed dynamically by UniMount (unimountd) — volatile in /run/udev/rules.d/".to_string(),
        "# Automatically cleared on reboot or when UniMount guard is disabled.".to_string(),
        String::new(),
    ];

    if forensic_mode {
        lines.push("# [FORENSIC WRITE-BLOCKER MODE ACTIVE]".to_string());
        lines.push(
            "# Suppress udisks2 auto-mount and lock all newly attached non-host-OS block devices R/O."
                .to_string(),
        );
        lines.push("SUBSYSTEM!=\"block\", GOTO=\"unimount_forensic_end\"".to_string());
        // Always skip virtual loop/ram/zram/dm devices and live Host OS block devices
        lines.push("KERNEL==\"loop*|ram*|zram*|dm-*\", GOTO=\"unimount_forensic_end\"".to_string());
        let mut sorted_host: Vec<&String> = host_os_knames.iter().collect();
        sorted_host.sort();
        for kname in sorted_host {
            if is_safe_kname_token(kname) {
                lines.push(format!(
                    "KERNEL==\"{}\", GOTO=\"unimount_forensic_end\"",
                    kname
                ));
            }
        }
        lines.push(
            "ACTION==\"add|change\", ENV{DEVTYPE}==\"disk|partition\", ENV{UDISKS_AUTO}=\"0\", ENV{UDISKS_IGNORE}=\"1\""
                .to_string(),
        );
        lines.push(
            "ACTION==\"add\", ENV{DEVTYPE}==\"disk|partition\", RUN+=\"/sbin/blockdev --setro /dev/%k\""
                .to_string(),
        );
        lines.push("LABEL=\"unimount_forensic_end\"".to_string());
        lines.push(String::new());
    }

    let valid_uuids: Vec<&str> = managed_uuids
        .iter()
        .map(|u| u.trim())
        .filter(|u| is_safe_uuid_token(u))
        .collect();

    if !valid_uuids.is_empty() {
        lines.push("# [UNIMOUNT MANAGED PARTITIONS — PREVENT UDISKS2 RACE]".to_string());
        for uuid in valid_uuids {
            lines.push(format!(
                "SUBSYSTEM==\"block\", ENV{{ID_FS_UUID}}==\"{}\", ENV{{UDISKS_AUTO}}=\"0\"",
                uuid
            ));
        }
        lines.push(String::new());
    }

    lines.join("\n")
}

/// Synchronize `/run/udev/rules.d/99-unimount-guard.rules` with current UniMount configuration
/// and reload `udevadm` rules (no-op if non-root).
pub fn sync_udev_guard(forensic_mode: bool, managed_uuids: &[String]) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "active": false,
            "requires_root": true,
            "message": "Root privileges required to update /run/udev/rules.d/99-unimount-guard.rules."
        });
    }

    let has_any_rule = forensic_mode
        || managed_uuids
            .iter()
            .any(|u| is_safe_uuid_token(u));

    let rules_path = Path::new(UDEV_GUARD_RULES_PATH);
    if !has_any_rule {
        if rules_path.exists() {
            let _ = fs::remove_file(rules_path);
            reload_udev_rules();
        }
        return json!({
            "success": true,
            "active": false,
            "forensic_mode": false,
            "managed_count": 0,
            "path": UDEV_GUARD_RULES_PATH,
            "message": "Host udisks2/udev auto-mount guard cleared."
        });
    }

    let mounts = crate::linux_disk::read_active_mounts();
    let host_os = detect_host_os_devices(&mounts);
    let content = render_udev_guard_rules(forensic_mode, managed_uuids, &host_os);
    if let Err(e) = atomic_write(rules_path, &content) {
        return json!({
            "success": false,
            "active": false,
            "message": format!("Failed writing {}: {}", UDEV_GUARD_RULES_PATH, e)
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(rules_path, fs::Permissions::from_mode(0o644));
    }

    let reloaded = reload_udev_rules();
    log(
        "INFO",
        &format!(
            "[UDEV-GUARD] Synced {} (forensic_mode={}, managed_uuids={}, reloaded={})",
            UDEV_GUARD_RULES_PATH,
            forensic_mode,
            managed_uuids.len(),
            reloaded
        ),
    );

    json!({
        "success": true,
        "active": true,
        "forensic_mode": forensic_mode,
        "managed_count": managed_uuids.iter().filter(|u| is_safe_uuid_token(u)).count(),
        "reloaded": reloaded,
        "path": UDEV_GUARD_RULES_PATH,
        "message": if forensic_mode {
            "Forensic udev/udisks2 Write-Blocker guard ACTIVE (new non-host block devices auto-locked R/O)."
        } else {
            "UniMount udisks2 anti-race guard ACTIVE for managed partitions."
        }
    })
}

/// Sync udev guard directly from current persisted `UniMountConfig`.
pub fn sync_udev_guard_from_config() -> Value {
    let cfg = crate::config::load_config();
    let forensic = cfg.global_settings.mount_profile == "forensic";
    let managed_uuids: Vec<String> = cfg
        .partition_rules
        .iter()
        .filter(|(_, rule)| rule.auto_mount_boot || rule.write_blocker || rule.mount_mode == "ro")
        .map(|(uuid, _)| uuid.clone())
        .collect();
    sync_udev_guard(forensic, &managed_uuids)
}

/// Remove volatile guard rules cleanly on daemon shutdown.
pub fn clear_udev_guard() {
    if !is_root() {
        return;
    }
    let rules_path = Path::new(UDEV_GUARD_RULES_PATH);
    if rules_path.exists() {
        let _ = fs::remove_file(rules_path);
        reload_udev_rules();
    }
}

/// Return current guard status without mutating `/run/udev/rules.d/`.
pub fn udev_guard_status() -> Value {
    let p = Path::new(UDEV_GUARD_RULES_PATH);
    let active = p.is_file();
    let content = fs::read_to_string(p).unwrap_or_default();
    let forensic_active = active && content.contains("FORENSIC WRITE-BLOCKER MODE ACTIVE");
    json!({
        "active": active,
        "forensic_active": forensic_active,
        "path": UDEV_GUARD_RULES_PATH,
        "udevadm_available": find_binary("udevadm").is_some(),
    })
}

fn reload_udev_rules() -> bool {
    let Some(udevadm) = find_binary("udevadm") else {
        return false;
    };
    Command::new(udevadm)
        .args(["control", "--reload-rules"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_udev_guard_forensic_and_managed() {
        let mut host = HashSet::new();
        host.insert("nvme0n1".to_string());
        host.insert("nvme0n1p1".to_string());
        let uuids = vec![
            "ABCD-1234".to_string(),
            "bad\"injection\nRUN+=\"/bin/evil\"".to_string(),
            "550e8400-e29b-41d4-a716-446655440000".to_string(),
        ];
        let rules = render_udev_guard_rules(true, &uuids, &host);
        assert!(rules.contains("FORENSIC WRITE-BLOCKER MODE ACTIVE"));
        assert!(rules.contains("KERNEL==\"nvme0n1\", GOTO=\"unimount_forensic_end\""));
        assert!(rules.contains("ENV{UDISKS_AUTO}=\"0\", ENV{UDISKS_IGNORE}=\"1\""));
        assert!(rules.contains("/sbin/blockdev --setro /dev/%k"));
        assert!(rules.contains("ENV{ID_FS_UUID}==\"ABCD-1234\", ENV{UDISKS_AUTO}=\"0\""));
        assert!(rules.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!rules.contains("/bin/evil"));
    }

    #[test]
    fn test_render_udev_guard_non_forensic() {
        let host = HashSet::new();
        let uuids = vec!["1234-5678".to_string()];
        let rules = render_udev_guard_rules(false, &uuids, &host);
        assert!(!rules.contains("blockdev --setro"));
        assert!(rules.contains("ENV{ID_FS_UUID}==\"1234-5678\", ENV{UDISKS_AUTO}=\"0\""));
    }
}
