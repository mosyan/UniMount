//! FreeBSD Base-System Hardware Telemetry, UEFI Multi-Boot (`efibootmgr`), and Jails (`nullfs`) Integration:
//! - Zero-smartmontools hardware telemetry via `camcontrol devlist`/`identify` and `nvmecontrol logpage -p 2`
//! - CAM bus rescan (`camcontrol rescan all`) and USB quirk/port reset (`usbconfig`)
//! - UEFI Multi-Boot Guard (`efibootmgr` listing + 1-Click Next-Boot to Windows/Linux/macOS/FreeBSD)
//! - FreeBSD Jails 1-Click `mount_nullfs` mount into Jail root

use crate::logging::log;
use crate::security::validate_mount_point;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EfiBootEntry {
    pub boot_num: String,
    pub label: String,
    pub active: bool,
    pub is_current: bool,
}

pub fn parse_efibootmgr(output: &str) -> (String, Vec<String>, Vec<EfiBootEntry>) {
    let mut current = String::new();
    let mut order = Vec::new();
    let mut entries = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("BootCurrent:") {
            current = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("BootOrder") {
            if let Some((_, rhs)) = rest.split_once(':') {
                order = rhs
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        } else if let Some(pos) = trimmed.find("Boot") {
            let is_current = trimmed.starts_with('+');
            let after = &trimmed[pos + 4..];
            if after.len() >= 5 && after[..4].chars().all(|c| c.is_ascii_hexdigit()) {
                let boot_num = after[..4].to_string();
                let active = after.as_bytes().get(4) == Some(&b'*');
                let label = after[5..].trim().to_string();
                entries.push(EfiBootEntry {
                    boot_num,
                    label,
                    active,
                    is_current,
                });
            }
        }
    }
    (current, order, entries)
}

/// Query UEFI multi-boot entries via FreeBSD base-system `efibootmgr`.
pub fn efi_list_boot_entries() -> Value {
    match Command::new("/usr/sbin/efibootmgr").output() {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout);
            let (current, order, entries) = parse_efibootmgr(&txt);
            json!({
                "success": true,
                "boot_current": current,
                "boot_order": order,
                "entries": entries,
            })
        }
        Ok(o) => json!({
            "success": false,
            "entries": [],
            "message": format!("efibootmgr failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "entries": [], "message": e.to_string() }),
    }
}

/// Set one-shot UEFI Next-Boot entry (`efibootmgr -n -b XXXX`) so the next reboot jumps straight
/// into Windows / Linux / macOS OpenCore / FreeBSD without touching BIOS menus.
pub fn efi_set_next_boot(boot_num: &str) -> Value {
    let clean = boot_num.trim().trim_start_matches("Boot").trim_end_matches('*');
    if clean.len() != 4 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return json!({
            "success": false,
            "message": format!("Invalid 4-digit hex UEFI BootNum '{}'.", boot_num)
        });
    }
    match Command::new("/usr/sbin/efibootmgr")
        .args(["-n", "-b", clean])
        .output()
    {
        Ok(o) if o.status.success() => {
            log("INFO", &format!("Set UEFI BootNext to Boot{}", clean));
            json!({
                "success": true,
                "boot_next": clean,
                "message": format!("UEFI BootNext armed for Boot{}. Next reboot will boot this OS.", clean)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("efibootmgr -n -b {} failed: {}", clean, String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Base-system hardware telemetry via `camcontrol devlist`, `camcontrol identify`, and `nvmecontrol logpage -p 2`
/// (zero `smartmontools` dependency!).
pub fn drive_telemetry(disk: &str) -> Value {
    let clean = disk.trim_start_matches("/dev/");
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
        return json!({ "success": false, "message": "Invalid disk name." });
    }
    if clean.starts_with("nvme") || clean.starts_with("nvd") || clean.starts_with("nda") {
        let ctrl = if clean.starts_with("nvme") {
            clean.to_string()
        } else {
            "nvme0".to_string()
        };
        match Command::new("/sbin/nvmecontrol")
            .args(["logpage", "-p", "2", &ctrl])
            .output()
        {
            Ok(o) if o.status.success() => {
                return json!({
                    "success": true,
                    "source": "nvmecontrol logpage -p 2",
                    "disk": clean,
                    "raw": String::from_utf8_lossy(&o.stdout).trim(),
                });
            }
            Ok(o) => {
                return json!({
                    "success": false,
                    "disk": clean,
                    "message": String::from_utf8_lossy(&o.stderr).trim(),
                });
            }
            Err(e) => return json!({ "success": false, "message": e.to_string() }),
        }
    }

    match Command::new("/sbin/camcontrol")
        .args(["identify", clean])
        .output()
    {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout);
            let mut model = String::new();
            let mut serial = String::new();
            let mut firmware = String::new();
            for line in txt.lines() {
                if let Some(v) = line.strip_prefix("device model") {
                    model = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("serial number") {
                    serial = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("firmware revision") {
                    firmware = v.trim().to_string();
                }
            }
            json!({
                "success": true,
                "source": "camcontrol identify",
                "disk": clean,
                "model": model,
                "serial": serial,
                "firmware": firmware,
            })
        }
        Ok(o) => json!({
            "success": false,
            "disk": clean,
            "message": String::from_utf8_lossy(&o.stderr).trim()
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Rescan all CAM SATA/SAS/NVMe buses without rebooting (`camcontrol rescan all`).
pub fn cam_rescan_all() -> Value {
    match Command::new("/sbin/camcontrol")
        .args(["rescan", "all"])
        .output()
    {
        Ok(o) if o.status.success() => {
            log("INFO", "Executed camcontrol rescan all");
            json!({
                "success": true,
                "output": String::from_utf8_lossy(&o.stdout).trim(),
                "message": "CAM storage bus rescanned successfully."
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("camcontrol rescan failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// List running FreeBSD Jails via `jls --libxo json`.
pub fn jail_list() -> Value {
    match Command::new("/usr/sbin/jls")
        .args(["--libxo", "json", "-v"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let parsed: Value =
                serde_json::from_slice(&o.stdout).unwrap_or_else(|_| json!({}));
            json!({
                "success": true,
                "jails": parsed["jail-information"]["jail"].clone(),
            })
        }
        Ok(o) => json!({
            "success": false,
            "jails": [],
            "message": String::from_utf8_lossy(&o.stderr).trim()
        }),
        Err(e) => json!({ "success": false, "jails": [], "message": e.to_string() }),
    }
}

/// 1-Click Mount an already-mounted UniMount volume into a FreeBSD Jail root via `mount_nullfs`.
pub fn jail_mount_nullfs(source_mp: &str, jail_root: &str, rel_target: &str, read_only: bool) -> Value {
    if let Err(e) = validate_mount_point(source_mp) {
        return json!({ "success": false, "message": e });
    }
    if jail_root.is_empty() || !jail_root.starts_with('/') || jail_root.contains("..") {
        return json!({ "success": false, "message": "Invalid jail root path." });
    }
    let clean_rel = rel_target.trim_start_matches('/');
    if clean_rel.is_empty() || clean_rel.contains("..") {
        return json!({ "success": false, "message": "Invalid relative mount target inside jail." });
    }
    let target = format!("{}/{}", jail_root.trim_end_matches('/'), clean_rel);
    if !Path::new(jail_root).is_dir() {
        return json!({ "success": false, "message": format!("Jail root '{}' does not exist.", jail_root) });
    }
    let _ = crate::geom_kernel::ensure_kld_module("nullfs");
    if let Err(e) = fs::create_dir_all(&target) {
        return json!({ "success": false, "message": format!("mkdir {} failed: {}", target, e) });
    }
    let mut args = Vec::new();
    if read_only {
        args.extend(["-o", "ro"]);
    }
    args.push(source_mp);
    args.push(&target);

    match Command::new("/sbin/mount_nullfs").args(&args).output() {
        Ok(o) if o.status.success() => {
            log(
                "INFO",
                &format!("Mounted {} into Jail at {} (nullfs, ro={})", source_mp, target, read_only),
            );
            json!({
                "success": true,
                "source": source_mp,
                "jail_target": target,
                "read_only": read_only,
                "message": format!("Mounted {} into Jail at {} via mount_nullfs.", source_mp, target)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("mount_nullfs failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_efibootmgr_multiboot_output() {
        let sample = "\
Boot to FW : false
BootCurrent: 0006
Timeout    : 0 seconds
BootOrder  : 0006, 0005, 0004, 0003
+Boot0006* FreeBSD
 Boot0005* OpenCore
 Boot0004* Windows Boot Manager
 Boot0003* Kali Linux
";
        let (cur, order, entries) = parse_efibootmgr(sample);
        assert_eq!(cur, "0006");
        assert_eq!(order, vec!["0006", "0005", "0004", "0003"]);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].label, "FreeBSD");
        assert!(entries[0].is_current);
        assert_eq!(entries[1].label, "OpenCore");
        assert_eq!(entries[2].label, "Windows Boot Manager");
    }
}
