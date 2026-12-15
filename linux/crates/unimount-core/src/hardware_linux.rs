//! Linux Hardware & Multi-Boot Toolkit (UEFI BootNext, SCSI Bus Rescan, USB Port Reset, 4Kn Loop)
//!
//! Adopts standout BSD Phase 6 (`hardware_bsd.rs`) and macOS v2.0 (`telemetry.rs`) hardware
//! utilities using native Linux sysfs, `efibootmgr`, and `losetup --sector-size 4096`.

use crate::engines::find_binary;
use crate::linux_disk::{detect_host_os_devices, invalidate_partition_cache, read_active_mounts};
use crate::logging::log;
use crate::ptable_backup::resolve_parent_disk_device;
use crate::security::is_root;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EfiBootEntry {
    pub boot_num: String,
    pub active: bool,
    pub label: String,
    pub is_current: bool,
    pub is_next: bool,
}

/// Parse `efibootmgr` stdout into structured UEFI entries (`BootCurrent`, `BootNext`, `BootOrder`, entries).
pub fn parse_efibootmgr_output(stdout: &str) -> (String, String, Vec<EfiBootEntry>) {
    let mut current = String::new();
    let mut next = String::new();
    let mut entries = Vec::new();

    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("BootCurrent:") {
            current = rest.trim().to_uppercase();
        } else if let Some(rest) = t.strip_prefix("BootNext:") {
            next = rest.trim().to_uppercase();
        } else if let Some(rest) = t.strip_prefix("Boot") {
            if rest.len() >= 5 && rest[..4].chars().all(|c| c.is_ascii_hexdigit()) {
                let num = rest[..4].to_uppercase();
                let after = &rest[4..];
                let (active, label_raw) = if let Some(r) = after.strip_prefix('*') {
                    (true, r.trim())
                } else {
                    (false, after.trim())
                };
                // Strip trailing EFI device-path noise separated by tab
                let label = label_raw
                    .split('\t')
                    .next()
                    .unwrap_or(label_raw)
                    .trim()
                    .to_string();
                if !label.is_empty() {
                    entries.push(EfiBootEntry {
                        boot_num: num,
                        active,
                        label,
                        is_current: false,
                        is_next: false,
                    });
                }
            }
        }
    }

    for e in &mut entries {
        e.is_current = !current.is_empty() && e.boot_num == current;
        e.is_next = !next.is_empty() && e.boot_num == next;
    }

    (current, next, entries)
}

/// Enumerate UEFI Boot Manager entries (Windows Boot Manager, FreeBSD, macOS/OpenCore, Linux distros).
pub fn efi_list_boot_entries() -> Value {
    if !Path::new("/sys/firmware/efi").is_dir() {
        return json!({
            "success": true,
            "uefi": false,
            "entries": [],
            "message": "System booted in Legacy BIOS/CSM mode (/sys/firmware/efi not present)."
        });
    }
    let Some(efi_bin) = find_binary("efibootmgr") else {
        return json!({
            "success": false,
            "uefi": true,
            "missing_engine": true,
            "entries": [],
            "message": "`efibootmgr` is not installed (1-Click Install Linux FS & Multi-Boot Tools in Engines)."
        });
    };
    match Command::new(efi_bin).output() {
        Ok(out) if out.status.success() => {
            let (current, next, entries) =
                parse_efibootmgr_output(&String::from_utf8_lossy(&out.stdout));
            json!({
                "success": true,
                "uefi": true,
                "boot_current": current,
                "boot_next": next,
                "entries": entries,
                "message": format!("Found {} UEFI boot entry/entries.", entries.len())
            })
        }
        Ok(out) => json!({
            "success": false,
            "uefi": true,
            "entries": [],
            "message": String::from_utf8_lossy(&out.stderr).trim()
        }),
        Err(e) => json!({ "success": false, "uefi": true, "entries": [], "message": e.to_string() }),
    }
}

/// Arm a safe one-shot UEFI `BootNext` target (`efibootmgr -n XXXX`) without altering permanent `BootOrder`.
pub fn efi_set_next_boot(boot_num: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to arm UEFI BootNext."
        });
    }
    if !Path::new("/sys/firmware/efi").is_dir() {
        return json!({ "success": false, "message": "UEFI firmware variables unavailable." });
    }
    let cleaned = boot_num.trim().trim_start_matches("Boot").to_uppercase();
    if cleaned.len() != 4 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return json!({
            "success": false,
            "message": format!("Invalid UEFI BootNum '{}' (expected 4 hex digits like 0001).", boot_num)
        });
    }
    let Some(efi_bin) = find_binary("efibootmgr") else {
        return json!({ "success": false, "missing_engine": true, "message": "`efibootmgr` is not installed." });
    };
    match Command::new(efi_bin).args(["-n", &cleaned]).output() {
        Ok(out) if out.status.success() => {
            log("INFO", &format!("[UEFI] Armed one-shot BootNext={}", cleaned));
            json!({
                "success": true,
                "boot_next": cleaned,
                "message": format!("SUKSES: Armed one-shot UEFI BootNext={} (applies to next reboot only; permanent BootOrder untouched).", cleaned)
            })
        }
        Ok(out) => json!({ "success": false, "message": String::from_utf8_lossy(&out.stderr).trim() }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Zero-reboot SCSI/SATA/SAS host bus rescan (`/sys/class/scsi_host/host*/scan`),
/// matching FreeBSD `camcontrol rescan all`.
pub fn scsi_rescan_all() -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to trigger SCSI/SATA bus rescan."
        });
    }
    let mut rescanned = 0usize;
    if let Ok(entries) = fs::read_dir("/sys/class/scsi_host") {
        for entry in entries.flatten() {
            let scan_path = entry.path().join("scan");
            if scan_path.exists() && fs::write(&scan_path, b"- - -\n").is_ok() {
                rescanned += 1;
            }
        }
    }
    if let Some(udevadm) = find_binary("udevadm") {
        let _ = Command::new(udevadm).args(["settle", "--timeout=5"]).status();
    }
    invalidate_partition_cache();
    log("INFO", &format!("[HARDWARE] Rescanned {} SCSI/SATA host bus(es).", rescanned));
    json!({
        "success": true,
        "hosts_rescanned": rescanned,
        "message": format!("SUKSES: Triggered zero-reboot bus rescan across {} SCSI/SATA host(s).", rescanned)
    })
}

/// Find the parent USB sysfs device directory (`.../authorized`) for a block device if and only if
/// it is attached over a USB bus. Returns `None` for internal NVMe/SATA/virtio drives.
fn find_usb_device_sysfs_dir(disk_kname: &str) -> Option<PathBuf> {
    let dev_link = Path::new("/sys/class/block").join(disk_kname).join("device");
    let mut cur = fs::canonicalize(dev_link).ok()?;
    for _ in 0..10 {
        let auth = cur.join("authorized");
        let id_vendor = cur.join("idVendor");
        let id_product = cur.join("idProduct");
        if auth.is_file() && id_vendor.is_file() && id_product.is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// Software USB Port Reset for hung external USB enclosures without unplugging the cable.
/// Strictly refuses internal NVMe/SATA drives and live Host OS disks.
pub fn usb_reset_device(device_node: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required for software USB port reset."
        });
    }
    let Some(disk_dev) = resolve_parent_disk_device(device_node) else {
        return json!({ "success": false, "message": format!("Invalid device path '{}'.", device_node) });
    };
    let kname = disk_dev.trim_start_matches("/dev/");
    let host_os = detect_host_os_devices(&read_active_mounts());
    if host_os.contains(kname) {
        return json!({
            "success": false,
            "protected": true,
            "message": format!("SECURITY GUARD: Refused USB reset on live Host OS disk {}!", disk_dev)
        });
    }

    let Some(usb_dir) = find_usb_device_sysfs_dir(kname) else {
        return json!({
            "success": false,
            "protected": true,
            "message": format!("SAFETY BLOCK: {} is an internal/non-USB drive — software USB port reset is restricted strictly to external USB devices.", disk_dev)
        });
    };

    let auth_path = usb_dir.join("authorized");
    if let Err(e) = fs::write(&auth_path, b"0\n") {
        return json!({
            "success": false,
            "message": format!("Failed de-authorizing USB device at {}: {}", auth_path.display(), e)
        });
    }
    thread::sleep(Duration::from_millis(600));
    if let Err(e) = fs::write(&auth_path, b"1\n") {
        return json!({
            "success": false,
            "message": format!("Failed re-authorizing USB device at {}: {}", auth_path.display(), e)
        });
    }
    invalidate_partition_cache();
    log("INFO", &format!("[USB-RESET] Soft-reset USB enclosure {} via {}", disk_dev, usb_dir.display()));
    json!({
        "success": true,
        "disk": disk_dev,
        "usb_sysfs": usb_dir.to_string_lossy(),
        "message": format!("SUKSES: Performed software USB port reset on external device {} (re-enumerating).", disk_dev)
    })
}

/// Attach a raw disk image via `losetup --sector-size 4096` (4Kn Advanced Format sector emulation)
/// for forensic / UFS2 / APFS 4Kn testing (Linux equivalent of BSD `gnop -S 4096`).
pub fn attach_loop_4kn(image_path: &str, readonly: bool) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to attach 4Kn loopback device."
        });
    }
    if !Path::new(image_path).is_file() {
        return json!({ "success": false, "message": format!("Image file not found: {}", image_path) });
    }
    let Some(losetup) = find_binary("losetup") else {
        return json!({ "success": false, "missing_engine": true, "message": "`losetup` is not installed." });
    };
    let mut args = vec![
        "--find",
        "--show",
        "--partscan",
        "--sector-size",
        "4096",
    ];
    if readonly {
        args.push("--read-only");
    }
    args.push(image_path);
    match Command::new(losetup).args(&args).output() {
        Ok(out) if out.status.success() => {
            let loop_dev = String::from_utf8_lossy(&out.stdout).trim().to_string();
            invalidate_partition_cache();
            log("INFO", &format!("[4KN-LOOP] Attached {} -> {} (4096B sector, ro={})", image_path, loop_dev, readonly));
            json!({
                "success": true,
                "loop_device": loop_dev,
                "sector_size": 4096,
                "readonly": readonly,
                "message": format!("SUKSES: Attached {} as 4Kn loopback device {} (4096-byte sectors).", image_path, loop_dev)
            })
        }
        Ok(out) => json!({ "success": false, "message": String::from_utf8_lossy(&out.stderr).trim() }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_efibootmgr_output() {
        let sample = "\
BootCurrent: 0002
BootNext: 0001
Timeout: 3 seconds
BootOrder: 0002,0001,0003
Boot0001* Windows Boot Manager\tHD(1,GPT,1234)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)
Boot0002* Kali Linux\tHD(1,GPT,1234)/File(\\EFI\\kali\\grubx64.efi)
Boot0003  FreeBSD\tHD(1,GPT,1234)/File(\\EFI\\freebsd\\loader.efi)
";
        let (cur, next, entries) = parse_efibootmgr_output(sample);
        assert_eq!(cur, "0002");
        assert_eq!(next, "0001");
        assert_eq!(entries.len(), 3);
        assert!(entries[0].active && entries[0].is_next && !entries[0].is_current);
        assert_eq!(entries[0].label, "Windows Boot Manager");
        assert!(entries[1].is_current && !entries[1].is_next);
        assert!(!entries[2].active && entries[2].label == "FreeBSD");
    }
}
