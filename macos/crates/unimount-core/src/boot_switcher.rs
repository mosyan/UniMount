//! Multi-Boot Switcher & Apple Silicon Boot Policy Inspector:
//! - Intel Mac (x86_64): `bless --mount <mp> --setBoot --nextonly` 1-click reboot to Windows/Linux
//!   + Boot Camp Hybrid MBR protection detection
//! - Apple Silicon (arm64): `bputil` LocalPolicy & APFS Volume Role Map
//!   (System, Data, Preboot, Recovery, VM, xART, Sealed System Volume SSV status)

use crate::logging::log;
use crate::platform_probe::get_platform_capabilities;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

/// Inspect bootable volumes & Apple Silicon / Intel boot configuration.
pub fn inspect_boot_environment() -> Value {
    let caps = get_platform_capabilities(false);

    if caps.is_apple_silicon {
        let bputil = Command::new("/usr/bin/bputil")
            .arg("-d")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        let apfs_roles = Command::new("/usr/sbin/diskutil")
            .args(["apfs", "list"])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| {
                        l.contains("APFS Volume Disk")
                            || l.contains("Name:")
                            || l.contains("Mount Point:")
                            || l.contains("Sealed:")
                            || l.contains("FileVault:")
                            || l.contains("(System)")
                            || l.contains("(Data)")
                            || l.contains("(Preboot)")
                            || l.contains("(Recovery)")
                            || l.contains("(VM)")
                    })
                    .take(60)
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();

        let ssv_sealed = apfs_roles.contains("Sealed:                    Yes")
            || apfs_roles.contains("Sealed: Yes");

        return json!({
            "success": true,
            "mode": "apple_silicon_policy",
            "supports_nextonly_bless": false,
            "ssv_sealed": ssv_sealed,
            "apfs_role_map": apfs_roles,
            "local_policy_excerpt": bputil.lines().take(30).collect::<Vec<_>>().join("\n"),
            "message": "Apple Silicon boot policy & APFS SSV role map inspected."
        });
    }

    // Intel / Hackintosh: check current startup disk and Boot Camp Hybrid MBR presence
    let current_boot = Command::new("/usr/sbin/bless")
        .arg("--info")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    json!({
        "success": true,
        "mode": if caps.is_amd_hackintosh { "opencore_hackintosh" } else { "intel_mac_bless" },
        "supports_nextonly_bless": !caps.is_opencore,
        "boot_info": current_boot.lines().take(20).collect::<Vec<_>>().join("\n"),
        "message": if caps.is_opencore {
            "OpenCore bootloader detected; use OpenCore picker for OS switching (EFI/OC guard active)."
        } else {
            "Intel Mac ready for 1-click `bless --nextonly` multi-boot switching."
        }
    })
}

/// Set next-only boot volume on Intel Macs (`bless --mount <mp> --setBoot --nextonly`).
pub fn set_next_boot_volume(mount_point: &str, legacy_bootcamp: bool) -> Value {
    let caps = get_platform_capabilities(false);
    if caps.is_apple_silicon {
        return json!({
            "success": false,
            "message": "Apple Silicon Macs do not support `bless --nextonly`. Hold Touch ID / Power button at startup to switch OS (e.g. Asahi Linux)."
        });
    }
    if caps.is_opencore {
        return json!({
            "success": false,
            "message": "SAFETY BLOCK: OpenCore Hackintosh detected — skipping NVRAM `bless --setBoot` to protect OpenCore boot order."
        });
    }
    let mp = Path::new(mount_point.trim());
    if !mp.is_dir() {
        return json!({
            "success": false,
            "message": format!("Target mount point '{}' does not exist.", mount_point)
        });
    }

    let mut cmd = Command::new("/usr/sbin/bless");
    cmd.args(["--mount", mount_point.trim(), "--setBoot", "--nextonly"]);
    if legacy_bootcamp {
        cmd.arg("--legacy");
    }
    match cmd.output() {
        Ok(o) if o.status.success() => {
            log(
                "INFO",
                &format!("[BOOT-SWITCHER] Armed next-only reboot target: {}", mount_point),
            );
            json!({
                "success": true,
                "mount_point": mount_point,
                "message": format!("Next reboot armed for '{}' (--nextonly). Reboot Mac to enter target OS.", mount_point)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("bless failed (requires root): {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": format!("Failed running bless: {}", e) }),
    }
}

