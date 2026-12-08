//! 12-Point macOS System Doctor (brew-doctor style diagnostics)

use crate::engines::detect_engines;
use crate::keychain::biometric_status;
use crate::platform_probe::get_platform_capabilities;
use crate::security::is_root;
use serde_json::{json, Value};
use std::path::Path;

pub fn run_system_doctor() -> Value {
    let caps = get_platform_capabilities(true);
    let eng = detect_engines();
    let bio = biometric_status();

    let mut checks: Vec<Value> = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String| {
        checks.push(json!({ "check": name, "ok": ok, "detail": detail }));
    };

    // 1. macOS Version compatibility (11 Big Sur → 27 Golden Gate)
    add(
        "macOS Version",
        caps.os_major >= 11,
        format!(
            "macOS {} ({}) — {} tier",
            caps.os_version,
            caps.os_codename,
            if caps.os_major >= 26 {
                "Liquid Glass / Next-Gen"
            } else if caps.os_major >= 15 {
                "Modern FSKit/VirtioFS"
            } else if caps.os_major >= 13 {
                "Modern SMAppService"
            } else {
                "Big Sur/Monterey LaunchDaemon"
            }
        ),
    );

    // 2. CPU / Hardware Class & Virtualization
    add(
        "Hardware & Chip Profile",
        true,
        format!(
            "{} ({}, arch={}, hv_support={}, OCLP={})",
            caps.hardware_class, caps.cpu_brand, caps.arch, caps.hv_support, caps.is_oclp
        ),
    );

    // 3. AMD Hackintosh HVF safety check
    if caps.is_amd_hackintosh {
        add(
            "AMD Hackintosh Safety Mode",
            true,
            "AuthenticAMD / hv_support=0 detected — AppleHV disabled cleanly; using TCG/lklfuse user-space fallback.".to_string(),
        );
    }

    // 4. Dual-Homebrew Mach-O audit
    add(
        "Homebrew & Mach-O Slice Hygiene",
        true,
        if caps.dual_homebrew_detected {
            format!(
                "Dual Homebrew detected (/opt/homebrew + /usr/local) — Mach-O Slice Verifier actively enforcing {}.",
                caps.preferred_homebrew_prefix
            )
        } else {
            format!("Primary prefix: {}", caps.preferred_homebrew_prefix)
        },
    );

    // 5. GPU Metal / OCLP rendering tier
    add(
        "GPU Rendering Tier",
        true,
        format!(
            "tier={} (GPU: {})",
            caps.gpu_tier,
            caps.metal_device_name.as_deref().unwrap_or("Unknown")
        ),
    );

    // 6. FUSE / FSKit backend
    let fuse_ok = eng["fskit"]["available"] == true
        || eng["fuse_t"]["available"] == true
        || eng["macfuse"]["available"] == true;
    add(
        "FUSE / FSKit Filesystem Backend",
        fuse_ok,
        format!(
            "FSKit={}, FUSE-T={}, macFUSE(installed={}, loaded={}), recommended={}",
            eng["fskit"]["available"],
            eng["fuse_t"]["available"],
            eng["macfuse"]["installed"],
            eng["macfuse"]["loaded"],
            caps.recommended_fuse_backend
        ),
    );

    // 7. NTFS / EXT4 / UFS binaries
    add(
        "Foreign FS Drivers (NTFS / EXT4 / UFS)",
        eng["ntfs"]["available"] == true || eng["ext"]["available"] == true,
        format!(
            "ntfs-3g={}, fuse2fs={}, ext4fuse={}, fuse-ufs={}",
            eng["ntfs"]["binary"].is_string(),
            eng["ext"]["fuse2fs"].is_string(),
            eng["ext"]["ext4fuse"].is_string(),
            eng["ufs"]["binary"].is_string()
        ),
    );

    // 8. OpenZFS
    add(
        "OpenZFS Engine",
        eng["zfs"]["available"] == true,
        if eng["zfs"]["available"] == true {
            format!("Ready ({})", eng["zfs"]["zpool"].as_str().unwrap_or("zpool"))
        } else {
            "Optional — install OpenZFS on OS X if mounting ZFS pools.".to_string()
        },
    );

    // 9. Micro-VM Linux Bridge
    add(
        "Linux Micro-VM Bridge (Btrfs/XFS/LUKS2)",
        eng["hvf_bridge_engine"]["available"] == true,
        format!(
            "mode={} (recommended={})",
            eng["hvf_bridge_engine"]["mode"].as_str().unwrap_or("none"),
            caps.recommended_vm_backend
        ),
    );

    // 10. Full Disk Access / Privilege Context
    let fda_probe = std::fs::read_dir("/Library/Application Support/com.apple.TCC").is_ok();
    add(
        "Privileges & Full Disk Access (TCC)",
        is_root() || fda_probe,
        format!(
            "euid_root={}, tcc_readable={} (Settings URL: {})",
            is_root(),
            fda_probe,
            caps.fda_settings_url
        ),
    );

    // 11. Keychain & Touch ID
    add(
        "Keychain & Touch ID Biometrics",
        bio["keychain_available"] == true,
        format!(
            "keychain={}, touchid_enrolled={}",
            bio["keychain_available"], bio["touchid_enrolled"]
        ),
    );

    // 12. LaunchDaemon installation status
    let plist_installed = Path::new("/Library/LaunchDaemons/com.mosyans.unimountd.plist").is_file();
    add(
        "Root LaunchDaemon Service",
        plist_installed,
        if plist_installed {
            "Installed at /Library/LaunchDaemons/com.mosyans.unimountd.plist".to_string()
        } else {
            "Not yet installed (run Setup Wizard or `sudo unimount setup`).".to_string()
        },
    );

    let passed = checks.iter().filter(|c| c["ok"] == true).count();
    let total = checks.len();

    json!({
        "success": true,
        "passed": passed,
        "total": total,
        "capabilities": caps,
        "checks": checks,
        "message": format!("System Doctor: {}/{} checks passed.", passed, total)
    })
}

