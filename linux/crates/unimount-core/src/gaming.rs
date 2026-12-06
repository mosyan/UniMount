//! Linux Gaming, Ownership & Hardware Power Features:
//! - Steam & Proton NTFS Game Library Guard (uid/gid/exec + safe `compatdata` symlink to native Linux FS)
//! - Flatpak/Steam Sandbox Permission Bridge (`flatpak override --user --filesystem=<mp>`)
//! - Kernel 5.12+ Non-Destructive `idmap` Ownership Mount Detection
//! - Safe `fstrim` SSD Optimizer (strictly blocked on Forensic / Write-Blocker / R/O mounts)

use crate::config::{load_config, update_config};
use crate::engines::find_binary;
use crate::linux_disk::resolve_partition;
use crate::logging::log;
use crate::models::PartitionRule;
use crate::mount::mount_partition;
use crate::security::{is_root, resolve_desktop_user};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

/// Check whether the running Linux kernel is >= 5.12 (supports `MOUNT_ATTR_IDMAP` / `X-mount.idmap`).
pub fn kernel_supports_idmap() -> bool {
    let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return false;
    };
    parse_kernel_at_least(&release, 5, 12)
}

pub fn parse_kernel_at_least(release: &str, min_major: u32, min_minor: u32) -> bool {
    let mut parts = release.trim().split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| {
            s.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(0);
    (major, minor) >= (min_major, min_minor)
}

/// Check if SELinux is currently active and enforcing (`/sys/fs/selinux/enforce == "1"`).
pub fn is_selinux_enforcing() -> bool {
    fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

/// 1-click Steam & Proton NTFS Game Library Guard:
/// 1. Marks the NTFS partition rule with `steam_ntfs_guard = true` (mounts with active uid/gid + `exec`).
/// 2. Ensures native Linux `~/.local/share/Steam/steamapps/compatdata` exists (owned by desktop user).
/// 3. Symlinks `<mp>/SteamLibrary/steamapps/compatdata` (or `<mp>/Steam/steamapps/compatdata`) to
///    the native Linux compatdata directory so Wine/Proton prefixes never corrupt on NTFS!
pub fn setup_steam_ntfs_library(id: &str) -> Value {
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({ "success": false, "message": "PROTECTED: Cannot apply Steam NTFS Guard to Host OS partition." });
    }
    if part.filesystem != "ntfs" {
        return json!({
            "success": false,
            "message": format!("Steam/Proton NTFS Guard targets Windows NTFS partitions; {} is '{}'.", part.resolved_name, part.filesystem)
        });
    }
    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": "FORENSIC WRITE-BLOCKER ACTIVE: Switch to Normal mode before configuring Steam/Proton NTFS Guard."
        });
    }

    let key = part.gpt_uuid.to_uppercase();
    let _ = update_config(|c| {
        let rule = c
            .partition_rules
            .entry(key.clone())
            .or_insert_with(|| PartitionRule::default_for(&key, "ntfs"));
        rule.steam_ntfs_guard = true;
        rule.mount_mode = "rw".to_string();
    });

    // Ensure the NTFS volume is mounted RW with the new `exec` + `uid/gid` policy
    // (if already mounted without `exec` or before the rule existed, remount so `exec` takes effect!)
    let needs_remount = part.mounted
        && part.read_write
        && (!part.rule.steam_ntfs_guard
            || crate::linux_disk::read_active_mounts()
                .iter()
                .find(|m| m.mount_point == part.mount_point)
                .map(|m| m.options.split(',').any(|o| o == "noexec"))
                .unwrap_or(false));
    if needs_remount {
        let um = crate::mount::unmount_partition(&part.gpt_uuid, false);
        if um["success"].as_bool() != Some(true) {
            return um;
        }
    }
    crate::linux_disk::invalidate_partition_cache();
    let mp = if part.mounted && part.read_write && !needs_remount && !part.mount_point.is_empty() {
        part.mount_point.clone()
    } else {
        let mres = mount_partition(&part.gpt_uuid, Some("rw"));
        if mres["success"].as_bool() != Some(true) {
            return mres;
        }
        mres["mount_point"].as_str().unwrap_or("").to_string()
    };
    if mp.is_empty() || !Path::new(&mp).is_dir() {
        return json!({ "success": false, "message": "NTFS partition mount point not available." });
    }

    let (desktop_uid, desktop_gid, _, home_dir) = resolve_desktop_user();
    let native_compat = home_dir.join(".local/share/Steam/steamapps/compatdata");
    // Track which ancestor dirs do not yet exist so we lchown every newly created one
    let ancestors = [
        home_dir.join(".local"),
        home_dir.join(".local/share"),
        home_dir.join(".local/share/Steam"),
        home_dir.join(".local/share/Steam/steamapps"),
        native_compat.clone(),
    ];
    let created_dirs: Vec<std::path::PathBuf> = ancestors
        .iter()
        .filter(|d| !d.exists())
        .cloned()
        .collect();
    if let Err(e) = fs::create_dir_all(&native_compat) {
        return json!({
            "success": false,
            "message": format!("Failed creating native Linux compatdata dir {:?}: {}", native_compat, e)
        });
    }
    if is_root() && desktop_uid >= 1000 {
        for dir in created_dirs.iter().chain(std::iter::once(&native_compat)) {
            if let Ok(cpath) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) {
                unsafe {
                    libc::lchown(cpath.as_ptr(), desktop_uid, desktop_gid);
                }
            }
        }
    }

    // Locate existing Steam library folder on the NTFS partition, or create `SteamLibrary/steamapps`
    let mp_path = Path::new(&mp);
    let steamapps = if mp_path.join("SteamLibrary/steamapps").is_dir() {
        mp_path.join("SteamLibrary/steamapps")
    } else if mp_path.join("Steam/steamapps").is_dir() {
        mp_path.join("Steam/steamapps")
    } else if mp_path.join("steamapps").is_dir() {
        mp_path.join("steamapps")
    } else {
        let d = mp_path.join("SteamLibrary/steamapps");
        let _ = fs::create_dir_all(&d);
        d
    };

    let ntfs_compat = steamapps.join("compatdata");
    let symlink_note = if let Ok(meta) = ntfs_compat.symlink_metadata() {
        if meta.file_type().is_symlink() {
            format!("Existing symlink verified at {:?}", ntfs_compat)
        } else {
            // Do NOT destroy existing real compatdata files! Warn user cleanly.
            return json!({
                "success": true,
                "mount_point": mp,
                "warning": true,
                "message": format!(
                    "SUKSES: Steam NTFS Guard rule enabled (uid/gid/exec) at {}, but {:?} is an existing real folder — move its contents to {:?} then re-run to symlink.",
                    mp, ntfs_compat, native_compat
                )
            });
        }
    } else if let Err(e) = symlink(&native_compat, &ntfs_compat) {
        return json!({
            "success": false,
            "message": format!("Mounted NTFS RW but failed creating compatdata symlink: {}", e)
        });
    } else {
        format!("Created symlink {:?} -> {:?}", ntfs_compat, native_compat)
    };

    // Also bridge Flatpak Steam automatically if Flatpak is installed
    let _ = bridge_flatpak_permission(&mp, Some("com.valvesoftware.Steam"));

    log(
        "INFO",
        &format!("[GAMING] Steam/Proton NTFS Guard active on {} ({}): {}", part.resolved_name, mp, symlink_note),
    );
    json!({
        "success": true,
        "mount_point": mp,
        "compatdata_link": ntfs_compat.to_string_lossy(),
        "compatdata_target": native_compat.to_string_lossy(),
        "message": format!("SUKSES: Steam & Proton NTFS Guard ready on {}! ({})", mp, symlink_note)
    })
}

/// Grant Flatpak sandboxed applications (e.g., Steam, Lutris, Heroic, or all `--user` apps)
/// read/write access to a UniMount mount point without weakening global system security.
pub fn bridge_flatpak_permission(mount_point: &str, app_id: Option<&str>) -> Value {
    let mp = mount_point.trim();
    if !Path::new(mp).is_absolute() || !Path::new(mp).is_dir() {
        return json!({ "success": false, "message": format!("Invalid mount directory: {}", mp) });
    }
    let Some(flatpak) = find_binary("flatpak") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`flatpak` is not installed on this system."
        });
    };

    let fs_arg = format!("--filesystem={}", mp);
    let mut fp_args = vec!["override", "--user", &fs_arg];
    if let Some(app) = app_id.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return json!({ "success": false, "message": "Invalid Flatpak application ID." });
        }
        fp_args.push(app);
    }

    let out = if is_root() {
        let (uid, _, user, home_dir) = resolve_desktop_user();
        if uid >= 1000 && !user.is_empty() {
            if let Some(runuser) = find_binary("runuser") {
                let mut r_args = vec!["-u", &user, "--", &flatpak];
                r_args.extend(fp_args);
                Command::new(runuser)
                    .env("HOME", &home_dir)
                    .env("USER", &user)
                    .env("XDG_RUNTIME_DIR", format!("/run/user/{}", uid))
                    .env("XDG_DATA_HOME", home_dir.join(".local/share"))
                    .args(&r_args)
                    .output()
            } else {
                Command::new(&flatpak).args(&fp_args).output()
            }
        } else {
            Command::new(&flatpak).args(&fp_args).output()
        }
    } else {
        Command::new(&flatpak).args(&fp_args).output()
    };

    match out {
        Ok(o) if o.status.success() => {
            log("INFO", &format!("[FLATPAK-BRIDGE] Granted Flatpak access to {}", mp));
            json!({
                "success": true,
                "mount_point": mp,
                "message": format!("SUKSES: Flatpak sandbox permission bridged for {}", mp)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("flatpak override failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Safe 1-click SSD TRIM (`fstrim -v <mount_point>`) strictly guarded against Forensic / Write-Blocker / R/O volumes.
pub fn run_safe_fstrim(id: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to execute `fstrim`."
        });
    }
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!("FORENSIC WRITE-BLOCKER ACTIVE: Refused SSD TRIM on {} (0-bit protection).", part.resolved_name)
        });
    }
    if !part.mounted || !part.read_write || part.mount_point.is_empty() {
        return json!({
            "success": false,
            "message": format!("{} must be mounted Read-Write before running fstrim.", part.resolved_name)
        });
    }
    let Some(fstrim) = find_binary("fstrim") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`fstrim` (`util-linux`) is not installed."
        });
    };

    match Command::new(fstrim).args(["-v", &part.mount_point]).output() {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
            log("INFO", &format!("[FSTRIM] {} ({}): {}", part.resolved_name, part.mount_point, txt));
            json!({
                "success": true,
                "output": txt,
                "message": format!("SUKSES: SSD TRIM completed on {}: {}", part.resolved_name, txt)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("fstrim failed on {}: {}", part.mount_point, String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_kernel_at_least() {
        assert!(parse_kernel_at_least("7.1.5+kali-amd64", 5, 12));
        assert!(parse_kernel_at_least("5.12.0-generic", 5, 12));
        assert!(parse_kernel_at_least("6.1.0-21-amd64", 5, 12));
        assert!(!parse_kernel_at_least("5.10.200-lts", 5, 12));
        assert!(!parse_kernel_at_least("4.19.300", 5, 12));
        assert!(!parse_kernel_at_least("3.10.0-1160.el7.x86_64", 5, 12));
    }
}
