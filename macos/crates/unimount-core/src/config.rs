//! Mutex-Guarded Atomic Config, Mounted Images, Recent Images & Mount Profile Store

use crate::logging::{log, runtime_dir, system_data_dir, user_data_dir};
use crate::models::{MountedImage, RecentImage, UniMountConfig};
use chrono::Utc;
use once_cell::sync::Lazy;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static CONFIG_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static IMAGES_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

#[cfg(test)]
pub(crate) static TEST_ENV_MUTEX: Mutex<()> = Mutex::new(());

pub fn system_config_path() -> PathBuf {
    system_data_dir().join("config.json")
}

pub fn user_config_path() -> PathBuf {
    user_data_dir().join("config.json")
}

pub fn mounted_images_path() -> PathBuf {
    system_data_dir().join("mounted_images.json")
}

pub fn mounted_sentinel_path() -> PathBuf {
    system_data_dir().join("mounted_sentinel.json")
}

pub fn daemon_pid_path() -> PathBuf {
    runtime_dir().join("unimountd.pid")
}

pub fn daemon_socket_path() -> PathBuf {
    runtime_dir().join("unimountd.sock")
}

pub fn atomic_write(path: &Path, content: &str) -> std::io::Result<()> {
    atomic_write_mode(path, content, 0o644)
}

pub fn atomic_write_mode(path: &Path, content: &str, mode: u32) -> std::io::Result<()> {
    atomic_write_mode_owned(path, content, mode, None)
}

/// Atomically write a file and apply `fchmod` + optional `fchown(uid, gid)` on the
/// temporary file descriptor BEFORE `rename`, eliminating any TOCTOU permission window.
pub fn atomic_write_mode_owned(
    path: &Path,
    content: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        rand::random::<u32>()
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        use std::os::unix::io::AsRawFd;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)?;
        unsafe {
            libc::fchmod(f.as_raw_fd(), mode as libc::mode_t);
            if let Some((uid, gid)) = owner {
                libc::fchown(f.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t);
            }
        }
        f.write_all(content.as_bytes())?;
        let _ = f.sync_all();
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn load_config_unlocked() -> UniMountConfig {
    let sys = system_config_path();
    let usr = user_config_path();

    let path = if sys.exists() {
        sys
    } else if usr.exists() {
        usr
    } else {
        return UniMountConfig::default();
    };

    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
            let bak = path.with_extension("json.bak");
            let _ = fs::copy(&path, &bak);
            log(
                "WARN",
                &format!(
                    "Failed parsing config {:?}: {} (backed up to {:?}), using defaults",
                    path, e, bak
                ),
            );
            UniMountConfig::default()
        }),
        Err(_) => UniMountConfig::default(),
    }
}

fn save_config_unlocked(cfg: &UniMountConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let sys = system_config_path();
    if crate::security::is_root() {
        atomic_write(&sys, &json).map_err(|e| format!("Failed saving system config: {}", e))?;
        log("INFO", "UniMount macOS configuration saved.");
        return Ok(());
    }
    if atomic_write(&sys, &json).is_ok() {
        log("INFO", "UniMount macOS configuration saved.");
        return Ok(());
    }
    atomic_write(&user_config_path(), &json)
        .map_err(|e| format!("Failed saving config: {}", e))?;
    log("INFO", "UniMount macOS user configuration saved.");
    Ok(())
}

pub fn load_config() -> UniMountConfig {
    let _guard = CONFIG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    load_config_unlocked()
}

pub fn save_config(cfg: &UniMountConfig) -> Result<(), String> {
    let _guard = CONFIG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    save_config_unlocked(cfg)
}

pub fn update_config<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce(&mut UniMountConfig) -> R,
{
    let _guard = CONFIG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config_unlocked();
    let res = f(&mut cfg);
    save_config_unlocked(&cfg)?;
    Ok(res)
}

pub fn load_mounted_images_raw() -> Vec<MountedImage> {
    let _guard = IMAGES_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let path = mounted_images_path();
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<MountedImage>>(&s).ok())
        .unwrap_or_default()
}

pub fn save_mounted_images(items: &[MountedImage]) {
    let _guard = IMAGES_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let _ = atomic_write(&mounted_images_path(), &json);
    }
}

pub fn update_mounted_images<F, R>(f: F) -> R
where
    F: FnOnce(&mut Vec<MountedImage>) -> R,
{
    let _guard = IMAGES_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let path = mounted_images_path();
    let mut items = if path.exists() {
        fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<MountedImage>>(&s).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let res = f(&mut items);
    if let Ok(json) = serde_json::to_string_pretty(&items) {
        let _ = atomic_write(&path, &json);
    }
    res
}

pub fn record_recent_image(file_path: &str, format: &str) {
    let _ = update_config(|cfg| {
        let existing_pinned = cfg
            .recent_images
            .iter()
            .find(|i| i.file_path == file_path)
            .map(|i| i.pinned)
            .unwrap_or(false);

        cfg.recent_images.retain(|i| i.file_path != file_path);

        let file_name = Path::new(file_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(file_path)
            .to_string();

        cfg.recent_images.insert(
            0,
            RecentImage {
                file_path: file_path.to_string(),
                file_name,
                format: format.to_uppercase(),
                pinned: existing_pinned,
                last_mounted_at: Utc::now().to_rfc3339(),
            },
        );

        let pinned: Vec<RecentImage> = cfg
            .recent_images
            .iter()
            .filter(|i| i.pinned)
            .cloned()
            .collect();
        let max_unpinned = 10usize.saturating_sub(pinned.len());
        let unpinned: Vec<RecentImage> = cfg
            .recent_images
            .iter()
            .filter(|i| !i.pinned)
            .take(max_unpinned)
            .cloned()
            .collect();

        cfg.recent_images = [pinned, unpinned].concat();
    });
}

pub fn toggle_pin_recent_image(file_path: &str) -> serde_json::Value {
    match update_config(|cfg| {
        let Some(item) = cfg
            .recent_images
            .iter_mut()
            .find(|i| i.file_path == file_path)
        else {
            return Err(serde_json::json!({
                "success": false,
                "message": "Image not found in Recent Images list."
            }));
        };

        item.pinned = !item.pinned;
        let now_pinned = item.pinned;
        let name = item.file_name.clone();

        let pinned: Vec<RecentImage> = cfg
            .recent_images
            .iter()
            .filter(|i| i.pinned)
            .cloned()
            .collect();
        let unpinned: Vec<RecentImage> = cfg
            .recent_images
            .iter()
            .filter(|i| !i.pinned)
            .cloned()
            .collect();
        cfg.recent_images = [pinned, unpinned].concat();

        Ok(serde_json::json!({
            "success": true,
            "pinned": now_pinned,
            "message": if now_pinned { format!("Pinned {}!", name) } else { format!("Unpinned {}.", name) }
        }))
    }) {
        Ok(Ok(v)) | Ok(Err(v)) => v,
        Err(e) => serde_json::json!({ "success": false, "message": e }),
    }
}

pub fn remove_recent_image(file_path: &str) -> serde_json::Value {
    let _ = update_config(|cfg| {
        cfg.recent_images.retain(|i| i.file_path != file_path);
    });
    serde_json::json!({
        "success": true,
        "message": "Item removed from Recent Images."
    })
}

pub fn clear_recent_images() -> serde_json::Value {
    let _ = update_config(|cfg| {
        cfg.recent_images.retain(|i| i.pinned);
    });
    serde_json::json!({
        "success": true,
        "message": "Cleared all unpinned Recent Images."
    })
}

pub fn set_mount_profile(profile: &str) -> serde_json::Value {
    let prof = profile.trim().to_lowercase();
    if !matches!(prof.as_str(), "normal" | "forensic" | "minimalist") {
        return serde_json::json!({
            "success": false,
            "message": format!("Unknown profile '{}'. Use: normal | forensic | minimalist.", profile)
        });
    }

    if let Err(e) = update_config(|cfg| {
        cfg.global_settings.mount_profile = prof.clone();
    }) {
        return serde_json::json!({ "success": false, "message": e });
    }
    log(
        "INFO",
        &format!("[PROFILE] Mount Profile switched to: {}", prof.to_uppercase()),
    );

    let msg = match prof.as_str() {
        "forensic" => "Forensic / Safe Mode ACTIVE: All new mounts & images enforced Strict Read-Only (0-bit write + F_NOCACHE audit).",
        "minimalist" => "Minimalist Mode ACTIVE: System partitions (EFI, MSR, Recovery, Swap, ISC) hidden from UI.",
        _ => "Normal Mode ACTIVE: Auto-mount runs according to per-UUID rules.",
    };

    serde_json::json!({
        "success": true,
        "mount_profile": prof,
        "message": msg
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_config_roundtrip_and_recent_images() {
        let _env_guard = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        std::env::set_var("UNIMOUNT_DATA_DIR", dir.path());
        std::env::set_var("UNIMOUNT_USER_DATA_DIR", dir.path().join("user"));

        let mut cfg = UniMountConfig::default();
        cfg.global_settings.mount_profile = "forensic".to_string();
        save_config(&cfg).unwrap();

        let loaded = load_config();
        assert_eq!(loaded.global_settings.mount_profile, "forensic");

        record_recent_image("/Users/test/kali.iso", "iso");
        let res = toggle_pin_recent_image("/Users/test/kali.iso");
        assert_eq!(res["pinned"], true);

        record_recent_image("/Users/test/temp.qcow2", "qcow2");
        let _ = clear_recent_images();
        let after = load_config();
        assert_eq!(after.recent_images.len(), 1);
        assert_eq!(after.recent_images[0].file_name, "kali.iso");
    }
}

