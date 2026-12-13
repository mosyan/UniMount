//! Mutex-Guarded Atomic Config, Mounted Images, Recent Images & Mount Profile Store

use crate::logging::{log, runtime_dir, system_data_dir, user_data_dir};
use crate::models::{MountedImage, RecentImage, UniMountConfig};
use crate::{detect_bsd_flavor, is_root, BsdFlavor};
use chrono::Utc;
use once_cell::sync::Lazy;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static CONFIG_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static IMAGES_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

pub fn system_config_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_CONFIG_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if std::env::var_os("UNIMOUNT_DATA_DIR").is_some() {
        return system_data_dir();
    }
    match detect_bsd_flavor() {
        BsdFlavor::OpenBsd => PathBuf::from("/etc/unimount"),
        BsdFlavor::NetBsd => PathBuf::from("/usr/pkg/etc/unimount"),
        _ => PathBuf::from("/usr/local/etc/unimount"),
    }
}

pub fn system_config_path() -> PathBuf {
    system_config_dir().join("config.json")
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

/// Crash-safe atomic write via `O_CREAT | O_EXCL` temp file + `sync_all()` + `rename()`.
pub fn atomic_write(path: &Path, content: &str) -> std::io::Result<()> {
    atomic_write_mode(path, content, 0o644)
}

pub fn atomic_write_mode(path: &Path, content: &str, mode: u32) -> std::io::Result<()> {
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
            log(
                "WARN",
                &format!("Failed parsing config {:?}: {}, using defaults", path, e),
            );
            UniMountConfig::default()
        }),
        Err(_) => UniMountConfig::default(),
    }
}

#[cfg(test)]
pub(crate) static TEST_ENV_MUTEX: Mutex<()> = Mutex::new(());

fn save_config_unlocked(cfg: &UniMountConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let sys = system_config_path();
    if is_root() {
        atomic_write(&sys, &json).map_err(|e| format!("Failed saving system config: {}", e))?;
        log("INFO", "UniMount configuration saved.");
        return Ok(());
    }
    if atomic_write(&sys, &json).is_ok() {
        log("INFO", "UniMount configuration saved.");
        return Ok(());
    }
    atomic_write(&user_config_path(), &json)
        .map_err(|e| format!("Failed saving config: {}", e))?;
    log("INFO", "UniMount user configuration saved.");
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

pub fn record_recent_image(file_path: &str, format: &str) {
    let file_name = Path::new(file_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(file_path)
        .to_string();
    let now = Utc::now().to_rfc3339();
    let _ = update_config(|cfg| {
        let pinned = cfg
            .recent_images
            .iter()
            .find(|r| r.file_path == file_path)
            .map(|r| r.pinned)
            .unwrap_or(false);
        cfg.recent_images.retain(|r| r.file_path != file_path);
        cfg.recent_images.insert(
            0,
            RecentImage {
                file_path: file_path.to_string(),
                file_name,
                format: format.to_uppercase(),
                pinned,
                last_mounted_at: now,
            },
        );
        if cfg.recent_images.len() > 25 {
            let mut kept = Vec::new();
            for item in cfg.recent_images.drain(..) {
                if item.pinned || kept.len() < 25 {
                    kept.push(item);
                }
            }
            cfg.recent_images = kept;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_roundtrip_and_atomic_write() {
        let _lock = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("UNIMOUNT_DATA_DIR", dir.path());
        std::env::set_var("UNIMOUNT_USER_DATA_DIR", dir.path());

        let mut cfg = UniMountConfig::default();
        cfg.global_settings.mount_profile = "forensic".to_string();
        save_config(&cfg).unwrap();

        let loaded = load_config();
        assert_eq!(loaded.global_settings.mount_profile, "forensic");
        assert!(loaded.global_settings.safe_unmount_on_shutdown);

        std::env::remove_var("UNIMOUNT_DATA_DIR");
        std::env::remove_var("UNIMOUNT_USER_DATA_DIR");
    }
}
