use crate::logging::{log, system_data_dir, user_data_dir};
use crate::models::{MountedImage, RecentImage, UniMountConfig};
use chrono::Utc;
use once_cell::sync::Lazy;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static CONFIG_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static IMAGES_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

pub fn system_config_path() -> PathBuf {
    system_data_dir().join("config.json")
}

pub fn user_config_path() -> PathBuf {
    user_data_dir().join("config.json")
}

pub fn mounted_images_path() -> PathBuf {
    system_data_dir().join("mounted_images.json")
}

pub fn daemon_pid_path() -> PathBuf {
    system_data_dir().join("unimountd.pid")
}

pub fn atomic_write(path: &Path, content: &str) -> std::io::Result<()> {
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
    fs::write(&tmp_path, content.as_bytes())?;

    // Crash-safe atomic replacement on Windows via MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let to_wide = |p: &Path| -> Vec<u16> {
            let mut v: Vec<u16> = OsStr::new(p).encode_wide().collect();
            v.push(0);
            v
        };
        let src_w = to_wide(&tmp_path);
        let dst_w = to_wide(path);
        for attempt in 0..4u32 {
            let ok = unsafe {
                MoveFileExW(
                    src_w.as_ptr(),
                    dst_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok != 0 {
                return Ok(());
            }
            if attempt < 3 {
                std::thread::sleep(std::time::Duration::from_millis(40));
            }
        }
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(not(windows))]
    {
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }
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
            log("WARN", &format!("Failed parsing config {:?}: {}, using defaults", path, e));
            UniMountConfig::default()
        }),
        Err(_) => UniMountConfig::default(),
    }
}

fn save_config_unlocked(cfg: &UniMountConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let sys = system_config_path();
    if atomic_write(&sys, &json).is_ok() {
        let _ = atomic_write(&user_config_path(), &json);
        log("INFO", "UniMount configuration saved.");
        return Ok(());
    }
    atomic_write(&user_config_path(), &json).map_err(|e| format!("Failed saving config: {}", e))?;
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

/// Atomic Read-Modify-Write under `CONFIG_MUTEX` so concurrent API/CLI calls never lose updates.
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
    let _ = update_config(|cfg| {
        let existing_pinned = cfg
            .recent_images
            .iter()
            .find(|i| i.file_path.eq_ignore_ascii_case(file_path))
            .map(|i| i.pinned)
            .unwrap_or(false);

        cfg.recent_images
            .retain(|i| !i.file_path.eq_ignore_ascii_case(file_path));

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

        let pinned: Vec<RecentImage> = cfg.recent_images.iter().filter(|i| i.pinned).cloned().collect();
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
            .find(|i| i.file_path.eq_ignore_ascii_case(file_path))
        else {
            return Err(serde_json::json!({
                "success": false,
                "message": "Image tidak ditemukan di daftar Recent."
            }));
        };

        item.pinned = !item.pinned;
        let now_pinned = item.pinned;
        let name = item.file_name.clone();

        let pinned: Vec<RecentImage> = cfg.recent_images.iter().filter(|i| i.pinned).cloned().collect();
        let unpinned: Vec<RecentImage> = cfg.recent_images.iter().filter(|i| !i.pinned).cloned().collect();
        cfg.recent_images = [pinned, unpinned].concat();

        Ok(serde_json::json!({
            "success": true,
            "pinned": now_pinned,
            "message": if now_pinned { format!("{} di-pin!", name) } else { format!("{} di-unpin.", name) }
        }))
    }) {
        Ok(Ok(v)) | Ok(Err(v)) => v,
        Err(e) => serde_json::json!({ "success": false, "message": e }),
    }
}

pub fn remove_recent_image(file_path: &str) -> serde_json::Value {
    let _ = update_config(|cfg| {
        cfg.recent_images
            .retain(|i| !i.file_path.eq_ignore_ascii_case(file_path));
    });
    serde_json::json!({
        "success": true,
        "message": "Item dihapus dari Recent Images."
    })
}

pub fn clear_recent_images() -> serde_json::Value {
    let _ = update_config(|cfg| {
        cfg.recent_images.retain(|i| i.pinned);
    });
    serde_json::json!({
        "success": true,
        "message": "Daftar Recent Images (unpinned) dibersihkan."
    })
}

pub fn set_mount_profile(profile: &str) -> serde_json::Value {
    let prof = profile.trim().to_lowercase();
    if !matches!(prof.as_str(), "normal" | "forensic" | "minimalist") {
        return serde_json::json!({
            "success": false,
            "message": format!("Profile '{}' tidak dikenal. Gunakan: normal | forensic | minimalist.", profile)
        });
    }

    if let Err(e) = update_config(|cfg| {
        cfg.global_settings.mount_profile = prof.clone();
    }) {
        return serde_json::json!({ "success": false, "message": e });
    }
    log("INFO", &format!("[PROFILE] Mount Profile diubah ke: {}", prof.to_uppercase()));

    let msg = match prof.as_str() {
        "forensic" => "Forensic / Safe Mode AKTIF: Semua mount baru & image dipaksa Strict Read-Only (0-bit write).",
        "minimalist" => "Minimalist Mode AKTIF: Partisi sistem (EFI, MSR, Recovery) disembunyikan dari UI.",
        _ => "Normal Mode AKTIF: Auto-mount berjalan sesuai aturan per-UUID.",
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
        let dir = tempdir().unwrap();
        std::env::set_var("UNIMOUNT_DATA_DIR", dir.path());

        let mut cfg = UniMountConfig::default();
        cfg.global_settings.mount_profile = "forensic".to_string();
        save_config(&cfg).unwrap();

        let loaded = load_config();
        assert_eq!(loaded.global_settings.mount_profile, "forensic");

        record_recent_image(r"C:\Images\ubuntu.iso", "iso");
        let res = toggle_pin_recent_image(r"C:\Images\ubuntu.iso");
        assert_eq!(res["pinned"], true);

        record_recent_image(r"C:\Images\temp.qcow2", "qcow2");
        let _ = clear_recent_images();
        let after = load_config();
        assert_eq!(after.recent_images.len(), 1);
        assert_eq!(after.recent_images[0].file_name, "ubuntu.iso");
    }
}

