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
    }

    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn load_config() -> UniMountConfig {
    let _guard = CONFIG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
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

pub fn save_config(cfg: &UniMountConfig) -> Result<(), String> {
    let _guard = CONFIG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut cfg = load_config();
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
    let _ = save_config(&cfg);
}

pub fn toggle_pin_recent_image(file_path: &str) -> serde_json::Value {
    let mut cfg = load_config();
    let Some(item) = cfg
        .recent_images
        .iter_mut()
        .find(|i| i.file_path.eq_ignore_ascii_case(file_path))
    else {
        return serde_json::json!({
            "success": false,
            "message": "Image tidak ditemukan di daftar Recent."
        });
    };

    item.pinned = !item.pinned;
    let now_pinned = item.pinned;
    let name = item.file_name.clone();

    let pinned: Vec<RecentImage> = cfg.recent_images.iter().filter(|i| i.pinned).cloned().collect();
    let unpinned: Vec<RecentImage> = cfg.recent_images.iter().filter(|i| !i.pinned).cloned().collect();
    cfg.recent_images = [pinned, unpinned].concat();
    let _ = save_config(&cfg);

    serde_json::json!({
        "success": true,
        "pinned": now_pinned,
        "message": if now_pinned { format!("{} di-pin!", name) } else { format!("{} di-unpin.", name) }
    })
}

pub fn remove_recent_image(file_path: &str) -> serde_json::Value {
    let mut cfg = load_config();
    cfg.recent_images
        .retain(|i| !i.file_path.eq_ignore_ascii_case(file_path));
    let _ = save_config(&cfg);
    serde_json::json!({
        "success": true,
        "message": "Item dihapus dari Recent Images."
    })
}

pub fn clear_recent_images() -> serde_json::Value {
    let mut cfg = load_config();
    cfg.recent_images.retain(|i| i.pinned);
    let _ = save_config(&cfg);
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

    let mut cfg = load_config();
    cfg.global_settings.mount_profile = prof.clone();
    let _ = save_config(&cfg);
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

