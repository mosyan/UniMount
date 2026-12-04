//! One-Click Export Debug Bundle (`.zip`) for Windows Diagnostics & GitHub Issues

use crate::config::load_config;
use crate::engines::{detect_engines, detect_image_engines, is_elevated};
use crate::images::load_mounted_images;
use crate::logging::{log, system_log_path, user_log_path};
use crate::win32_disk::scan_partitions;
use chrono::Local;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub fn export_debug_bundle() -> Value {
    let ts = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let desktop = std::env::var("USERPROFILE")
        .map(|h| PathBuf::from(h).join("Desktop"))
        .ok()
        .filter(|d| d.is_dir())
        .unwrap_or_else(std::env::temp_dir);

    let zip_path = desktop.join(format!("UniMount-Win-Debug-{}.zip", ts));
    let engines = detect_engines(true);
    let img_engines = detect_image_engines();
    let parts = scan_partitions(true);
    let mounted_images = load_mounted_images();
    let cfg = load_config();

    let win_ver = if cfg!(windows) {
        Command::new("cmd.exe")
            .args(["/C", "ver"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|_| "Windows".to_string())
    } else {
        std::env::consts::OS.to_string()
    };

    let sys_info = format!(
        "UniMount Windows Native Debug Bundle ({})\n\
         Version: {}\n\
         Daemon PID: {} | Elevated/SYSTEM: {}\n\
         Mount Profile: {}\n\n\
         === OS Version ===\n{}\n",
        chrono::Utc::now().to_rfc3339(),
        crate::VERSION,
        std::process::id(),
        is_elevated(),
        cfg.global_settings.mount_profile,
        win_ver
    );

    let snapshot = serde_json::to_string_pretty(&json!({
        "platform": "windows",
        "engines": engines,
        "image_engines": img_engines,
        "partitions": parts,
        "mounted_images": mounted_images
    }))
    .unwrap_or_else(|_| "{}".to_string());

    let result = (|| -> Result<(), String> {
        let file = File::create(&zip_path).map_err(|e| e.to_string())?;
        let mut zip = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        zip.start_file("system_info.txt", opts).map_err(|e| e.to_string())?;
        zip.write_all(sys_info.as_bytes()).map_err(|e| e.to_string())?;

        zip.start_file("status_snapshot.json", opts).map_err(|e| e.to_string())?;
        zip.write_all(snapshot.as_bytes()).map_err(|e| e.to_string())?;

        let sys_log = system_log_path();
        if sys_log.exists() {
            if let Ok(bytes) = fs::read(&sys_log) {
                zip.start_file("unimountd.log", opts).map_err(|e| e.to_string())?;
                zip.write_all(&bytes).map_err(|e| e.to_string())?;
            }
        }
        let usr_log = user_log_path();
        if usr_log.exists() {
            if let Ok(bytes) = fs::read(&usr_log) {
                zip.start_file("unimountd_user.log", opts).map_err(|e| e.to_string())?;
                zip.write_all(&bytes).map_err(|e| e.to_string())?;
            }
        }

        zip.finish().map_err(|e| e.to_string())?;
        Ok(())
    })();

    match result {
        Ok(_) => {
            log("INFO", &format!("[DEBUG-BUNDLE] Debug bundle diekspor ke {}", zip_path.display()));
            json!({
                "success": true,
                "zip_path": zip_path.to_string_lossy(),
                "message": format!("Debug Bundle berhasil diekspor ke {}", zip_path.display())
            })
        }
        Err(e) => json!({
            "success": false,
            "message": format!("Gagal membuat zip debug bundle: {}", e)
        }),
    }
}

