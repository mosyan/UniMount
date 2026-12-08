//! Symlink-Safe Debug Bundle Exporter (`UniMount-Debug-<timestamp>.zip`)

use crate::logging::{log, read_recent_logs};
use crate::platform_probe::get_platform_capabilities;
use crate::security::{is_root, resolve_desktop_user};
use chrono::Local;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub fn export_debug_bundle(status_snapshot: &Value) -> Value {
    let (uid, gid, _uname, home) = resolve_desktop_user();
    let desktop = home.join("Desktop");
    let out_dir = if desktop.is_dir() { desktop } else { home };
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let zip_name = format!("UniMount-Debug-{}-{:04x}.zip", ts, rand::random::<u16>());
    let zip_path = out_dir.join(&zip_name);

    let file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&zip_path)
    {
        Ok(f) => f,
        Err(e) => {
            return json!({
                "success": false,
                "message": format!("Failed creating debug bundle {}: {}", zip_path.display(), e)
            });
        }
    };

    if is_root() && uid >= 501 {
        unsafe {
            libc::fchown(file.as_raw_fd(), uid, gid);
        }
    }

    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let sw_vers = Command::new("/usr/bin/sw_vers")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let mount_out = Command::new("/sbin/mount")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let diskutil_out = Command::new("/usr/sbin/diskutil")
        .arg("list")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let sys_info = format!(
        "=== UniMount macOS Rust v{} ===\n{}\n=== /sbin/mount ===\n{}\n=== diskutil list ===\n{}\n",
        crate::VERSION,
        sw_vers,
        mount_out,
        diskutil_out
    );

    if zw.start_file("system_info.txt", opts).is_ok() {
        let _ = zw.write_all(sys_info.as_bytes());
    }
    if zw.start_file("platform_capabilities.json", opts).is_ok() {
        let caps = serde_json::to_string_pretty(&get_platform_capabilities(false)).unwrap_or_default();
        let _ = zw.write_all(caps.as_bytes());
    }
    if zw.start_file("status_snapshot.json", opts).is_ok() {
        let snap = serde_json::to_string_pretty(status_snapshot).unwrap_or_default();
        let _ = zw.write_all(snap.as_bytes());
    }
    if zw.start_file("recent_logs.txt", opts).is_ok() {
        let logs = read_recent_logs(500).join("\n");
        let _ = zw.write_all(logs.as_bytes());
    }

    if let Err(e) = zw.finish() {
        let _ = fs::remove_file(&zip_path);
        return json!({ "success": false, "message": format!("Failed finalizing zip: {}", e) });
    }

    log("INFO", &format!("[DIAG] Exported debug bundle to {}", zip_path.display()));
    json!({
        "success": true,
        "path": zip_path.to_string_lossy(),
        "message": format!("Debug bundle exported to {}.", zip_path.display())
    })
}

