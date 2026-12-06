//! Pure-Rust Diagnostic Debug Bundle Exporter (`UniMount-Linux-Debug-<timestamp>.zip`)

use crate::engines::{detect_distro_id, detect_init_system};
use crate::logging::{log, read_recent_logs};
use crate::security::{is_root, resolve_desktop_user};
use chrono::Local;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub fn export_debug_bundle(status_snapshot: &Value) -> Value {
    let (desktop_uid, desktop_gid, _, home_dir) = resolve_desktop_user();
    let desktop = home_dir.join("Desktop");
    let out_dir = if desktop.is_dir() { desktop } else { home_dir };
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let zip_path = out_dir.join(format!("UniMount-Linux-Debug-{}_{}.zip", ts, rand::random::<u16>()));

    // SECURITY: create_new + O_NOFOLLOW + mode 0640 prevents root symlink overwrite attacks
    let file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&zip_path)
    {
        Ok(f) => f,
        Err(e) => {
            return json!({
                "success": false,
                "message": format!("Failed creating debug bundle {:?}: {}", zip_path, e)
            });
        }
    };

    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    // 1. system_info.txt
    let (distro_id, distro_name) = detect_distro_id();
    let uname = Command::new("uname")
        .arg("-a")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let lsblk = Command::new("lsblk")
        .args(["-o", "NAME,SIZE,TYPE,FSTYPE,LABEL,PARTLABEL,MOUNTPOINT"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let proc_fs = fs::read_to_string("/proc/filesystems").unwrap_or_default();

    let sys_info = format!(
        "UniMount Linux Native Debug Bundle\nVersion: {}\nGenerated: {}\nDistro: {} ({})\nInit System: {}\nKernel: {}\n\n--- lsblk ---\n{}\n--- /proc/filesystems ---\n{}\n",
        crate::VERSION,
        Local::now().to_rfc3339(),
        distro_name,
        distro_id,
        detect_init_system(),
        uname,
        lsblk,
        proc_fs
    );

    if zip.start_file("system_info.txt", opts).is_ok() {
        let _ = zip.write_all(sys_info.as_bytes());
    }

    // 2. status_snapshot.json
    if zip.start_file("status_snapshot.json", opts).is_ok() {
        let pretty = serde_json::to_string_pretty(status_snapshot).unwrap_or_default();
        let _ = zip.write_all(pretty.as_bytes());
    }

    // 3. unimountd.log (last 500 lines)
    if zip.start_file("unimountd.log", opts).is_ok() {
        let logs = read_recent_logs(500).join("\n");
        let _ = zip.write_all(logs.as_bytes());
    }

    let finished_file = match zip.finish() {
        Ok(f) => f,
        Err(e) => return json!({ "success": false, "message": format!("Failed finalizing zip: {}", e) }),
    };

    if is_root() && desktop_uid >= 1000 {
        use std::os::unix::io::AsRawFd;
        // fchown on the open O_CREAT|O_EXCL|O_NOFOLLOW FD prevents TOCTOU symlink-swap attacks
        unsafe {
            libc::fchown(finished_file.as_raw_fd(), desktop_uid, desktop_gid);
        }
    }
    drop(finished_file);

    let path_str = zip_path.to_string_lossy().to_string();
    log("INFO", &format!("[DIAG] Exported debug bundle to {}", path_str));
    json!({
        "success": true,
        "zip_path": path_str,
        "message": format!("SUKSES: Debug bundle exported to {}", path_str)
    })
}
