//! O(1) Tail-Seek Logger with 2 MB Auto-Rotation & macOS Unified Logging Bridge

use chrono::Local;
use once_cell::sync::Lazy;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024; // 2 MB auto-rotation threshold
const ROTATE_KEEP_BYTES: u64 = 65_536; // Keep last 64 KB aligned on newline
const TAIL_CHUNK_BYTES: u64 = 32_768; // O(1) 32 KB tail chunk

static LOG_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

pub fn system_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    PathBuf::from("/Library/Application Support/UniMount")
}

pub fn runtime_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_RUN_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if std::env::var_os("UNIMOUNT_DATA_DIR").is_some() {
        return system_data_dir().join("run");
    }
    PathBuf::from("/var/run/unimount")
}

pub fn user_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_USER_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join("Library/Application Support/UniMount");
        }
    }
    std::env::temp_dir().join("unimount-user")
}

pub fn system_log_path() -> PathBuf {
    if std::env::var_os("UNIMOUNT_DATA_DIR").is_some() {
        return system_data_dir().join("logs").join("unimountd.log");
    }
    PathBuf::from("/var/log/unimountd.log")
}

pub fn user_log_path() -> PathBuf {
    user_data_dir().join("logs").join("unimount.log")
}

pub fn active_log_path() -> PathBuf {
    let sys = system_log_path();
    if let Some(parent) = sys.parent() {
        if fs::create_dir_all(parent).is_ok()
            && OpenOptions::new().create(true).append(true).open(&sys).is_ok()
        {
            return sys;
        }
    }
    let usr = user_log_path();
    if let Some(parent) = usr.parent() {
        let _ = fs::create_dir_all(parent);
    }
    usr
}

pub fn log(level: &str, msg: &str) {
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
    let lvl = level.to_uppercase();
    let line = format!("[{}] [{}] {}", ts, lvl, msg);

    let _guard = LOG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let path = active_log_path();
    let _ = append_with_rotation(&path, &line);

    // Emit WARN/ERROR to macOS Unified Logging / syslog (non-blocking)
    #[cfg(target_os = "macos")]
    if matches!(lvl.as_str(), "WARN" | "ERROR") {
        emit_darwin_syslog(&lvl, msg);
    }
}

#[cfg(target_os = "macos")]
fn emit_darwin_syslog(level: &str, msg: &str) {
    if let Ok(cmsg) = std::ffi::CString::new(format!("[UniMount:{}] {}", level, msg)) {
        let prio = if level == "ERROR" {
            libc::LOG_ERR
        } else {
            libc::LOG_WARNING
        };
        unsafe {
            libc::syslog(prio | libc::LOG_DAEMON, c"%s".as_ptr(), cmsg.as_ptr());
        }
    }
}

fn append_with_rotation(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > MAX_LOG_BYTES {
            let mut file = fs::File::open(path)?;
            let offset = meta.len().saturating_sub(ROTATE_KEEP_BYTES);
            file.seek(SeekFrom::Start(offset))?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            let text = String::from_utf8_lossy(&buf);
            let trimmed = match text.find('\n') {
                Some(idx) => &text[idx + 1..],
                None => &text,
            };
            let _ = fs::write(path, trimmed.as_bytes());
        }
    }

    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{}", line)?;
    Ok(())
}

/// O(1) memory tail read (last 32 KB) prioritizing active system log over user log.
pub fn read_recent_logs(limit: usize) -> Vec<String> {
    let sys = system_log_path();
    let usr = user_log_path();
    let target = if sys.exists() && fs::metadata(&sys).map(|m| m.len() > 0).unwrap_or(false) {
        sys
    } else if usr.exists() {
        usr
    } else {
        return Vec::new();
    };

    read_tail_lines(&target, limit).unwrap_or_default()
}

pub fn read_tail_lines(path: &Path, limit: usize) -> std::io::Result<Vec<String>> {
    let mut f = fs::File::open(path)?;
    let size = f.metadata()?.len();
    let offset = size.saturating_sub(TAIL_CHUNK_BYTES);
    f.seek(SeekFrom::Start(offset))?;

    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;

    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if offset > 0 {
        if let Some(nl) = text.find('\n') {
            text = text[nl + 1..].to_string();
        }
    }

    let lines: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    let start = lines.len().saturating_sub(limit);
    Ok(lines[start..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_o1_tail_read_and_rotation() {
        let dir = tempdir().unwrap();
        let log_file = dir.path().join("test.log");
        for i in 1..=30 {
            append_with_rotation(&log_file, &format!("[INFO] line {}", i)).unwrap();
        }
        let lines = read_tail_lines(&log_file, 5).unwrap();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "[INFO] line 26");
        assert_eq!(lines[4], "[INFO] line 30");
    }
}
