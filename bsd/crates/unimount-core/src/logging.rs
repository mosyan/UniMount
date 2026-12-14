//! O(1) Tail-Seek Logger with 2 MB Auto-Rotation for UniMount BSD Family

use chrono::Local;
use once_cell::sync::Lazy;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
const ROTATE_KEEP_BYTES: u64 = 65_536;
const TAIL_CHUNK_BYTES: u64 = 32_768;

static LOG_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

pub fn system_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("UNIMOUNT_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    PathBuf::from("/var/db/unimount")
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
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("unimount");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".local/share/unimount");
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
    let line = format!("[{}] [{}] {}", ts, level.to_uppercase(), msg);

    let _guard = LOG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let path = active_log_path();
    let _ = append_with_rotation(&path, &line);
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

pub fn read_recent_logs(limit: usize) -> Vec<String> {
    let sys = system_log_path();
    let usr = user_log_path();
    let path = if sys.exists() {
        sys
    } else if usr.exists() {
        usr
    } else {
        return Vec::new();
    };

    let Ok(mut f) = fs::File::open(&path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(TAIL_CHUNK_BYTES);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text
        .lines()
        .skip(if start > 0 { 1 } else { 0 })
        .map(|l| l.to_string())
        .collect();
    if lines.len() > limit {
        lines.drain(0..lines.len() - limit);
    }
    lines
}
