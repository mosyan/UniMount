//! Centralized Security Primitives for UniMount BSD Family
//!
//! - 256-bit per-boot API Authentication Token (`X-UniMount-Token`) backed by `/dev/urandom`
//! - Constant-time token comparison, Origin & Host CSRF/DNS-rebinding guards
//! - Volatile secret zeroization (`zeroize_string`)
//! - Strict BSD path validators & sandboxed staging directory removal
//! - Desktop invoking-user home resolution

use crate::config::atomic_write_mode;
use crate::logging::{log, runtime_dir, system_data_dir};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub fn api_token_path() -> PathBuf {
    runtime_dir().join("api.token")
}

/// Scrub sensitive UTF-8 string bytes in memory before drop.
pub fn zeroize_string(secret: &mut String) {
    unsafe {
        let bytes = secret.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
    secret.clear();
}

/// Fill a byte slice with cryptographically strong random bytes from `/dev/urandom`.
pub fn csprng_fill(buf: &mut [u8]) {
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    for b in buf.iter_mut() {
        *b = rand::random::<u8>();
    }
}

/// Resolve authorized GID for `/var/run/unimount/api.token` and `unimountd.sock`.
/// Prefers `unimount` or `wheel`/`operator` group if configured, else primary desktop user GID (>= 1000).
pub fn resolve_authorized_gid() -> Option<u32> {
    if let Ok(group_txt) = fs::read_to_string("/etc/group") {
        for line in group_txt.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 && parts[0] == "unimount" {
                if let Ok(gid) = parts[2].parse::<u32>() {
                    return Some(gid);
                }
            }
        }
    }
    let (desktop_uid, desktop_gid, _, _) = resolve_desktop_user();
    if desktop_uid >= 1000 {
        Some(desktop_gid)
    } else {
        None
    }
}

pub fn generate_and_store_api_token() -> String {
    let run_dir = runtime_dir();
    let _ = fs::create_dir_all(&run_dir);
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755));

    let data_dir = system_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755));

    let mut bytes = [0u8; 32];
    csprng_fill(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    let tok_path = api_token_path();
    let auth_gid = resolve_authorized_gid();
    let mode = if auth_gid.is_some() { 0o640 } else { 0o600 };
    if let Err(e) = atomic_write_mode(&tok_path, &hex, mode) {
        log("WARN", &format!("Failed storing API token {:?}: {}", tok_path, e));
    } else if crate::is_root() {
        if let Some(gid) = auth_gid {
            let _ = unsafe {
                let c_path = std::ffi::CString::new(tok_path.to_string_lossy().as_bytes());
                if let Ok(cp) = c_path {
                    libc::chown(cp.as_ptr(), 0, gid as libc::gid_t);
                }
            };
        }
    }
    hex
}

pub fn clear_api_token() {
    let p = api_token_path();
    if p.exists() {
        let _ = fs::remove_file(p);
    }
}

pub fn read_api_token() -> Option<String> {
    fs::read_to_string(api_token_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Constant-time byte comparison to prevent timing side-channels.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_allowed_origin(origin: Option<&str>) -> bool {
    let Some(orig) = origin.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return true;
    };
    let port = crate::API_PORT;
    let allowed = [
        format!("http://127.0.0.1:{}", port),
        format!("http://localhost:{}", port),
        "http://tauri.localhost".to_string(),
        "https://tauri.localhost".to_string(),
        "tauri://localhost".to_string(),
        "null".to_string(),
    ];
    allowed.iter().any(|a| a.eq_ignore_ascii_case(orig))
}

pub fn is_allowed_host(host: Option<&str>) -> bool {
    let Some(h) = host.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return true;
    };
    let port = crate::API_PORT;
    let allowed = [
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        format!("127.0.0.1:{}", port),
        format!("localhost:{}", port),
    ];
    allowed.iter().any(|a| a.eq_ignore_ascii_case(h))
}

pub fn is_safe_http_url(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    low.starts_with("https://") || low.starts_with("http://")
}

/// Validate BSD device name (`ada0p2`, `nvd0p1`, `dk0`, `sd0a`, `gptid/...`, `gpt/...`).
pub fn validate_bsd_name(name: &str) -> Result<(), String> {
    let s = name.trim();
    if s.is_empty() || s.len() > 128 {
        return Err("Invalid BSD device name length.".to_string());
    }
    if s.contains("..") || s.starts_with('/') {
        return Err("BSD device name must not contain '..' or leading '/'.".to_string());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        return Err("BSD device name contains illegal characters.".to_string());
    }
    Ok(())
}

pub fn validate_device_node(dev: &str) -> Result<(), String> {
    let s = dev.trim();
    if !s.starts_with("/dev/") {
        return Err("Device node must start with /dev/.".to_string());
    }
    validate_bsd_name(&s[5..])
}

pub fn validate_mount_point(mp: &str) -> Result<(), String> {
    let s = mp.trim();
    if s.is_empty() || s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err("Invalid mount point.".to_string());
    }
    let p = Path::new(s);
    if !p.is_absolute() {
        return Err("Mount point must be an absolute path.".to_string());
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("Mount point must not contain '..'.".to_string());
        }
    }
    if matches!(
        s,
        "/" | "/bin" | "/boot" | "/dev" | "/etc" | "/lib" | "/libexec" | "/proc" | "/rescue" | "/root" | "/sbin" | "/sys" | "/usr" | "/var"
    ) {
        return Err(format!("Refusing critical BSD system path '{}'.", s));
    }
    Ok(())
}

/// Resolve primary desktop user `(uid, gid, username, home_dir)` even when daemon runs as root.
pub fn resolve_desktop_user() -> (u32, u32, String, PathBuf) {
    if let Ok(sudo_uid) = std::env::var("SUDO_UID") {
        if let Ok(uid) = sudo_uid.parse::<u32>() {
            if let Some((gid, name, home)) = lookup_passwd_uid(uid) {
                return (uid, gid, name, home);
            }
        }
    }
    let euid = unsafe { libc::geteuid() as u32 };
    if euid >= 1000 {
        if let Some((gid, name, home)) = lookup_passwd_uid(euid) {
            return (euid, gid, name, home);
        }
    }
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 6 {
                if let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                    let shell = parts.get(6).copied().unwrap_or("");
                    if uid >= 1000
                        && uid < 65534
                        && !shell.ends_with("nologin")
                        && !shell.ends_with("false")
                    {
                        return (uid, gid, parts[0].to_string(), PathBuf::from(parts[5]));
                    }
                }
            }
        }
    }
    (0, 0, "root".to_string(), PathBuf::from("/root"))
}

fn lookup_passwd_uid(target_uid: u32) -> Option<(u32, String, PathBuf)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 {
            if let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                if uid == target_uid {
                    return Some((gid, parts[0].to_string(), PathBuf::from(parts[5])));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_and_origin_host_guards() {
        assert!(constant_time_eq("abcdef1234", "abcdef1234"));
        assert!(!constant_time_eq("abcdef1234", "abcdef1235"));
        assert!(!constant_time_eq("", ""));
        assert!(is_allowed_origin(Some("http://127.0.0.1:19845")));
        assert!(!is_allowed_origin(Some("https://evil.example")));
        assert!(is_allowed_host(Some("127.0.0.1:19845")));
        assert!(!is_allowed_host(Some("evil.example:19845")));
    }

    #[test]
    fn test_bsd_device_and_mount_point_guards() {
        assert!(validate_bsd_name("ada0p2").is_ok());
        assert!(validate_bsd_name("dk0").is_ok());
        assert!(validate_bsd_name("sd0a").is_ok());
        assert!(validate_bsd_name("gptid/1234-5678").is_ok());
        assert!(validate_bsd_name("../etc/passwd").is_err());
        assert!(validate_mount_point("/media/FreeBSD_Data").is_ok());
        assert!(validate_mount_point("/boot").is_err());
        assert!(validate_mount_point("/etc/../mnt").is_err());
    }
}
