//! Centralized Security Primitives for UniMount Windows Native
//!
//! - 256-bit per-boot API Authentication Token (`X-UniMount-Token`) to prevent
//!   browser CSRF / DNS-rebinding attacks against the `LocalSystem` daemon API.
//! - Strict input validators for drive letters, recovery keys, volume labels,
//!   URLs, and PowerShell single-quoted literals.
//! - Sandboxed directory deletion guard (`safe_remove_managed_dir`) ensuring
//!   `remove_dir_all` can NEVER delete outside `%ProgramData%\UniMount\{staging,mounts,cow}`.

use crate::config::atomic_write;
use crate::logging::system_data_dir;
use std::fs;
use std::path::{Path, PathBuf};

pub fn api_token_path() -> PathBuf {
    system_data_dir().join("api.token")
}

/// Generate a fresh 256-bit random hex token and persist it to `%ProgramData%\UniMount\api.token`.
pub fn generate_and_store_api_token() -> String {
    let mut bytes = [0u8; 32];
    for b in &mut bytes {
        *b = rand::random::<u8>();
    }
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    let _ = atomic_write(&api_token_path(), &hex);
    hex
}

/// Read the active daemon API token for authorized local CLI / Desktop App IPC.
pub fn read_api_token() -> Option<String> {
    fs::read_to_string(api_token_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Constant-time token comparison to avoid timing side-channels.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validate that an HTTP `Origin` header is either absent (native CLI/Tauri)
/// or explicitly from Tauri / localhost UI — blocks all external websites.
pub fn is_allowed_origin(origin: Option<&str>) -> bool {
    match origin.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(orig) => {
            let low = orig.to_lowercase();
            low == "http://tauri.localhost"
                || low == "https://tauri.localhost"
                || low == "tauri://localhost"
                || low == format!("http://127.0.0.1:{}", crate::API_PORT)
                || low == format!("http://localhost:{}", crate::API_PORT)
        }
    }
}

/// Safely quote a string as a PowerShell single-quoted literal, rejecting NUL / CR / LF.
pub fn ps_single_quote(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("Input contains disallowed control characters (NUL/CR/LF).".to_string());
    }
    Ok(format!("'{}'", raw.replace('\'', "''")))
}

/// Validate a BitLocker 48-digit recovery password (`XXXXXX-XXXXXX-...`).
pub fn validate_recovery_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return true;
    }
    let digits: usize = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    let all_valid = trimmed.chars().all(|c| c.is_ascii_digit() || c == '-');
    all_valid && digits == 48 && trimmed.len() <= 60
}

/// Validate external URL scheme (strictly `https://` or `http://`).
pub fn is_safe_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Sanitize a FUSE/WinFsp mount option value so commas or control characters cannot inject options.
pub fn sanitize_mount_option_value(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

/// Sandboxed recursive deletion: ONLY permits deleting subdirectories strictly inside
/// `%ProgramData%\UniMount\{staging,mounts,cow}` — prevents arbitrary directory deletion!
pub fn safe_remove_managed_dir(target: &Path) -> Result<(), String> {
    if !target.exists() {
        return Ok(());
    }
    let canonical_target = fs::canonicalize(target).map_err(|e| e.to_string())?;
    let base = system_data_dir();
    let allowed_roots = [base.join("staging"), base.join("mounts"), base.join("cow")];

    let is_inside_managed = allowed_roots.iter().any(|root| {
        if let Ok(canon_root) = fs::canonicalize(root) {
            canonical_target != canon_root && canonical_target.starts_with(&canon_root)
        } else {
            false
        }
    });

    if !is_inside_managed {
        return Err(format!(
            "SECURITY BLOCK: Refused recursive deletion outside managed UniMount staging directory: {}",
            canonical_target.display()
        ));
    }

    fs::remove_dir_all(&canonical_target).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_origin_and_url_validators() {
        assert!(is_allowed_origin(None));
        assert!(is_allowed_origin(Some("http://tauri.localhost")));
        assert!(is_allowed_origin(Some("https://tauri.localhost")));
        assert!(!is_allowed_origin(Some("https://evil.example.com")));
        assert!(!is_allowed_origin(Some("http://tauri.localhost.evil.com")));

        assert!(is_safe_http_url("https://mosyans.web.id"));
        assert!(!is_safe_http_url("file:///C:/Windows/System32/calc.exe"));
        assert!(!is_safe_http_url("javascript:alert(1)"));
    }

    #[test]
    fn test_ps_quoting_and_recovery_key() {
        assert_eq!(ps_single_quote(r"C:\O'Neil\disk.iso").unwrap(), r"'C:\O''Neil\disk.iso'");
        assert!(ps_single_quote("bad\nInvoke-Expression").is_err());
        assert!(validate_recovery_key(
            "111111-222222-333333-444444-555555-666666-777777-888888"
        ));
        assert!(!validate_recovery_key("1234; calc.exe"));
    }

    #[test]
    fn test_sandboxed_delete_blocks_outside_dirs() {
        let outside = tempdir().unwrap();
        let res = safe_remove_managed_dir(outside.path());
        assert!(res.is_err());
        assert!(outside.path().exists());
    }

    #[test]
    fn test_constant_time_token() {
        assert!(constant_time_eq("abcdef", "abcdef"));
        assert!(!constant_time_eq("abcdef", "abcdeg"));
        assert!(!constant_time_eq("abc", "abcd"));
    }
}

