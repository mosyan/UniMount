//! Centralized Security Primitives for UniMount Windows Native
//!
//! - 256-bit per-boot API Authentication Token (`X-UniMount-Token`) to prevent
//!   browser CSRF / DNS-rebinding attacks against the `LocalSystem` daemon API.
//! - Strict input validators for drive letters, recovery keys, volume labels,
//!   URLs, and PowerShell single-quoted literals.
//! - Sandboxed directory deletion guard (`safe_remove_managed_dir`) ensuring
//!   `remove_dir_all` can NEVER delete outside `%ProgramData%\UniMount\{staging,mounts,cow}`.

use crate::config::atomic_write;
use crate::logging::{log, system_data_dir};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub fn api_token_path() -> PathBuf {
    system_data_dir().join("api.token")
}

/// Create a `std::process::Command` with `CREATE_NO_WINDOW` (`0x08000000`) on Windows
/// so background utilities never flash console windows in GUI / Tray mode.
pub fn hidden_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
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

/// Fill a byte slice with cryptographically strong random bytes (`BCryptGenRandom` on Windows).
pub fn csprng_fill(buf: &mut [u8]) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return;
        }
    }
    for b in buf.iter_mut() {
        *b = rand::random::<u8>();
    }
}

/// Harden NTFS DACL on `%ProgramData%\UniMount` (directory or `api.token`) so unprivileged
/// non-admin users CANNOT write, tamper with `config.json` / `mounted_images.json`, or plant junctions,
/// and only SYSTEM, Administrators, and interactive local desktop sessions can read `api.token`.
pub fn apply_restrictive_system_dacl(target: &Path, is_secret_file: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            PROTECTED_DACL_SECURITY_INFORMATION,
        };

        // SY = SYSTEM, BA = Builtin Administrators, IU = Interactive User (Read/Execute only)
        let sddl = if is_secret_file {
            "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;IU)"
        } else {
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;IU)"
        };

        let to_wide = |s: &OsStr| -> Vec<u16> {
            let mut v: Vec<u16> = s.encode_wide().collect();
            v.push(0);
            v
        };
        let sddl_w = to_wide(OsStr::new(sddl));
        let path_w = to_wide(target.as_os_str());

        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let mut sd_size: u32 = 0;
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            ) == 0
            {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut dacl_present = 0i32;
            let mut dacl_defaulted = 0i32;
            let mut p_dacl: *mut ACL = std::ptr::null_mut();
            let got = GetSecurityDescriptorDacl(
                sd,
                &mut dacl_present,
                &mut p_dacl,
                &mut dacl_defaulted,
            );
            let res = if got != 0 && dacl_present != 0 {
                SetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    p_dacl,
                    std::ptr::null(),
                )
            } else {
                1
            };
            LocalFree(sd);
            if res != ERROR_SUCCESS {
                return Err(format!("SetNamedSecurityInfoW failed with Win32 error {}", res));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (target, is_secret_file);
    }
    Ok(())
}

/// Generate a fresh 256-bit random hex token and persist it to `%ProgramData%\UniMount\api.token`.
pub fn generate_and_store_api_token() -> String {
    let data_dir = system_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    if let Err(e) = apply_restrictive_system_dacl(&data_dir, false) {
        log("WARN", &format!("[SECURITY] Failed hardening data dir ACL: {}", e));
    }

    let mut bytes = [0u8; 32];
    csprng_fill(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    let tok_path = api_token_path();
    if let Err(e) = atomic_write(&tok_path, &hex) {
        log("ERROR", &format!("[SECURITY] Failed writing API token {}: {}", tok_path.display(), e));
    } else if let Err(e) = apply_restrictive_system_dacl(&tok_path, true) {
        log("WARN", &format!("[SECURITY] Failed hardening API token ACL: {}", e));
    }
    hex
}

pub fn clear_api_token() {
    let p = api_token_path();
    if p.exists() {
        let _ = fs::remove_file(p);
    }
}

/// Extract an uppercase drive letter ONLY if `mp` is a genuine Windows drive root (`X:` or `X:\`),
/// NEVER from a folder mount path like `C:\ProgramData\UniMount\mounts\disk1`!
pub fn extract_drive_root_letter(mp: &str) -> Option<char> {
    let trimmed = mp.trim().trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Strip Windows verbatim `\\?\` prefix cleanly for external CLI tools while keeping UNC `\\server\share`.
pub fn strip_verbatim_prefix(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        p.to_string()
    }
}

/// Returns true if path targets raw Win32 devices (`\\.\`), UNC shares, OS folders, or drive roots.
pub fn is_protected_os_or_device_path(raw: &str, p: &Path) -> bool {
    let t = raw.trim();
    if t.starts_with(r"\\.\") || t.starts_with(r"\\?\PhysicalDrive") || t.starts_with(r"\\") {
        return true;
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    if extract_drive_root_letter(t).is_some() {
        return true;
    }
    let low = strip_verbatim_prefix(&p.to_string_lossy()).to_lowercase();
    let protected_envs = ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"];
    for var in protected_envs {
        if let Ok(val) = std::env::var(var) {
            let v_low = val.trim().trim_end_matches('\\').to_lowercase();
            if !v_low.is_empty() && (low == v_low || low.starts_with(&format!("{}\\", v_low))) {
                return true;
            }
        }
    }
    low.contains(r":\windows\") || low.ends_with(r":\windows") || low.contains(r":\program files")
}

/// Validate user-supplied NTFS Symlink / Junction Pin target path.
pub fn validate_symlink_pin_path(raw: &str, expanded: &Path) -> Result<(), String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(());
    }
    if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("Symlink path contains disallowed control characters.".to_string());
    }
    if Path::new(t).components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Symlink path tidak boleh mengandung '..' traversal.".to_string());
    }
    if is_protected_os_or_device_path(t, expanded)
        || is_protected_os_or_device_path(&expanded.to_string_lossy(), expanded)
    {
        return Err(format!(
            "SECURITY BLOCK: Symlink pin tidak boleh mengarah ke folder sistem Windows, Program Files, ProgramData, UNC, atau drive root ({}).",
            expanded.display()
        ));
    }
    Ok(())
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

    #[test]
    fn test_drive_root_letter_and_symlink_guard() {
        assert_eq!(extract_drive_root_letter("C:\\"), Some('C'));
        assert_eq!(extract_drive_root_letter("e:"), Some('E'));
        assert_eq!(extract_drive_root_letter(r"C:\ProgramData\UniMount\mounts\disk1"), None);
        assert_eq!(extract_drive_root_letter(r"\\server\share"), None);

        assert!(validate_symlink_pin_path(r"C:\Windows\System32\evil", Path::new(r"C:\Windows\System32\evil")).is_err());
        assert!(validate_symlink_pin_path(r"C:\Users\alice\..\Windows", Path::new(r"C:\Users\alice\..\Windows")).is_err());
        assert!(validate_symlink_pin_path(r"\\attacker\share\pin", Path::new(r"\\attacker\share\pin")).is_err());
        assert!(validate_symlink_pin_path(r"C:\Users\alice\mnt\linux", Path::new(r"C:\Users\alice\mnt\linux")).is_ok());
    }
}

