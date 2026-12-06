//! Centralized Security Primitives for UniMount Linux Native
//!
//! - 256-bit per-boot API Authentication Token (`X-UniMount-Token`) backed by `/dev/urandom`
//! - Constant-time token comparison, Origin & Host CSRF/DNS-rebinding guards
//! - Volatile secret zeroization (`zeroize_string`)
//! - Strict Linux path validators & sandboxed staging directory removal
//! - Desktop invoking-user home resolution (so `~` expands to real user home, not `/root`)

use crate::config::atomic_write_mode;
use crate::logging::{log, runtime_dir, system_data_dir};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub fn api_token_path() -> PathBuf {
    runtime_dir().join("api.token")
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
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

/// Resolve authorized GID for `/run/unimount/api.token` and `unimountd.sock`.
/// Prefers the dedicated `unimount` system group if present, else the primary desktop user's GID (>= 1000).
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

/// Generate a fresh 256-bit random hex token and persist it to `/run/unimount/api.token`.
/// Hardened to mode `0o640` owned by `root:<authorized_gid>` (or `0o600` if no human desktop user/group)
/// so unprivileged service accounts (`nobody`, `www-data`, guest UIDs) cannot read the token.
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
        log(
            "ERROR",
            &format!("[SECURITY] Failed writing API token {}: {}", tok_path.display(), e),
        );
    } else if is_root() {
        if let Some(gid) = auth_gid {
            if let Ok(cpath) = std::ffi::CString::new(tok_path.to_string_lossy().as_bytes()) {
                unsafe {
                    libc::chown(cpath.as_ptr(), 0, gid);
                }
            }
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

pub fn is_allowed_host(host: Option<&str>) -> bool {
    match host.map(str::trim).filter(|s| !s.is_empty()) {
        None => false,
        Some(h) => {
            let low = h.to_lowercase();
            low == "127.0.0.1"
                || low == "localhost"
                || low == format!("127.0.0.1:{}", crate::API_PORT)
                || low == format!("localhost:{}", crate::API_PORT)
        }
    }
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

/// Sanitize a mount option value so commas or control characters cannot inject extra options.
pub fn sanitize_mount_option_value(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

/// Detect the real invoking desktop user (uid, gid, username, home_dir) even when running as root daemon.
pub fn resolve_desktop_user() -> (u32, u32, String, PathBuf) {
    // 1. Check SUDO_USER / PKEXEC_UID
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if !sudo_user.is_empty() && sudo_user != "root" {
            if let Some(info) = lookup_passwd_by_name(&sudo_user) {
                return info;
            }
        }
    }
    if let Ok(pk_uid) = std::env::var("PKEXEC_UID") {
        if let Ok(uid) = pk_uid.parse::<u32>() {
            if uid >= 1000 {
                if let Some(info) = lookup_passwd_by_uid(uid) {
                    return info;
                }
            }
        }
    }
    // 2. If not root, use current effective user
    let euid = unsafe { libc::geteuid() };
    if euid >= 1000 {
        if let Some(info) = lookup_passwd_by_uid(euid) {
            return info;
        }
    }
    // 3. Running as root systemd service: find first non-system human user (UID >= 1000, < 65534)
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 6 {
                if let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                    if (1000..65534).contains(&uid) && Path::new(parts[5]).is_dir() {
                        return (uid, gid, parts[0].to_string(), PathBuf::from(parts[5]));
                    }
                }
            }
        }
    }
    (0, 0, "root".to_string(), PathBuf::from("/root"))
}

fn lookup_passwd_by_name(name: &str) -> Option<(u32, u32, String, PathBuf)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 && parts[0] == name {
            if let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                return Some((uid, gid, parts[0].to_string(), PathBuf::from(parts[5])));
            }
        }
    }
    None
}

fn lookup_passwd_by_uid(target_uid: u32) -> Option<(u32, u32, String, PathBuf)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 {
            if let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                if uid == target_uid {
                    return Some((uid, gid, parts[0].to_string(), PathBuf::from(parts[5])));
                }
            }
        }
    }
    None
}

/// Expand leading `~` to the desktop user's actual home directory (not `/root`).
pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return resolve_desktop_user().3;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return resolve_desktop_user().3.join(rest);
    }
    PathBuf::from(trimmed)
}

/// Returns true if path targets critical Linux OS system directories or block devices.
pub fn is_protected_linux_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        return true; // root `/`
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    // Permit UniMount user external mount directories strictly beneath `/run/media/<user>/<vol>/...`
    // while keeping `/run/unimount`, `/run/systemd`, `/run/media` itself, and `/run/media/<user>` protected.
    if let Some(rest) = trimmed.strip_prefix("/run/media/") {
        let segs: Vec<&str> = rest.split('/').filter(|x| !x.is_empty()).collect();
        if segs.len() >= 2 {
            return false;
        }
    }
    const PROTECTED: &[&str] = &[
        "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/opt", "/proc", "/root",
        "/run", "/sbin", "/srv", "/sys", "/usr", "/var",
    ];
    PROTECTED
        .iter()
        .any(|&prefix| trimmed == prefix || trimmed.starts_with(&format!("{}/", prefix)))
}

/// Validate a caller-supplied output file path (e.g. `convert_image` destination).
/// Prevents root arbitrary file overwrite attacks against system directories or symlinks.
pub fn validate_user_output_path(p: &Path) -> Result<(), String> {
    let raw = p.to_string_lossy();
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("Output path contains disallowed control characters.".to_string());
    }
    if !p.is_absolute() {
        return Err("Output path must be an absolute path.".to_string());
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Output path cannot contain '..' traversal.".to_string());
    }
    if is_protected_linux_path(p) {
        return Err(format!(
            "SECURITY BLOCK: Refused writing output into protected system path: {}",
            p.display()
        ));
    }
    if let Ok(meta) = p.symlink_metadata() {
        if meta.file_type().is_symlink() {
            return Err("SECURITY BLOCK: Refused overwriting symlink output target.".to_string());
        }
    }
    if let Some(parent) = p.parent() {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            if is_protected_linux_path(&canon_parent) {
                return Err(format!(
                    "SECURITY BLOCK: Canonical parent '{}' resolves to protected system path.",
                    canon_parent.display()
                ));
            }
        }
    }
    Ok(())
}

/// Verify an administrative script path is absolute, root-owned, and not group/world writable.
pub fn is_trusted_root_script(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if !p.is_absolute() || !p.is_file() {
        return false;
    }
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    meta.uid() == 0 && (meta.mode() & 0o022) == 0
}

/// Validate user-supplied Symlink Pin target path.
pub fn validate_symlink_pin_path(raw: &str, expanded: &Path) -> Result<(), String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(());
    }
    if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("Symlink path contains disallowed control characters.".to_string());
    }
    if Path::new(t).components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Symlink path cannot contain '..' traversal.".to_string());
    }
    if !expanded.is_absolute() {
        return Err("Symlink path must be an absolute path (or start with '~/').".to_string());
    }
    if is_protected_linux_path(expanded) {
        return Err(format!(
            "SECURITY BLOCK: Symlink pin cannot target protected Linux system directory: {}",
            expanded.display()
        ));
    }
    // Canonicalize nearest existing ancestor to block symlink-redirected escapes into `/etc`, `/usr`, etc.
    let mut anc = expanded.parent();
    while let Some(a) = anc {
        if a.exists() {
            if let Ok(canon) = fs::canonicalize(a) {
                if is_protected_linux_path(&canon) {
                    return Err(format!(
                        "SECURITY BLOCK: Symlink pin ancestor '{}' resolves to protected system directory.",
                        canon.display()
                    ));
                }
            }
            break;
        }
        anc = a.parent();
    }
    Ok(())
}

/// Sandboxed recursive deletion: ONLY permits deleting subdirectories strictly inside
/// `<data_dir>/{staging,mounts,cow}` — prevents arbitrary directory deletion.
pub fn safe_remove_managed_dir(target: &Path) -> Result<(), String> {
    if !target.exists() {
        return Ok(());
    }
    let canonical_target = fs::canonicalize(target).map_err(|e| e.to_string())?;
    let base = system_data_dir();
    let allowed_roots = [
        base.join("staging"),
        base.join("mounts"),
        base.join("cow"),
        base.join("overlays"),
    ];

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
    fn test_origin_host_url_and_token_validators() {
        assert!(is_allowed_origin(None));
        assert!(is_allowed_origin(Some("http://tauri.localhost")));
        assert!(is_allowed_origin(Some("https://tauri.localhost")));
        assert!(is_allowed_origin(Some("tauri://localhost")));
        assert!(!is_allowed_origin(Some("https://evil.example.com")));
        assert!(!is_allowed_origin(Some("http://tauri.localhost.evil.com")));

        assert!(is_allowed_host(Some("127.0.0.1:19845")));
        assert!(is_allowed_host(Some("localhost:19845")));
        assert!(!is_allowed_host(Some("evil.com:19845")));

        assert!(is_safe_http_url("https://mosyans.web.id"));
        assert!(!is_safe_http_url("file:///etc/passwd"));
        assert!(!is_safe_http_url("javascript:alert(1)"));

        assert!(constant_time_eq("abcdef", "abcdef"));
        assert!(!constant_time_eq("abcdef", "abcdeg"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn test_linux_path_and_sandboxed_delete_guards() {
        assert!(is_protected_linux_path(Path::new("/")));
        assert!(is_protected_linux_path(Path::new("/etc/fstab")));
        assert!(is_protected_linux_path(Path::new("/boot/efi")));
        assert!(is_protected_linux_path(Path::new("/usr/bin/sh")));
        assert!(is_protected_linux_path(Path::new("/run")));
        assert!(is_protected_linux_path(Path::new("/run/media")));
        assert!(is_protected_linux_path(Path::new("/run/media/alice")));
        assert!(is_protected_linux_path(Path::new("/run/unimount/api.token")));
        assert!(!is_protected_linux_path(Path::new("/run/media/alice/BackupUSB/out.img")));
        assert!(!is_protected_linux_path(Path::new("/home/alice/mnt/windows")));

        assert!(validate_symlink_pin_path("/etc/evil", Path::new("/etc/evil")).is_err());
        assert!(validate_symlink_pin_path("/home/alice/../etc/x", Path::new("/home/alice/../etc/x")).is_err());
        assert!(validate_symlink_pin_path("/home/alice/mnt/win11", Path::new("/home/alice/mnt/win11")).is_ok());

        // Symlink ancestor redirecting into `/etc` must be blocked even when leaf does not exist yet
        let sym_tmp = tempdir().unwrap();
        let sym_dir = sym_tmp.path().join("esc");
        let _ = std::os::unix::fs::symlink("/etc", &sym_dir);
        let escaped_target = sym_dir.join("new_sub").join("pin");
        assert!(validate_symlink_pin_path(
            &escaped_target.to_string_lossy(),
            &escaped_target
        )
        .is_err());

        let outside = tempdir().unwrap();
        assert!(safe_remove_managed_dir(outside.path()).is_err());
        assert!(outside.path().exists());
    }

    #[test]
    fn test_zeroize_and_recovery_key() {
        let mut s = "SuperSecret123!".to_string();
        zeroize_string(&mut s);
        assert!(s.is_empty());

        assert!(validate_recovery_key(
            "111111-222222-333333-444444-555555-666666-777777-888888"
        ));
        assert!(!validate_recovery_key("1234; rm -rf /"));
    }

    #[test]
    fn test_validate_user_output_path_and_trusted_script() {
        assert!(validate_user_output_path(Path::new("/etc/cron.d/pwn")).is_err());
        assert!(validate_user_output_path(Path::new("/opt/evil.img")).is_err());
        assert!(validate_user_output_path(Path::new("relative/out.qcow2")).is_err());
        assert!(validate_user_output_path(Path::new("/tmp/../etc/passwd")).is_err());
        let dir = tempdir().unwrap();
        let good = dir.path().join("converted.qcow2");
        assert!(validate_user_output_path(&good).is_ok());

        let sym = dir.path().join("link.qcow2");
        let _ = std::os::unix::fs::symlink("/etc/passwd", &sym);
        assert!(validate_user_output_path(&sym).is_err());

        // Relative or non-root temp scripts must never be trusted as root setup scripts
        assert!(!is_trusted_root_script(Path::new("linux/packaging/install-deps.sh")));
        let tmp_script = dir.path().join("fake.sh");
        let _ = fs::write(&tmp_script, "#!/bin/sh\n");
        let _ = fs::set_permissions(&tmp_script, fs::Permissions::from_mode(0o777));
        assert!(!is_trusted_root_script(&tmp_script));
    }
}
