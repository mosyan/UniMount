//! Centralized Security Primitives for UniMount macOS Native Edition
//!
//! - 256-bit per-boot API Authentication Token (`X-UniMount-Token`) via `/dev/urandom`
//! - Constant-time token comparison, Origin & Host CSRF/DNS-rebinding guards
//! - Volatile secret zeroization (`zeroize_string`)
//! - Real macOS console-user resolution (`/dev/console` stat / `SUDO_USER`)
//! - Strict macOS protected path guards (`/System`, `/Library`, `/usr`, `/private/etc`, etc.)
//! - Sandboxed recursive deletion strictly within managed UniMount staging directories

use crate::config::atomic_write_mode_owned;
use crate::logging::{log, runtime_dir, system_data_dir};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

/// Resolve authorized GID for `/var/run/unimount/api.token` and `unimountd.sock`.
/// Prefers macOS `admin` group (GID 80) when the desktop console user belongs to `admin`
/// (preventing unprivileged standard/guest users in `staff` GID 20 from reaching the root daemon).
pub fn resolve_authorized_gid() -> Option<u32> {
    let (uid, gid, uname, _) = resolve_desktop_user();
    if uid >= 501 {
        if user_in_admin_group(&uname) {
            return Some(80);
        }
        return Some(gid);
    }
    Some(80)
}

fn user_in_admin_group(username: &str) -> bool {
    if username.is_empty() || username == "root" {
        return true;
    }
    let Ok(out) = std::process::Command::new("/usr/bin/id")
        .args(["-Gn", username])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .any(|g| g == "admin")
}

/// Recursively chown a managed staging/extract directory and ensure Finder-readable permissions
/// (`u+rwX,go+rX`) so non-root users can immediately browse extracted archives in Finder.
pub fn chown_dir_to_desktop_user(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let (uid, gid, _, _) = resolve_desktop_user();
    fn walk(p: &Path, uid: u32, gid: u32, root: bool) {
        if let Ok(meta) = p.symlink_metadata() {
            if meta.file_type().is_symlink() {
                return;
            }
            if root && uid >= 501 {
                if let Ok(cpath) = std::ffi::CString::new(p.to_string_lossy().as_bytes()) {
                    unsafe {
                        libc::chown(cpath.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
                    }
                }
            }
            let cur = meta.mode();
            let desired = if meta.is_dir() {
                (cur & 0o777) | 0o755
            } else {
                (cur & 0o666) | 0o644
            };
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(desired));
            if meta.is_dir() {
                if let Ok(entries) = fs::read_dir(p) {
                    for entry in entries.flatten() {
                        walk(&entry.path(), uid, gid, root);
                    }
                }
            }
        }
    }
    walk(dir, uid, gid, is_root());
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
    let owner = if is_root() {
        auth_gid.map(|gid| (0u32, gid))
    } else {
        None
    };
    if let Err(e) = atomic_write_mode_owned(&tok_path, &hex, mode, owner) {
        log(
            "ERROR",
            &format!("[SECURITY] Failed writing API token {}: {}", tok_path.display(), e),
        );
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

pub fn is_allowed_origin(origin: Option<&str>) -> bool {
    match origin.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(orig) => {
            let low = orig.to_lowercase();
            let port = crate::active_api_port();
            low == "http://tauri.localhost"
                || low == "https://tauri.localhost"
                || low == "tauri://localhost"
                || low == format!("http://127.0.0.1:{}", port)
                || low == format!("http://localhost:{}", port)
        }
    }
}

pub fn is_allowed_host(host: Option<&str>) -> bool {
    match host.map(str::trim).filter(|s| !s.is_empty()) {
        None => false,
        Some(h) => {
            let low = h.to_lowercase();
            let port = crate::active_api_port();
            low == "127.0.0.1"
                || low == "localhost"
                || low == format!("127.0.0.1:{}", port)
                || low == format!("localhost:{}", port)
        }
    }
}

pub fn validate_recovery_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return true;
    }
    let digits: usize = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    let all_valid = trimmed.chars().all(|c| c.is_ascii_digit() || c == '-');
    all_valid && digits == 48 && trimmed.len() <= 60
}

pub fn is_safe_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
}

pub fn sanitize_mount_option_value(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

/// Resolve the active macOS desktop console user `(uid, gid, username, home_dir)`
/// even when running inside a root LaunchDaemon.
pub fn resolve_desktop_user() -> (u32, u32, String, PathBuf) {
    // 1. Check SUDO_USER
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if !sudo_user.is_empty() && sudo_user != "root" {
            if let Some(info) = lookup_darwin_user_by_name(&sudo_user) {
                return info;
            }
        }
    }
    // 2. If non-root, use effective UID
    let euid = unsafe { libc::geteuid() };
    if euid >= 501 {
        if let Some(info) = lookup_darwin_user_by_uid(euid) {
            return info;
        }
    }
    // 3. Running as root LaunchDaemon: inspect `/dev/console` owner (native Darwin convention)
    if let Ok(meta) = fs::metadata("/dev/console") {
        let cuid = meta.uid();
        if cuid >= 501 {
            if let Some(info) = lookup_darwin_user_by_uid(cuid) {
                return info;
            }
        }
    }
    // 4. Fallback: first human user directory under `/Users`
    if let Ok(entries) = fs::read_dir("/Users") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name != "Shared" && !name.starts_with('.') && entry.path().is_dir() {
                if let Some(info) = lookup_darwin_user_by_name(&name) {
                    if info.0 >= 501 {
                        return info;
                    }
                }
            }
        }
    }
    (0, 0, "root".to_string(), PathBuf::from("/var/root"))
}

fn lookup_darwin_user_by_uid(uid: u32) -> Option<(u32, u32, String, PathBuf)> {
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return None;
        }
        let name = CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
        let home = CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned();
        Some(((*pw).pw_uid, (*pw).pw_gid, name, PathBuf::from(home)))
    }
}

fn lookup_darwin_user_by_name(name: &str) -> Option<(u32, u32, String, PathBuf)> {
    let cname = std::ffi::CString::new(name).ok()?;
    unsafe {
        let pw = libc::getpwnam(cname.as_ptr());
        if pw.is_null() {
            return None;
        }
        let uname = CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
        let home = CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned();
        Some(((*pw).pw_uid, (*pw).pw_gid, uname, PathBuf::from(home)))
    }
}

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

/// Returns true if path targets critical macOS system directories or block devices.
/// Uses ASCII-lowercased comparison to prevent bypass on default case-insensitive APFS.
pub fn is_protected_macos_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let trimmed = s.trim_end_matches('/').to_ascii_lowercase();
    if trimmed.is_empty() {
        return true; // root `/`
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    // Allow `/tmp/...`, `/private/tmp/...`, and `/var/folders/...` (macOS per-user temp)
    if trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/private/tmp/")
        || trimmed.starts_with("/var/folders/")
        || trimmed.starts_with("/private/var/folders/")
    {
        return false;
    }
    // Permit files inside mounted volumes `/Volumes/<vol>/...` while protecting `/Volumes` itself
    if let Some(rest) = trimmed.strip_prefix("/volumes/") {
        let segs: Vec<&str> = rest.split('/').filter(|x| !x.is_empty()).collect();
        return segs.len() < 2;
    }
    const PROTECTED: &[&str] = &[
        "/system",
        "/library",
        "/applications",
        "/bin",
        "/cores",
        "/dev",
        "/etc",
        "/opt",
        "/private",
        "/sbin",
        "/tmp",
        "/usr",
        "/var",
        "/volumes",
    ];
    if trimmed == "/users" {
        return true;
    }
    PROTECTED
        .iter()
        .any(|&prefix| trimmed == prefix || trimmed.starts_with(&format!("{}/", prefix)))
}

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
    if is_protected_macos_path(p) {
        return Err(format!(
            "SECURITY BLOCK: Refused writing output into protected macOS system path: {}",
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
            if is_protected_macos_path(&canon_parent) {
                return Err(format!(
                    "SECURITY BLOCK: Canonical parent '{}' resolves to protected macOS path.",
                    canon_parent.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn is_trusted_root_script(p: &Path) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    meta.uid() == 0 && (meta.mode() & 0o022) == 0
}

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
    if is_protected_macos_path(expanded) {
        return Err(format!(
            "SECURITY BLOCK: Symlink pin cannot target protected macOS system directory: {}",
            expanded.display()
        ));
    }
    let mut anc = expanded.parent();
    while let Some(a) = anc {
        if a.exists() {
            if let Ok(canon) = fs::canonicalize(a) {
                if is_protected_macos_path(&canon) {
                    return Err(format!(
                        "SECURITY BLOCK: Symlink pin ancestor '{}' resolves to protected macOS path.",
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

pub fn safe_remove_managed_dir(target: &Path) -> Result<(), String> {
    if !target.exists() {
        return Ok(());
    }
    let canonical_target = fs::canonicalize(target).map_err(|e| e.to_string())?;
    let base = system_data_dir();
    let tmp_staging = PathBuf::from("/tmp/unimount_staging");
    let tmp_snaps = PathBuf::from("/tmp/unimount_snapshots");
    let allowed_roots = [
        base.join("staging"),
        base.join("mounts"),
        base.join("cow"),
        base.join("overlays"),
        tmp_staging,
        tmp_snaps,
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
            "SECURITY BLOCK: Refused recursive deletion outside managed UniMount directory: {}",
            canonical_target.display()
        ));
    }

    fs::remove_dir_all(&canonical_target).map_err(|e| e.to_string())
}

/// Validate a Darwin BSD device identifier (`disk0`, `disk0s5`, `/dev/rdisk2s1`) strictly.
pub fn is_valid_bsd_name(bsd: &str) -> bool {
    let s = bsd.trim().trim_start_matches("/dev/").trim_start_matches('r');
    if !s.starts_with("disk") || s.len() > 24 {
        return false;
    }
    let rest = &s[4..];
    if rest.is_empty() {
        return false;
    }
    let mut parts = rest.split('s');
    let Some(disk_num) = parts.next() else {
        return false;
    };
    if disk_num.is_empty() || !disk_num.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    // Optional `s<slice>` (and APFS `s<slice>s<vol>`)
    let mut count = 0;
    for part in parts {
        count += 1;
        if count > 2 || part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_origin_host_url_and_token() {
        assert!(is_allowed_origin(None));
        assert!(is_allowed_origin(Some("tauri://localhost")));
        assert!(is_allowed_origin(Some("http://tauri.localhost")));
        assert!(is_allowed_origin(Some("https://tauri.localhost")));
        assert!(is_allowed_origin(Some("http://127.0.0.1:19845")));
        assert!(!is_allowed_origin(Some("https://evil.com")));

        assert!(is_allowed_host(Some("127.0.0.1:19845")));
        assert!(is_allowed_host(Some("localhost:19845")));
        assert!(!is_allowed_host(Some("evil.com:19845")));

        assert!(is_safe_http_url("https://github.com/mosyan/UniMount"));
        assert!(!is_safe_http_url("file:///etc/passwd"));
        assert!(!is_safe_http_url("javascript:alert(1)"));

        assert!(constant_time_eq("deadbeef", "deadbeef"));
        assert!(!constant_time_eq("deadbeef", "deadbeee"));
    }

    #[test]
    fn test_macos_path_guards_and_bsd_validation() {
        assert!(is_protected_macos_path(Path::new("/")));
        assert!(is_protected_macos_path(Path::new("/System/Library")));
        assert!(is_protected_macos_path(Path::new("/Library/LaunchDaemons/evil.plist")));
        assert!(is_protected_macos_path(Path::new("/etc/hosts")));
        assert!(is_protected_macos_path(Path::new("/Volumes")));
        assert!(is_protected_macos_path(Path::new("/Volumes/MyDrive")));
        assert!(!is_protected_macos_path(Path::new("/Volumes/MyDrive/out.iso")));
        assert!(!is_protected_macos_path(Path::new("/Users/mosyans/mnt/kali")));

        assert!(validate_symlink_pin_path("/System/x", Path::new("/System/x")).is_err());
        let home_dir = std::env::var("HOME").unwrap_or_else(|_| "/Users/mosyans".to_string());
        let user_pin = Path::new(&home_dir).join("mnt").join("kali");
        assert!(validate_symlink_pin_path(&user_pin.to_string_lossy(), &user_pin).is_ok());

        // Symlink ancestor escape test
        let sym_tmp = tempdir().unwrap();
        let sym_dir = sym_tmp.path().join("esc");
        let _ = std::os::unix::fs::symlink("/etc", &sym_dir);
        let escaped = sym_dir.join("new_sub").join("pin");
        assert!(validate_symlink_pin_path(&escaped.to_string_lossy(), &escaped).is_err());

        assert!(is_valid_bsd_name("disk0s5"));
        assert!(is_valid_bsd_name("/dev/disk2s1"));
        assert!(is_valid_bsd_name("/dev/rdisk3s2"));
        assert!(!is_valid_bsd_name("disk0; rm -rf /"));
        assert!(!is_valid_bsd_name("../etc/passwd"));
    }

    #[test]
    fn test_zeroize_and_recovery_key() {
        let mut s = "TopSecretPass!".to_string();
        zeroize_string(&mut s);
        assert!(s.is_empty());
        assert!(validate_recovery_key(
            "111111-222222-333333-444444-555555-666666-777777-888888"
        ));
        assert!(!validate_recovery_key("bad;key"));
    }
}

