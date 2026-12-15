//! Native Linux Desktop File Manager Integration (Thunar, Nemo, Nautilus, Dolphin, PCManFM)
//!
//! Adopts BSD's desktop UX polish (`f0b78b9`, `87114bf`, `a32da59`, `3c6b8e6`) and extends it
//! across all major Linux desktop environments:
//! - Resolves the active desktop user's `HOME`, `XDG_RUNTIME_DIR`, and `DBUS_SESSION_BUS_ADDRESS`
//!   so `gio set` from root `unimountd` writes cleanly into the user's GVFS metadata store
//!   (ZERO writes to the mounted partition itself — 100% safe on Forensic R/O & Sibling OS roots!).
//! - Applies custom UniMount RW/RO/CoW icons, native emblems (`emblem-unimount-{rw,ro,cow}`),
//!   and Thunar 4.20 highlight colors.
//! - Syncs `~/.config/gtk-3.0/bookmarks` Places entries with `[RW]` / `[RO]` / `[CoW]` badges
//!   and prunes stale UniMount entries on unmount while leaving all user bookmarks untouched.

use crate::engines::find_binary;
use crate::keyring::resolve_desktop_dbus_env;
use crate::security::{is_root, resolve_desktop_user, sanitize_mount_option_value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const BOOKMARK_TAG_PREFIXES: &[&str] = &["[RW] ", "[RO] ", "[CoW] "];

/// Percent-encode a local path into a `file://` URI suitable for `~/.config/gtk-3.0/bookmarks`.
pub fn encode_file_uri(path: &str) -> String {
    let mut out = String::from("file://");
    for b in path.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Pure updater for GTK3 bookmarks text: inserts or replaces an entry for `mount_point`
/// (with `[RW] `, `[RO] `, or `[CoW] ` label) without disturbing any unrelated user bookmarks.
pub fn upsert_gtk3_bookmark_text(
    existing: &str,
    mount_point: &str,
    label: &str,
    badge: &str,
) -> String {
    let uri = encode_file_uri(mount_point);
    let clean_label = label.replace(['\r', '\n'], " ").trim().to_string();
    let new_line = format!("{} [{}] {}", uri, badge, clean_label);

    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return false;
            }
            let first_tok = trimmed.split_whitespace().next().unwrap_or("");
            first_tok != uri
        })
        .map(|s| s.to_string())
        .collect();
    lines.push(new_line);
    lines.join("\n") + "\n"
}

/// Pure remover for GTK3 bookmarks text: deletes ONLY entries matching `mount_point`
/// (or stale UniMount-badged entries under `mount_base` whose directory no longer exists).
pub fn remove_gtk3_bookmark_text(existing: &str, mount_point: &str, mount_base_uri: &str) -> String {
    let target_uri = encode_file_uri(mount_point);
    let mut kept = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, ' ');
        let uri = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();
        if uri == target_uri {
            continue;
        }
        // Prune stale UniMount-badged entries under mount_base that are no longer mounted
        let is_unimount_entry = !mount_base_uri.is_empty()
            && uri.starts_with(mount_base_uri)
            && BOOKMARK_TAG_PREFIXES.iter().any(|p| rest.starts_with(p));
        if is_unimount_entry {
            if let Some(local_path) = uri.strip_prefix("file://") {
                let decoded = local_path.replace("%20", " ");
                if !Path::new(&decoded).is_dir() {
                    continue;
                }
            }
        }
        kept.push(line.to_string());
    }
    if kept.is_empty() {
        String::new()
    } else {
        kept.join("\n") + "\n"
    }
}

fn desktop_gtk3_bookmarks_path() -> Option<(PathBuf, u32, u32)> {
    let (uid, gid, _user, home) = resolve_desktop_user();
    if uid < 1000 || home.as_os_str().is_empty() {
        return None;
    }
    Some((home.join(".config/gtk-3.0/bookmarks"), uid, gid))
}

fn write_user_owned_file(path: &Path, content: &str, uid: u32, gid: u32) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        if is_root() {
            unsafe {
                if let Ok(c) = std::ffi::CString::new(parent.to_string_lossy().as_bytes()) {
                    libc::lchown(c.as_ptr(), uid, gid);
                }
            }
        }
    }
    if fs::write(path, content).is_ok() && is_root() {
        unsafe {
            if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
                libc::lchown(c.as_ptr(), uid, gid);
            }
        }
    }
}

fn run_gio_as_desktop_user(args: &[&str]) {
    let Some(gio) = find_binary("gio") else {
        return;
    };
    if is_root() {
        let Some((_uid, user, home, runtime_dir, dbus_addr)) = resolve_desktop_dbus_env() else {
            return;
        };
        let Some(runuser) = find_binary("runuser") else {
            return;
        };
        let _ = Command::new(runuser)
            .args(["-u", &user, "--", &gio])
            .args(args)
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("DBUS_SESSION_BUS_ADDRESS", &dbus_addr)
            .output();
    } else {
        let _ = Command::new(gio).args(args).output();
    }
}

/// Apply host-side GVFS metadata (custom icon, RW/RO/CoW emblem, Thunar 4.20 highlight color)
/// and sync GTK3 Places bookmarks. Writes ZERO bytes to the mounted partition itself!
pub fn apply_desktop_mount_presentation(
    mount_point: &str,
    label: &str,
    is_ro: bool,
    is_cow: bool,
    custom_icon: &str,
) {
    let (badge, default_icon, emblem, thunar_bg, thunar_fg) = if is_cow {
        ("CoW", "unimount-disk-cow", "emblem-unimount-cow", "#0f3d4c", "#7dd3fc")
    } else if is_ro {
        ("RO", "unimount-disk-ro", "emblem-unimount-ro", "#452c0b", "#fcd34d")
    } else {
        ("RW", "unimount-disk-rw", "emblem-unimount-rw", "#0b3b2c", "#6ee7b7")
    };

    let icon_name = {
        let raw = custom_icon.trim();
        if raw.is_empty() || raw == "auto" {
            default_icon.to_string()
        } else {
            let mapped = match raw {
                "windows" => "drive-harddisk-windows",
                "linux" => "drive-harddisk-linux",
                "macos" | "apple" => "drive-harddisk-mac",
                "freebsd" => "drive-harddisk",
                "usb" => "drive-removable-media-usb",
                "ssd" => "drive-harddisk-solidstate",
                other => other,
            };
            let safe = sanitize_mount_option_value(mapped);
            if safe.is_empty() { default_icon.to_string() } else { safe }
        }
    };

    // 1. GVFS metadata via desktop user's D-Bus session (works in Thunar, Nemo, Nautilus, PCManFM)
    run_gio_as_desktop_user(&["set", "-t", "string", mount_point, "metadata::custom-icon-name", &icon_name]);
    run_gio_as_desktop_user(&["set", "-t", "stringv", mount_point, "metadata::emblems", emblem]);
    run_gio_as_desktop_user(&[
        "set",
        "-t",
        "string",
        mount_point,
        "metadata::thunar-highlight-color-background",
        thunar_bg,
    ]);
    run_gio_as_desktop_user(&[
        "set",
        "-t",
        "string",
        mount_point,
        "metadata::thunar-highlight-color-foreground",
        thunar_fg,
    ]);

    // 2. GTK3 Places Bookmarks (~/.config/gtk-3.0/bookmarks)
    if let Some((bm_path, uid, gid)) = desktop_gtk3_bookmarks_path() {
        let existing = fs::read_to_string(&bm_path).unwrap_or_default();
        let updated = upsert_gtk3_bookmark_text(&existing, mount_point, label, badge);
        write_user_owned_file(&bm_path, &updated, uid, gid);
    }
}

/// Remove the GTK3 Places bookmark for `mount_point` on unmount (and prune stale UniMount entries).
pub fn remove_desktop_mount_presentation(mount_point: &str) {
    if let Some((bm_path, uid, gid)) = desktop_gtk3_bookmarks_path() {
        if let Ok(existing) = fs::read_to_string(&bm_path) {
            let base = crate::linux_disk::default_mount_base();
            let base_uri = encode_file_uri(&base.to_string_lossy());
            let updated = remove_gtk3_bookmark_text(&existing, mount_point, &base_uri);
            write_user_owned_file(&bm_path, &updated, uid, gid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gtk3_bookmark_upsert_and_remove_preserves_user_entries() {
        let initial = "file:///home/user/Documents Documents\nfile:///home/user/Projects\n";
        let added = upsert_gtk3_bookmark_text(initial, "/run/media/user/Win 11", "Win 11", "RO");
        assert!(added.contains("file:///home/user/Documents Documents"));
        assert!(added.contains("file:///home/user/Projects"));
        assert!(added.contains("file:///run/media/user/Win%2011 [RO] Win 11"));

        // Updating same mount point replaces RO with RW without duplicating
        let updated = upsert_gtk3_bookmark_text(&added, "/run/media/user/Win 11", "Win 11", "RW");
        assert_eq!(updated.matches("Win%2011").count(), 1);
        assert!(updated.contains("[RW] Win 11"));

        // Removing deletes only the UniMount bookmark and keeps user bookmarks intact
        let cleaned = remove_gtk3_bookmark_text(&updated, "/run/media/user/Win 11", "file:///run/media/user");
        assert!(!cleaned.contains("Win%2011"));
        assert!(cleaned.contains("file:///home/user/Documents Documents"));
        assert!(cleaned.contains("file:///home/user/Projects"));
    }
}
