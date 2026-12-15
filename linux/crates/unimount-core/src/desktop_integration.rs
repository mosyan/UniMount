//! Native Linux Desktop File Manager Integration (KDE Dolphin, Thunar, Nemo, Nautilus, PCManFM)
//!
//! Synchronizes ALL mounted non-host-OS partitions (including `/etc/fstab` mounts) AND all
//! mounted Disk Images across every major Linux file manager without ever touching the mounted
//! partition itself (100% safe on Forensic Read-Only & Sibling OS Root partitions):
//! - **KDE Dolphin (`~/.local/share/user-places.xbel`):** Atomically inserts/updates UniMount
//!   Places entries tagged with `<ID>unimount-...</ID>`, `<bookmark:icon name="unimount-disk-{rw,ro,cow}"/>`,
//!   and `[RW]` / `[RO]` / `[CoW]` / `💿` titles while preserving every existing KDE/user Place!
//! - **GTK3 / Thunar / Nemo / Nautilus / PCManFM (`~/.config/gtk-3.0/bookmarks`):** Syncs Places
//!   sidebar entries with `[RW]` / `[RO]` / `[CoW]` / `💿` badges and prunes stale entries.
//! - **GVFS Metadata (`gio set` as desktop user):** Resolves active desktop user `HOME`,
//!   `XDG_RUNTIME_DIR`, and `DBUS_SESSION_BUS_ADDRESS` and sets `metadata::custom-icon-name`,
//!   `metadata::custom-icon`, `metadata::emblems`, and Thunar 4.20 highlight colors.

use crate::config::load_mounted_images_raw;
use crate::engines::find_binary;
use crate::keyring::resolve_desktop_dbus_env;
use crate::linux_disk::list_partitions;
use crate::security::{is_root, resolve_desktop_user, sanitize_mount_option_value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const UDEV_ICONS_RULES_PATH: &str = "/run/udev/rules.d/99-unimount-icons.rules";

const GTK_BOOKMARK_TAGS: &[&str] = &[
    "[RW] ",
    "[RO] ",
    "[CoW] ",
    "⏏ [RW] ",
    "🔒 [RO] ",
    "🧪 [CoW] ",
    "💿 [",
];

#[derive(Debug, Clone)]
pub struct DesktopMountEntry {
    pub mount_point: String,
    pub label: String,
    pub is_ro: bool,
    pub is_cow: bool,
    pub is_image: bool,
    pub custom_icon: String,
    pub bsd_name: String,
    pub fs_uuid: String,
}

/// Percent-encode a local path into a `file://` URI suitable for GTK3 bookmarks & XBEL XML.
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

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn resolve_entry_visuals(entry: &DesktopMountEntry) -> (String, String, &'static str, &'static str, &'static str, &'static str) {
    let (badge, prefix_icon, default_icon, emblem, thunar_bg, thunar_fg) = if entry.is_cow {
        ("CoW", if entry.is_image { "💿" } else { "🧪" }, "unimount-disk-cow", "emblem-unimount-cow", "#0f3d4c", "#7dd3fc")
    } else if entry.is_ro {
        ("RO", if entry.is_image { "💿" } else { "🔒" }, "unimount-disk-ro", "emblem-unimount-ro", "#452c0b", "#fcd34d")
    } else {
        ("RW", if entry.is_image { "💿" } else { "⏏" }, "unimount-disk-rw", "emblem-unimount-rw", "#0b3b2c", "#6ee7b7")
    };

    let icon_name = {
        let raw = entry.custom_icon.trim();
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

    let clean_label = entry.label.replace(['\r', '\n'], " ").trim().to_string();
    let display_title = format!("{} [{}] {}", prefix_icon, badge, clean_label);
    (display_title, icon_name, default_icon, emblem, thunar_bg, thunar_fg)
}

/// Pure synchronizer for `~/.config/gtk-3.0/bookmarks`: replaces all UniMount-managed entries
/// with `entries` while preserving every unrelated user bookmark intact.
pub fn sync_gtk3_bookmarks_text(existing: &str, entries: &[DesktopMountEntry]) -> String {
    let entry_uris: Vec<String> = entries.iter().map(|e| encode_file_uri(&e.mount_point)).collect();
    let mut lines: Vec<String> = existing
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.splitn(2, ' ');
            let uri = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("").trim();
            // Drop stale UniMount entries or entries we're about to re-add with fresh badges
            if entry_uris.iter().any(|u| u == uri) {
                return None;
            }
            if GTK_BOOKMARK_TAGS.iter().any(|tag| rest.starts_with(tag)) {
                return None;
            }
            Some(trimmed.to_string())
        })
        .collect();

    for entry in entries {
        let uri = encode_file_uri(&entry.mount_point);
        let (title, _, _, _, _, _) = resolve_entry_visuals(entry);
        lines.push(format!("{} {}", uri, title));
    }

    if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    }
}

/// Pure synchronizer for KDE Dolphin `~/.local/share/user-places.xbel`:
/// removes any previously generated `<bookmark>` blocks containing `<ID>unimount-` and appends
/// fresh `<bookmark>` blocks with `<bookmark:icon name="unimount-disk-{rw,ro,cow}"/>` before `</xbel>`.
/// All native KDE Places (Home, Desktop, Trash, Network, Devices) and user bookmarks are untouched!
pub fn sync_kde_places_xbel_text(existing: &str, entries: &[DesktopMountEntry]) -> String {
    let base_doc = if existing.contains("</xbel>") {
        existing.to_string()
    } else {
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE xbel>\n",
            "<xbel xmlns:bookmark=\"http://www.freedesktop.org/standards/desktop-bookmarks\" ",
            "xmlns:kdepriv=\"http://www.kde.org/kdepriv\" ",
            "xmlns:mime=\"http://www.freedesktop.org/standards/shared-mime-info\">\n",
            "</xbel>\n"
        )
        .to_string()
    };

    // Strip any existing UniMount-managed `<bookmark ...>...</bookmark>` blocks cleanly
    let mut cleaned = String::with_capacity(base_doc.len());
    let mut cursor = 0usize;
    while let Some(rel_start) = base_doc[cursor..].find("<bookmark ") {
        let start = cursor + rel_start;
        cleaned.push_str(&base_doc[cursor..start]);
        if let Some(rel_end) = base_doc[start..].find("</bookmark>") {
            let end = start + rel_end + "</bookmark>".len();
            let block = &base_doc[start..end];
            let is_unimount = block.contains("<ID>unimount-") || block.contains("unimount-disk-");
            if !is_unimount {
                cleaned.push_str(block);
            } else {
                // Consume optional trailing newline after stripped block
                let mut skip_end = end;
                if base_doc[skip_end..].starts_with('\n') {
                    skip_end += 1;
                }
                // Trim preceding single-space indentation if present
                if cleaned.ends_with('\n') {
                    // keep clean newline
                } else if cleaned.ends_with("\n ") {
                    cleaned.pop();
                }
                cursor = skip_end;
                continue;
            }
            cursor = end;
        } else {
            cleaned.push_str(&base_doc[start..]);
            cursor = base_doc.len();
            break;
        }
    }
    if cursor < base_doc.len() {
        cleaned.push_str(&base_doc[cursor..]);
    }

    // Build fresh UniMount `<bookmark>` XML blocks
    let mut generated = String::new();
    for (idx, entry) in entries.iter().enumerate() {
        let uri = xml_escape(&encode_file_uri(&entry.mount_point));
        let (title, icon_name, _, _, _, _) = resolve_entry_visuals(entry);
        let safe_id = format!(
            "unimount-{}-{}",
            idx,
            sanitize_mount_option_value(&entry.mount_point.replace('/', "_"))
        );
        generated.push_str(&format!(
            " <bookmark href=\"{uri}\">\n\
             \x20 <title>{title}</title>\n\
             \x20 <info>\n\
             \x20  <metadata owner=\"http://freedesktop.org\">\n\
             \x20   <bookmark:icon name=\"{icon}\"/>\n\
             \x20  </metadata>\n\
             \x20  <metadata owner=\"http://www.kde.org\">\n\
             \x20   <ID>{id}</ID>\n\
             \x20   <isSystemItem>false</isSystemItem>\n\
             \x20  </metadata>\n\
             \x20 </info>\n\
             \x20</bookmark>\n",
            uri = uri,
            title = xml_escape(&title),
            icon = xml_escape(&icon_name),
            id = xml_escape(&safe_id),
        ));
    }

    if let Some(pos) = cleaned.rfind("</xbel>") {
        let mut out = String::with_capacity(cleaned.len() + generated.len());
        out.push_str(&cleaned[..pos]);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&generated);
        out.push_str(&cleaned[pos..]);
        out
    } else {
        cleaned
    }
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
    if crate::config::atomic_write_mode(path, content, 0o644).is_ok() && is_root() {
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

fn apply_gvfs_metadata(entry: &DesktopMountEntry) {
    let (_, icon_name, default_icon, emblem, thunar_bg, thunar_fg) = resolve_entry_visuals(entry);
    let mp = entry.mount_point.as_str();
    let icon_uri = format!(
        "file:///usr/share/icons/hicolor/scalable/places/{}.svg",
        default_icon
    );

    run_gio_as_desktop_user(&["set", "-t", "string", mp, "metadata::custom-icon-name", &icon_name]);
    run_gio_as_desktop_user(&["set", "-t", "string", mp, "metadata::custom-icon", &icon_uri]);
    run_gio_as_desktop_user(&["set", "-t", "stringv", mp, "metadata::emblems", emblem]);
    run_gio_as_desktop_user(&[
        "set",
        "-t",
        "string",
        mp,
        "metadata::thunar-highlight-color-background",
        thunar_bg,
    ]);
    run_gio_as_desktop_user(&[
        "set",
        "-t",
        "string",
        mp,
        "metadata::thunar-highlight-color-foreground",
        thunar_fg,
    ]);
}

fn is_safe_udev_val(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 128
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Pure renderer for `/run/udev/rules.d/99-unimount-icons.rules`.
/// Sets `UDISKS_ICON_NAME` & `UDISKS_SYMBOLIC_ICON_NAME` so KDE Solid / Dolphin (`Computer` /
/// `Devices`), GNOME Nautilus, XFCE Thunar, Cinnamon Nemo, and PCManFM display custom UniMount
/// RW/RO/CoW drive icons with **ZERO bytes written to the mounted partition** (works on Read-Only
/// FreeBSD UFS2, Read-Only macOS APFS, and Sibling OS Root Windows 11).
pub fn render_udisks_icon_rules(entries: &[DesktopMountEntry]) -> String {
    let mut lines = vec![
        "# Managed dynamically by UniMount (unimountd) — volatile in /run/udev/rules.d/".to_string(),
        "# Exposes custom UniMount RW/RO/CoW icons to UDisks2, KDE Solid/Dolphin, Thunar, Nemo & Nautilus."
            .to_string(),
        String::new(),
    ];
    for entry in entries {
        let (_, icon_name, _, _, _, _) = resolve_entry_visuals(entry);
        let safe_icon = sanitize_mount_option_value(&icon_name);
        if safe_icon.is_empty() {
            continue;
        }
        if is_safe_udev_val(&entry.bsd_name) {
            lines.push(format!(
                "SUBSYSTEM==\"block\", KERNEL==\"{}\", ENV{{UDISKS_ICON_NAME}}=\"{}\", ENV{{UDISKS_SYMBOLIC_ICON_NAME}}=\"{}\"",
                entry.bsd_name.trim(),
                safe_icon,
                safe_icon
            ));
        } else if is_safe_udev_val(&entry.fs_uuid) {
            lines.push(format!(
                "SUBSYSTEM==\"block\", ENV{{ID_FS_UUID}}==\"{}\", ENV{{UDISKS_ICON_NAME}}=\"{}\", ENV{{UDISKS_SYMBOLIC_ICON_NAME}}=\"{}\"",
                entry.fs_uuid.trim(),
                safe_icon,
                safe_icon
            ));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Atomically sync `/run/udev/rules.d/99-unimount-icons.rules` and trigger udev `change` ONLY when
/// the rendered rules actually changed (prevents Netlink hotplug feedback loops!).
pub fn sync_udisks_icon_hints(entries: &[DesktopMountEntry]) {
    if !is_root() {
        return;
    }
    let path = Path::new(UDEV_ICONS_RULES_PATH);
    let has_block_entries = entries
        .iter()
        .any(|e| is_safe_udev_val(&e.bsd_name) || is_safe_udev_val(&e.fs_uuid));
    if !has_block_entries {
        if path.exists() {
            let _ = fs::remove_file(path);
            if let Some(udevadm) = find_binary("udevadm") {
                let _ = Command::new(&udevadm)
                    .args(["control", "--reload-rules"])
                    .output();
            }
        }
        return;
    }

    let rendered = render_udisks_icon_rules(entries);
    if fs::read_to_string(path).ok().as_deref() == Some(rendered.as_str()) {
        return;
    }
    if crate::config::atomic_write_mode(path, &rendered, 0o644).is_err() {
        return;
    }
    if let Some(udevadm) = find_binary("udevadm") {
        let _ = Command::new(&udevadm)
            .args(["control", "--reload-rules"])
            .output();
        let mut knames: BTreeSet<String> = BTreeSet::new();
        for e in entries {
            if is_safe_udev_val(&e.bsd_name) {
                knames.insert(e.bsd_name.trim().to_string());
            }
        }
        for k in knames {
            let _ = Command::new(&udevadm)
                .args(["trigger", "--action=change", &format!("--sysname-match={}", k)])
                .output();
        }
    }
}

/// Remove volatile udev icon rules cleanly on daemon shutdown.
pub fn clear_udisks_icon_hints() {
    if !is_root() {
        return;
    }
    let path = Path::new(UDEV_ICONS_RULES_PATH);
    if path.exists() {
        let _ = fs::remove_file(path);
        if let Some(udevadm) = find_binary("udevadm") {
            let _ = Command::new(udevadm)
                .args(["control", "--reload-rules"])
                .output();
        }
    }
}

/// Synchronize UDisks2/Solid icon hints, GVFS metadata, GTK3 Places (`~/.config/gtk-3.0/bookmarks`),
/// AND KDE Dolphin Places (`~/.local/share/user-places.xbel`) for ALL currently mounted non-host-OS
/// partitions (whether mounted by UniMount or `/etc/fstab`) AND all currently mounted Disk Images.
/// Writes ZERO bytes to any mounted disk partition!
pub fn sync_all_desktop_presentations() {
    let (uid, gid, _user, home) = resolve_desktop_user();
    let mut entries: Vec<DesktopMountEntry> = Vec::new();

    // 1. All mounted non-host-OS partitions (UniMount mounts + /etc/fstab mounts)
    for p in list_partitions(false) {
        if !p.mounted || p.is_host_os_drive || p.mount_point.is_empty() {
            continue;
        }
        if !Path::new(&p.mount_point).is_dir() {
            continue;
        }
        entries.push(DesktopMountEntry {
            mount_point: p.mount_point.clone(),
            label: p.resolved_name.clone(),
            is_ro: !p.read_write,
            is_cow: false,
            is_image: false,
            custom_icon: p.rule.custom_icon.clone(),
            bsd_name: p.bsd_name.clone(),
            fs_uuid: if !p.volume_uuid.is_empty() {
                p.volume_uuid.clone()
            } else {
                p.gpt_uuid.clone()
            },
        });
    }

    // 2. All currently mounted Disk Images (ISO, QCOW2, VMDK, CoW Sandbox, RAM-Overlay, etc.)
    for img in load_mounted_images_raw() {
        if img.mount_point.is_empty() || !Path::new(&img.mount_point).is_dir() {
            continue;
        }
        let is_cow = img.overlay
            || img.mode.eq_ignore_ascii_case("cow-sandbox")
            || img.mode.eq_ignore_ascii_case("ram-overlay");
        let is_ro = !is_cow && img.mode.eq_ignore_ascii_case("ro");
        let bsd_name = img
            .dev_node
            .as_deref()
            .and_then(|d| d.strip_prefix("/dev/"))
            .unwrap_or("")
            .to_string();
        entries.push(DesktopMountEntry {
            mount_point: img.mount_point.clone(),
            label: img.file_name.clone(),
            is_ro,
            is_cow,
            is_image: true,
            custom_icon: "auto".to_string(),
            bsd_name,
            fs_uuid: String::new(),
        });
    }

    // 3. Sync UDisks2/Solid device icons (`UDISKS_ICON_NAME`) — works for Dolphin Computer/Devices,
    //    Thunar Devices, Nemo Devices, and Nautilus Devices with 0 bytes written to disk!
    sync_udisks_icon_hints(&entries);

    if uid < 1000 || home.as_os_str().is_empty() || !home.is_dir() {
        return;
    }

    // 4. Apply GVFS metadata (Thunar / Nemo / Nautilus / PCManFM)
    for entry in &entries {
        apply_gvfs_metadata(entry);
    }

    // 5. Sync GTK3 Places bookmarks (~/.config/gtk-3.0/bookmarks)
    let gtk_bm_path = home.join(".config/gtk-3.0/bookmarks");
    let gtk_existing = fs::read_to_string(&gtk_bm_path).unwrap_or_default();
    let gtk_updated = sync_gtk3_bookmarks_text(&gtk_existing, &entries);
    write_user_owned_file(&gtk_bm_path, &gtk_updated, uid, gid);

    // 6. Sync KDE Dolphin Places (~/.local/share/user-places.xbel)
    let kde_xbel_path = home.join(".local/share/user-places.xbel");
    let kde_existing = fs::read_to_string(&kde_xbel_path).unwrap_or_default();
    if !kde_existing.is_empty() || home.join(".local/share").is_dir() {
        let kde_updated = sync_kde_places_xbel_text(&kde_existing, &entries);
        write_user_owned_file(&kde_xbel_path, &kde_updated, uid, gid);
    }
}

/// Convenience wrapper kept for direct single-mount hooks (runs full idempotent desktop sync).
pub fn apply_desktop_mount_presentation(
    _mount_point: &str,
    _label: &str,
    _is_ro: bool,
    _is_cow: bool,
    _custom_icon: &str,
) {
    sync_all_desktop_presentations();
}

/// Convenience wrapper kept for unmount hooks (runs full idempotent desktop sync & prunes stale entries).
pub fn remove_desktop_mount_presentation(_mount_point: &str) {
    sync_all_desktop_presentations();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gtk3_bookmarks_sync_preserves_user_entries_and_prunes_stale() {
        let initial = "file:///home/user/Documents Documents\nfile:///mnt/old 🔒 [RO] StaleDisk\nfile:///home/user/Projects\n";
        let entries = vec![
            DesktopMountEntry {
                mount_point: "/mnt/windows".to_string(),
                label: "Windows 11".to_string(),
                is_ro: false,
                is_cow: false,
                is_image: false,
                custom_icon: "auto".to_string(),
                bsd_name: "sda4".to_string(),
                fs_uuid: "84C25F54C25F4A16".to_string(),
            },
            DesktopMountEntry {
                mount_point: "/run/media/user/kali.iso".to_string(),
                label: "kali.iso".to_string(),
                is_ro: true,
                is_cow: false,
                is_image: true,
                custom_icon: "auto".to_string(),
                bsd_name: "loop0".to_string(),
                fs_uuid: String::new(),
            },
        ];
        let out = sync_gtk3_bookmarks_text(initial, &entries);
        assert!(out.contains("file:///home/user/Documents Documents"));
        assert!(out.contains("file:///home/user/Projects"));
        assert!(!out.contains("StaleDisk"));
        assert!(out.contains("file:///mnt/windows ⏏ [RW] Windows 11"));
        assert!(out.contains("file:///run/media/user/kali.iso 💿 [RO] kali.iso"));

        let udev = render_udisks_icon_rules(&entries);
        assert!(udev.contains("KERNEL==\"sda4\", ENV{UDISKS_ICON_NAME}=\"unimount-disk-rw\""));
        assert!(udev.contains("KERNEL==\"loop0\", ENV{UDISKS_ICON_NAME}=\"unimount-disk-ro\""));
    }

    #[test]
    fn test_kde_places_xbel_sync_preserves_system_items_and_updates_unimount() {
        let sample = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE xbel>\n",
            "<xbel xmlns:bookmark=\"http://www.freedesktop.org/standards/desktop-bookmarks\">\n",
            " <bookmark href=\"file:///home/mosyans\">\n",
            "  <title>Home</title>\n",
            "  <info><metadata owner=\"http://freedesktop.org\"><bookmark:icon name=\"user-home\"/></metadata></info>\n",
            " </bookmark>\n",
            " <bookmark href=\"file:///mnt/stale\">\n",
            "  <title>🔒 [RO] Old</title>\n",
            "  <info><metadata owner=\"http://www.kde.org\"><ID>unimount-0-old</ID></metadata></info>\n",
            " </bookmark>\n",
            "</xbel>\n"
        );
        let entries = vec![DesktopMountEntry {
            mount_point: "/mnt/freebsd".to_string(),
            label: "FreeBSD".to_string(),
            is_ro: true,
            is_cow: false,
            is_image: false,
            custom_icon: "auto".to_string(),
            bsd_name: "sda9".to_string(),
            fs_uuid: "6af9d491a7e9e131".to_string(),
        }];
        let out = sync_kde_places_xbel_text(sample, &entries);
        assert!(out.contains("<title>Home</title>"));
        assert!(!out.contains("/mnt/stale"));
        assert!(out.contains("href=\"file:///mnt/freebsd\""));
        assert!(out.contains("<bookmark:icon name=\"unimount-disk-ro\"/>"));
        assert!(out.contains("<title>🔒 [RO] FreeBSD</title>"));
        assert!(out.trim_end().ends_with("</xbel>"));
    }
}
