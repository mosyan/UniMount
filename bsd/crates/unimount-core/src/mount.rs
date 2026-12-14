//! Multi-BSD Mount / Unmount Engine with Forensic 0-Bit Write-Blocker & Safety Guards

use crate::bsd_disk::scan_partitions;
use crate::config::load_config;
use crate::engines::find_trusted_binary;
use crate::locks::{list_locks, terminate_non_critical_locks};
use crate::logging::log;
use crate::models::PartitionInfo;
use crate::security::{validate_device_node, validate_mount_point};
use crate::ufs2::detect_sibling_os_root;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn find_partition(query: &str) -> Option<PartitionInfo> {
    let q = query.trim();
    scan_partitions().into_iter().find(|p| {
        p.gpt_uuid.eq_ignore_ascii_case(q)
            || p.bsd_name.eq_ignore_ascii_case(q)
            || p.device_node == q
            || (!p.mount_point.is_empty() && p.mount_point == q)
            || p.resolved_name.eq_ignore_ascii_case(q)
    })
}

pub fn mount_partition(query: &str, mode_override: Option<&str>) -> Value {
    let Some(part) = find_partition(query) else {
        return json!({
            "success": false,
            "message": format!("Partition '{}' not found.", query)
        });
    };

    if part.mounted {
        return json!({
            "success": true,
            "already_mounted": true,
            "mount_point": part.mount_point,
            "mode": if part.read_only { "ro" } else { "rw" },
            "message": format!("{} is already mounted at {}.", part.bsd_name, part.mount_point)
        });
    }

    if let Err(e) = validate_device_node(&part.device_node) {
        return json!({ "success": false, "message": e });
    }
    if let Err(e) = validate_mount_point(&part.target_mount_point) {
        return json!({ "success": false, "message": e });
    }

    let cfg = load_config();
    let req_mode = mode_override.unwrap_or(&part.rule.mount_mode);
    let mut read_only = req_mode.eq_ignore_ascii_case("ro")
        || cfg.global_settings.mount_profile == "forensic"
        || part.rule.write_blocker;

    // Safe R/O fallback on dirty or corrupted superblock
    let mut downgrade_reason: Option<&str> = None;
    if !read_only
        && (part.superblock_state == "dirty"
            || part.superblock_state == "corrupted"
            || part.superblock_state == "needs_journal_replay")
        && (part.rule.safe_ro_fallback || cfg.global_settings.safe_ro_fallback_on_dirty)
    {
        read_only = true;
        downgrade_reason = Some("Superblock dirty/corrupted — enforced safe Read-Only mount");
    }

    if let Err(e) = fs::create_dir_all(&part.target_mount_point) {
        return json!({
            "success": false,
            "message": format!("Failed creating mount point {}: {}", part.target_mount_point, e)
        });
    }

    let (ok, driver_used, stderr_msg) =
        exec_bsd_mount(&part.device_node, &part.filesystem, &part.target_mount_point, read_only);

    if ok {
        let sibling = detect_sibling_os_root(&part.target_mount_point);
        sync_desktop_bookmarks();
        log(
            "INFO",
            &format!(
                "Mounted {} ({}) at {} via {} (ro={})",
                part.device_node, part.filesystem, part.target_mount_point, driver_used, read_only
            ),
        );
        return json!({
            "success": true,
            "bsd_name": part.bsd_name,
            "mount_point": part.target_mount_point,
            "driver": driver_used,
            "mode": if read_only { "ro" } else { "rw" },
            "sibling_os_root": sibling,
            "downgrade_reason": downgrade_reason,
            "message": format!(
                "Mounted {} at {} ({}, {}).",
                part.resolved_name,
                part.target_mount_point,
                driver_used,
                if read_only { "R/O" } else { "R/W" }
            )
        });
    }

    let _ = fs::remove_dir(&part.target_mount_point);
    json!({
        "success": false,
        "message": format!(
            "Failed mounting {} ({}): {}",
            part.device_node, part.filesystem, stderr_msg
        )
    })
}

fn exec_bsd_mount(dev: &str, fs_type: &str, mp: &str, ro: bool) -> (bool, String, String) {
    let ro_opt = if ro { "ro" } else { "rw" };
    let run = |bin: &str, args: &[&str]| -> (bool, String) {
        match Command::new(bin).args(args).output() {
            Ok(o) if o.status.success() => (true, String::new()),
            Ok(o) => (false, String::from_utf8_lossy(&o.stderr).trim().to_string()),
            Err(e) => (false, e.to_string()),
        }
    };

    match fs_type {
        "ufs" | "ffs" => {
            let t = if cfg!(target_os = "freebsd") || cfg!(target_os = "dragonfly") {
                "ufs"
            } else {
                "ffs"
            };
            let (ok, err) = run("/sbin/mount", &["-t", t, "-o", ro_opt, dev, mp]);
            (ok, format!("bsd_{}", t), err)
        }
        "fat32" | "fat16" | "fat12" => {
            let t = if cfg!(target_os = "freebsd") || cfg!(target_os = "dragonfly") {
                "msdosfs"
            } else {
                "msdos"
            };
            let (ok, err) = run("/sbin/mount", &["-t", t, "-o", ro_opt, dev, mp]);
            (ok, format!("bsd_{}", t), err)
        }
        "ext2" | "ext3" | "ext4" => {
            // Try BSD native ext2fs first (supports ext2/3/4 on FreeBSD).
            // When the desktop BSD user UID differs from Linux default UID 1000 (e.g. FreeBSD 1001 vs Kali/Ubuntu 1000)
            // and `bindfs` is installed, mount ext2fs to a private backing directory and overlay bidirectional
            // `bindfs --map=1000/<uid>:@1000/@<gid>` so Linux `/home/<user>` (0700) is seamlessly accessible
            // without ever modifying on-disk Linux UIDs!
            let (uid, gid, _, _) = crate::security::resolve_desktop_user();
            let bsd_short = dev.rsplit('/').next().unwrap_or("ext4");
            if uid != 0 && uid != 1000 {
                if let Some(bindfs_bin) = find_trusted_binary("bindfs") {
                    let backing = format!("/var/run/unimount/backing/{}", bsd_short);
                    if fs::create_dir_all(&backing).is_ok() {
                        let (ok_raw, _) = run("/sbin/mount", &["-t", "ext2fs", "-o", ro_opt, dev, &backing]);
                        if ok_raw {
                            let map_arg = format!("--map=1000/{}:@1000/@{}", uid, gid);
                            let opts_arg = if ro { "allow_other,ro" } else { "allow_other" };
                            let (ok_bind, _) = run(
                                &bindfs_bin.to_string_lossy(),
                                &[&map_arg, "-o", opts_arg, &backing, mp],
                            );
                            if ok_bind {
                                return (true, "bsd_ext2fs+bindfs_uidmap".to_string(), String::new());
                            }
                            let _ = Command::new("/sbin/umount").arg(&backing).output();
                            let _ = fs::remove_dir(&backing);
                        }
                    }
                }
            }
            let (ok, err1) = run("/sbin/mount", &["-t", "ext2fs", "-o", ro_opt, dev, mp]);
            if ok {
                return (true, "bsd_ext2fs".to_string(), String::new());
            }
            if let Some(fext) =
                find_trusted_binary("fuse-ext2").or_else(|| find_trusted_binary("fuse2fs"))
            {
                let mut opts = if ro { "ro" } else { "rw+" }.to_string();
                if fext.file_name().and_then(|n| n.to_str()) == Some("fuse2fs") {
                    opts = ro_opt.to_string();
                }
                let (ok2, err2) = run(&fext.to_string_lossy(), &["-o", &opts, dev, mp]);
                return (ok2, "fuse_ext2".to_string(), err2);
            }
            (false, "bsd_ext2fs".to_string(), err1)
        }
        "ntfs" => {
            if let Some(ntfs3g) = find_trusted_binary("ntfs-3g") {
                let (uid, gid, _, _) = crate::security::resolve_desktop_user();
                let opts = format!("{},allow_other,uid={},gid={}", ro_opt, uid, gid);
                let (ok, err) = run(&ntfs3g.to_string_lossy(), &["-o", &opts, dev, mp]);
                return (ok, "fuse_ntfs3g".to_string(), err);
            }
            (
                false,
                "fuse_ntfs3g".to_string(),
                "ntfs-3g not installed (install fusefs-ntfs / ntfs_3g).".to_string(),
            )
        }
        "exfat" => {
            if let Some(ex) = find_trusted_binary("mount.exfat-fuse")
                .or_else(|| find_trusted_binary("mount.exfat"))
            {
                let (uid, gid, _, _) = crate::security::resolve_desktop_user();
                let opts = format!("{},allow_other,uid={},gid={}", ro_opt, uid, gid);
                let (ok, err) = run(&ex.to_string_lossy(), &["-o", &opts, dev, mp]);
                return (ok, "fuse_exfat".to_string(), err);
            }
            (
                false,
                "fuse_exfat".to_string(),
                "mount.exfat-fuse not installed (install fusefs-exfat).".to_string(),
            )
        }
        "hfs+" => {
            if let Some(hf) = find_trusted_binary("hfsfuse") {
                let (ok, err) = run(&hf.to_string_lossy(), &["-o", "allow_other", dev, mp]);
                return (ok, "fuse_hfs".to_string(), err);
            }
            (
                false,
                "fuse_hfs".to_string(),
                "hfsfuse not installed (install fusefs-hfsfuse).".to_string(),
            )
        }
        "apfs" => {
            if let Some(af) = find_trusted_binary("apfs-fuse") {
                let (ok, err) = run(&af.to_string_lossy(), &["-o", "allow_other", dev, mp]);
                return (ok, "fuse_apfs".to_string(), err);
            }
            if let Some(fsapfs) = find_trusted_binary("fsapfsmount") {
                let (ok, err) = run(&fsapfs.to_string_lossy(), &["-X", "allow_other", dev, mp]);
                if !ok && err.contains("Invalid argument") {
                    return (
                        false,
                        "fuse_fsapfs".to_string(),
                        format!(
                            "FreeBSD libfsapfs (`fsapfsmount`) tidak mendukung unaligned read langsung pada raw GEOM device {} (EINVAL). Gunakan `apfs-fuse` (kompilasi dari source) atau mount APFS disk image.",
                            dev
                        ),
                    );
                }
                return (ok, "fuse_fsapfs".to_string(), err);
            }
            (
                false,
                "fuse_apfs".to_string(),
                "Neither apfs-fuse nor fsapfsmount (libfsapfs) is installed.".to_string(),
            )
        }
        "hammer" | "hammer2" => {
            let (ok, err) = run("/sbin/mount", &["-t", fs_type, "-o", ro_opt, dev, mp]);
            (ok, format!("bsd_{}", fs_type), err)
        }
        _ => {
            let (ok, err) = run("/sbin/mount", &["-o", ro_opt, dev, mp]);
            (ok, "bsd_generic".to_string(), err)
        }
    }
}

pub fn unmount_partition(query: &str, force: bool) -> Value {
    let Some(part) = find_partition(query) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", query) });
    };
    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("Refusing to unmount host OS drive {} ({}).", part.bsd_name, part.mount_point)
        });
    }
    if !part.mounted {
        return json!({ "success": true, "message": format!("{} is already unmounted.", part.bsd_name) });
    }

    unsafe {
        libc::sync();
    }

    let mut args = Vec::new();
    if force {
        args.push("-f");
    }
    args.push(&part.mount_point);

    match Command::new("/sbin/umount").args(&args).output() {
        Ok(o) if o.status.success() => {
            let _ = fs::remove_dir(&part.mount_point);
            // Also detach private bindfs backing mount if present (e.g. /var/run/unimount/backing/ada0p7)
            let backing = format!("/var/run/unimount/backing/{}", part.bsd_name);
            if Path::new(&backing).exists() {
                let mut bargs = Vec::new();
                if force {
                    bargs.push("-f");
                }
                bargs.push(&backing);
                let _ = Command::new("/sbin/umount").args(&bargs).output();
                let _ = fs::remove_dir(&backing);
            }
            sync_desktop_bookmarks();
            log("INFO", &format!("Unmounted {} ({})", part.bsd_name, part.mount_point));
            json!({
                "success": true,
                "bsd_name": part.bsd_name,
                "message": format!("Unmounted {} cleanly.", part.resolved_name)
            })
        }
        Ok(o) => {
            let locks = list_locks(&part.mount_point);
            json!({
                "success": false,
                "locked": !locks.is_empty(),
                "locks": locks,
                "message": format!("Unmount failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            })
        }
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

pub fn kill_locks_and_eject(query: &str) -> Value {
    let Some(part) = find_partition(query) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", query) });
    };
    if part.is_host_os_drive {
        return json!({ "success": false, "message": "Refusing kill_locks_and_eject on host OS drive." });
    }
    if !part.mounted {
        return json!({ "success": true, "message": "Partition is not mounted." });
    }
    let locks = list_locks(&part.mount_point);
    let term_pids = terminate_non_critical_locks(&locks, false);
    if !term_pids.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(800));
        let remaining = list_locks(&part.mount_point);
        if !remaining.is_empty() {
            let _ = terminate_non_critical_locks(&remaining, true);
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
    }
    unmount_partition(&part.bsd_name, false)
}

pub fn mount_all_enabled() -> Value {
    let cfg = load_config();
    let mut mounted = Vec::new();
    let mut errors = Vec::new();
    for p in scan_partitions() {
        if p.mounted || p.is_host_os_drive || p.rule.ignored || !p.rule.enabled || !p.rule.auto_mount_boot {
            continue;
        }
        let mode = if cfg.global_settings.mount_profile == "forensic" {
            Some("ro")
        } else {
            None
        };
        let res = mount_partition(&p.gpt_uuid, mode);
        if res["success"] == true {
            mounted.push(p.bsd_name);
        } else {
            errors.push(format!("{}: {}", p.bsd_name, res["message"].as_str().unwrap_or("")));
        }
    }
    json!({
        "success": errors.is_empty(),
        "mounted": mounted,
        "errors": errors,
        "message": format!("Auto-mounted {} volume(s).", mounted.len())
    })
}

pub fn unmount_all_managed() -> Value {
    let mut unmounted = Vec::new();
    let mut errors = Vec::new();
    for p in scan_partitions() {
        if !p.mounted || p.is_host_os_drive {
            continue;
        }
        let res = unmount_partition(&p.bsd_name, false);
        if res["success"] == true {
            unmounted.push(p.bsd_name);
        } else {
            errors.push(format!("{}: {}", p.bsd_name, res["message"].as_str().unwrap_or("")));
        }
    }
    json!({
        "success": errors.is_empty(),
        "unmounted": unmounted,
        "errors": errors,
        "message": format!("Unmounted {} managed volume(s).", unmounted.len())
    })
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn resolve_user_dbus_addr(desktop_user: &str) -> Option<String> {
    let xdg_bus = format!("/var/run/xdg/{}/bus", desktop_user);
    if Path::new(&xdg_bus).exists() {
        return Some(format!("unix:path={}", xdg_bus));
    }
    if let Ok(pg) = Command::new("pgrep").args(["-u", desktop_user, "gvfsd"]).output() {
        if let Some(pid) = String::from_utf8_lossy(&pg.stdout).lines().next() {
            if let Ok(ps) = Command::new("procstat").args(["-e", pid.trim()]).output() {
                let txt = String::from_utf8_lossy(&ps.stdout);
                for tok in txt.split_whitespace() {
                    if let Some(val) = tok.strip_prefix("DBUS_SESSION_BUS_ADDRESS=") {
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn apply_gio_custom_icon(mount_point: &str, read_only: bool, desktop_user: &str, user_home: &Path) {
    let icon_name = if read_only {
        "unimount-disk-ro"
    } else {
        "unimount-disk-rw"
    };
    let emblem_name = if read_only {
        "emblem-unimount-ro"
    } else {
        "emblem-unimount-rw"
    };
    let icon_uri = if read_only {
        "file:///usr/local/share/icons/hicolor/scalable/places/unimount-disk-ro.svg"
    } else {
        "file:///usr/local/share/icons/hicolor/scalable/places/unimount-disk-rw.svg"
    };
    let (hl_bg, hl_fg) = if read_only {
        ("#fef3c7", "#92400e")
    } else {
        ("#d1fae5", "#065f46")
    };
    let gio_bin = if Path::new("/usr/local/bin/gio").is_file() {
        "/usr/local/bin/gio"
    } else if Path::new("/usr/pkg/bin/gio").is_file() {
        "/usr/pkg/bin/gio"
    } else {
        "gio"
    };
    let dbus_addr = resolve_user_dbus_addr(desktop_user);
    let xdg_runtime = format!("/var/run/xdg/{}", desktop_user);

    if crate::is_root() && !desktop_user.is_empty() && desktop_user != "root" {
        let mut env_parts = Vec::new();
        env_parts.push(format!(
            "HOME='{}'",
            user_home.to_string_lossy().replace('\'', "'\\''")
        ));
        if Path::new(&xdg_runtime).is_dir() {
            env_parts.push(format!("XDG_RUNTIME_DIR='{}'", xdg_runtime));
        }
        if let Some(ref a) = dbus_addr {
            env_parts.push(format!(
                "DBUS_SESSION_BUS_ADDRESS='{}'",
                a.replace('\'', "'\\''")
            ));
        }
        let env_prefix = format!("{} ", env_parts.join(" "));
        let mp_esc = mount_point.replace('\'', "'\\''");
        let _ = Command::new("su")
            .args([
                "-m",
                desktop_user,
                "-c",
                &format!(
                    "{env}{gio} set -t stringv '{mp}' metadata::emblems '{emb}' >/dev/null 2>&1; \
                     {env}{gio} set -t string '{mp}' metadata::thunar-highlight-color-background '{bg}' >/dev/null 2>&1; \
                     {env}{gio} set -t string '{mp}' metadata::thunar-highlight-color-foreground '{fg}' >/dev/null 2>&1; \
                     {env}{gio} set -t string '{mp}' metadata::custom-icon-name '{iname}' >/dev/null 2>&1; \
                     {env}{gio} set -t string '{mp}' metadata::custom-icon '{iuri}' >/dev/null 2>&1",
                    env = env_prefix,
                    gio = gio_bin,
                    mp = mp_esc,
                    emb = emblem_name,
                    bg = hl_bg,
                    fg = hl_fg,
                    iname = icon_name,
                    iuri = icon_uri,
                ),
            ])
            .output();
    } else {
        let cmds: [Vec<&str>; 5] = [
            vec!["set", "-t", "stringv", mount_point, "metadata::emblems", emblem_name],
            vec!["set", "-t", "string", mount_point, "metadata::thunar-highlight-color-background", hl_bg],
            vec!["set", "-t", "string", mount_point, "metadata::thunar-highlight-color-foreground", hl_fg],
            vec!["set", "-t", "string", mount_point, "metadata::custom-icon-name", icon_name],
            vec!["set", "-t", "string", mount_point, "metadata::custom-icon", icon_uri],
        ];
        for args in cmds {
            let mut c = Command::new(gio_bin);
            if let Some(ref a) = dbus_addr {
                c.env("DBUS_SESSION_BUS_ADDRESS", a);
            }
            let _ = c.args(&args).output();
        }
    }
}

/// Synchronize `~/.config/gtk-3.0/bookmarks` (Thunar, PCManFM, Nemo, Nautilus) and
/// GVFS `metadata::custom-icon` (`unimount-disk-rw.svg` / `unimount-disk-ro.svg`) so
/// every UniMount-mounted disk & image displays a distinct UniMount icon + RO/RW badge.
pub fn sync_desktop_bookmarks() {
    let (uid, gid, username, home) = crate::security::resolve_desktop_user();
    if uid == 0 || !home.exists() {
        return;
    }
    let cfg_dir = home.join(".config").join("gtk-3.0");
    let bm_path = cfg_dir.join("bookmarks");
    let _ = fs::create_dir_all(&cfg_dir);

    let existing = fs::read_to_string(&bm_path).unwrap_or_default();
    let mut kept: Vec<String> = existing
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| {
            if l.is_empty() {
                return false;
            }
            if l.contains("[UniMount]") || l.contains("⏏ ") || l.contains("🔒 [RO]") || l.contains("💿 [") {
                return false;
            }
            if let Some(uri) = l.split_whitespace().next() {
                if let Some(raw_p) = uri.strip_prefix("file://") {
                    let dec = raw_p.replace("%20", " ");
                    if dec.starts_with("/media/") && dec != "/media" {
                        let p = Path::new(&dec);
                        let is_empty_dir = fs::read_dir(p)
                            .map(|mut rd| rd.next().is_none())
                            .unwrap_or(true);
                        if !p.exists() || is_empty_dir {
                            return false;
                        }
                    }
                }
            }
            true
        })
        .collect();

    for p in scan_partitions() {
        if !p.mounted || p.is_host_os_drive || p.mount_point.is_empty() {
            continue;
        }
        apply_gio_custom_icon(&p.mount_point, p.read_only, &username, &home);
        let uri = format!("file://{}", percent_encode_path(&p.mount_point));
        let entry = if p.read_only {
            format!("{} 🔒 [RO] {}", uri, p.resolved_name)
        } else {
            format!("{} ⏏ [RW] {}", uri, p.resolved_name)
        };
        if !kept.iter().any(|k| k.starts_with(&uri)) {
            kept.push(entry);
        }
    }

    for img in crate::config::load_mounted_images_raw() {
        if img.mount_point.is_empty() || !Path::new(&img.mount_point).exists() {
            continue;
        }
        let ro = img.mode.eq_ignore_ascii_case("ro");
        apply_gio_custom_icon(&img.mount_point, ro, &username, &home);
        let uri = format!("file://{}", percent_encode_path(&img.mount_point));
        let mode_tag = if ro { "RO" } else { "RW" };
        let entry = format!("{} 💿 [{}] {}", uri, mode_tag, img.file_name);
        if !kept.iter().any(|k| k.starts_with(&uri)) {
            kept.push(entry);
        }
    }

    let content = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    if crate::config::atomic_write_mode(&bm_path, &content, 0o644).is_ok() && crate::is_root() {
        if let Ok(cp) = std::ffi::CString::new(bm_path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(cp.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
            }
        }
    }
}
