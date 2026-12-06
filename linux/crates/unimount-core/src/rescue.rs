//! 1-Click Linux OS Rescue & Chroot Mount Engine (`unimount rescue <id>`)
//!
//! Safely mounts a target Linux OS partition (non-Host-OS), parses its `/etc/fstab`
//! to mount sub-partitions (`/boot`, `/boot/efi`, `/home`, etc.) in topological depth order,
//! binds virtual kernel filesystems (`/dev`, `/dev/pts`, `/proc`, `/sys`, `/run`), copies
//! DNS config (`/etc/resolv.conf`), tracks the session for atomic reverse-unmount cleanup,
//! and guards strictly against touching the live Host OS or Forensic Write-Blocked drives.

use crate::config::{atomic_write, load_config};
use crate::engines::find_binary;
use crate::linux_disk::{
    detect_host_os_devices, invalidate_partition_cache, read_active_mounts, resolve_partition,
};
use crate::logging::{log, runtime_dir, system_data_dir};
use crate::naming::sanitize_volume_name;
use crate::security::is_root;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FstabEntry {
    pub spec: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RescueSession {
    pub id: String,
    pub partition_uuid: String,
    pub device_node: String,
    pub resolved_name: String,
    pub rescue_root: String,
    /// Ordered list of all mounts performed (root first, deepest/bind-mounts last)
    /// so cleanup simply iterates in reverse order!
    pub mount_stack: Vec<String>,
    pub created_at: String,
}

fn rescue_sessions_path() -> PathBuf {
    system_data_dir().join("rescue_sessions.json")
}

fn rescue_base_dir() -> PathBuf {
    runtime_dir().join("rescue")
}

pub fn list_rescue_sessions() -> Vec<RescueSession> {
    let p = rescue_sessions_path();
    let raw = fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<RescueSession>>(&s).ok())
        .unwrap_or_default();
    if raw.is_empty() {
        return raw;
    }
    let active_mps: HashSet<String> = read_active_mounts()
        .into_iter()
        .map(|m| m.mount_point)
        .collect();
    let pruned: Vec<RescueSession> = raw
        .iter()
        .filter(|s| active_mps.contains(&s.rescue_root))
        .cloned()
        .collect();
    if pruned.len() != raw.len() {
        save_rescue_sessions(&pruned);
    }
    pruned
}

fn save_rescue_sessions(sessions: &[RescueSession]) {
    if let Ok(json) = serde_json::to_string_pretty(sessions) {
        let _ = atomic_write(&rescue_sessions_path(), &json);
    }
}

/// Parse a target Linux partition's `/etc/fstab` safely, skipping virtual filesystems,
/// swap, network mounts, root `/`, and any mount point containing `..` traversal.
pub fn parse_target_fstab_entries(content: &str) -> Vec<FstabEntry> {
    let mut entries = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let spec = cols[0];
        let mp = cols[1].replace("\\040", " ");
        let fs_type = cols[2].to_lowercase();
        let options = cols[3];

        if mp == "/" || !mp.starts_with('/') {
            continue;
        }
        if Path::new(&mp)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            continue;
        }
        if matches!(
            fs_type.as_str(),
            "swap"
                | "tmpfs"
                | "proc"
                | "sysfs"
                | "devpts"
                | "devtmpfs"
                | "cgroup"
                | "cgroup2"
                | "debugfs"
                | "tracefs"
                | "nfs"
                | "nfs4"
                | "cifs"
                | "smb3"
                | "fuse.sshfs"
                | "none"
        ) || options.split(',').any(|o| o == "bind" || o == "rbind")
        {
            continue;
        }

        entries.push(FstabEntry {
            spec: spec.to_string(),
            mount_point: mp.trim_end_matches('/').to_string(),
            fs_type,
            options: options.to_string(),
        });
    }
    // Sort shallowest mount points first (e.g. `/boot` before `/boot/efi`)
    entries.sort_by_key(|e| e.mount_point.matches('/').count());
    entries
}

fn resolve_fstab_spec(spec: &str) -> Option<String> {
    if spec.starts_with("/dev/") {
        return Path::new(spec).exists().then(|| spec.to_string());
    }
    let blkid = find_binary("blkid")?;
    let out = if let Some(uuid) = spec.strip_prefix("UUID=") {
        Command::new(&blkid)
            .args(["-U", uuid.trim_matches('"')])
            .output()
            .ok()?
    } else if let Some(label) = spec.strip_prefix("LABEL=") {
        Command::new(&blkid)
            .args(["-L", label.trim_matches('"')])
            .output()
            .ok()?
    } else if let Some((k, v)) = spec
        .split_once('=')
        .filter(|(k, _)| *k == "PARTUUID" || *k == "PARTLABEL")
    {
        let clean_spec = format!("{}={}", k, v.trim_matches('"'));
        Command::new(&blkid)
            .args(["-t", &clean_spec, "-o", "device"])
            .output()
            .ok()?
    } else {
        return None;
    };
    if out.status.success() {
        let dev = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if dev.starts_with("/dev/") {
            return Some(dev);
        }
    }
    None
}

fn device_kname(dev: &str) -> Option<String> {
    let canon = fs::canonicalize(dev).unwrap_or_else(|_| PathBuf::from(dev));
    canon
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
}

fn extract_btrfs_subvol_opt(options: &str) -> Option<String> {
    options
        .split(',')
        .find(|o| o.starts_with("subvol=") || o.starts_with("subvolid="))
        .map(|s| s.to_string())
}

/// Mount target Linux OS partition as a complete ready-to-chroot Rescue environment.
pub fn mount_os_rescue(id: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to assemble an OS Rescue / Chroot environment."
        });
    }

    let Some(part) = resolve_partition(id)
        .or_else(|| crate::linux_disk::inspect_explicit_block_partition(id))
    else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };

    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": format!("PROTECTED: {} is the currently running Host OS partition.", part.device_node)
        });
    }

    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": format!(
                "FORENSIC WRITE-BLOCKER ACTIVE: Refused writable OS Rescue chroot on {} (switch to Normal mode first).",
                part.resolved_name
            )
        });
    }

    if !matches!(part.filesystem.as_str(), "ext4" | "ext3" | "ext2" | "btrfs" | "xfs" | "f2fs") {
        return json!({
            "success": false,
            "message": format!(
                "OS Rescue / Chroot targets Linux root filesystems (ext4/btrfs/xfs/f2fs); {} is '{}'.",
                part.resolved_name, part.filesystem
            )
        });
    }

    // Reuse existing rescue session if already mounted
    let mut sessions = list_rescue_sessions();
    if let Some(existing) = sessions.iter().find(|s| s.partition_uuid == part.gpt_uuid) {
        return json!({
            "success": true,
            "already_active": true,
            "session": existing,
            "rescue_root": existing.rescue_root,
            "root_mount": existing.rescue_root,
            "message": format!("Rescue chroot already active at {}", existing.rescue_root)
        });
    }

    let safe_name = sanitize_volume_name(&part.resolved_name);
    let rescue_root = rescue_base_dir().join(format!("{}_{}", safe_name, rand::random::<u16>()));
    if let Err(e) = fs::create_dir_all(&rescue_root) {
        return json!({ "success": false, "message": format!("Failed creating rescue dir: {}", e) });
    }
    let root_str = rescue_root.to_string_lossy().to_string();
    let mut mount_stack: Vec<String> = Vec::new();

    // 1. Mount target root (for Btrfs, prefer `@` root subvolume if root `/` lacks `/etc/fstab`)
    let mut root_mounted = Command::new("mount")
        .args([&part.device_node, &root_str])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if root_mounted && part.filesystem == "btrfs" && !rescue_root.join("etc/fstab").is_file() {
        // Check if `@` subvolume contains `/etc/fstab` (Arch/Ubuntu/openSUSE standard)
        if rescue_root.join("@/etc/fstab").is_file() {
            let _ = Command::new("umount").arg(&root_str).status();
            root_mounted = Command::new("mount")
                .args(["-t", "btrfs", "-o", "subvol=@", &part.device_node, &root_str])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
    }

    if !root_mounted {
        let _ = fs::remove_dir(&rescue_root);
        return json!({
            "success": false,
            "message": format!("Failed mounting target Linux root {} at {}", part.device_node, root_str)
        });
    }
    mount_stack.push(root_str.clone());

    // 2. Parse target `/etc/fstab` and mount sub-partitions (excluding Host OS backing devices!)
    let active_mounts = read_active_mounts();
    let host_devs: HashSet<String> = detect_host_os_devices(&active_mounts);
    let mut sub_mounted = Vec::new();

    if let Ok(fstab_txt) = fs::read_to_string(rescue_root.join("etc/fstab")) {
        for entry in parse_target_fstab_entries(&fstab_txt) {
            let Some(dev) = resolve_fstab_spec(&entry.spec) else {
                continue;
            };
            // Allow shared EFI partition (`/boot/efi` / `/efi`) to be mounted inside chroot for grub-install,
            // but strictly skip live Host OS root/usr/var/home devices!
            let is_efi_mp = entry.mount_point == "/boot/efi" || entry.mount_point == "/efi";
            if !is_efi_mp {
                if let Some(kn) = device_kname(&dev) {
                    if host_devs.contains(&kn) {
                        log(
                            "WARN",
                            &format!("[RESCUE] Skipped host OS device {} for target {}", dev, entry.mount_point),
                        );
                        continue;
                    }
                }
            }
            let dest = rescue_root.join(entry.mount_point.trim_start_matches('/'));
            let _ = fs::create_dir_all(&dest);
            // Verify target sub-mount path does not escape `rescue_root` via symlink inside foreign rootfs
            if let (Ok(canon_root), Ok(canon_dest)) = (fs::canonicalize(&rescue_root), fs::canonicalize(&dest)) {
                if !canon_dest.starts_with(&canon_root) {
                    log(
                        "WARN",
                        &format!("[RESCUE] Blocked symlink-escaping sub-mount target {:?}", dest),
                    );
                    continue;
                }
            }
            let dest_str = dest.to_string_lossy().to_string();

            let mut m_args: Vec<String> = Vec::new();
            if entry.fs_type == "btrfs" {
                if let Some(sub) = extract_btrfs_subvol_opt(&entry.options) {
                    m_args.push("-t".to_string());
                    m_args.push("btrfs".to_string());
                    m_args.push("-o".to_string());
                    m_args.push(sub);
                }
            }
            m_args.push(dev.clone());
            m_args.push(dest_str.clone());

            if Command::new("mount")
                .args(&m_args)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                mount_stack.push(dest_str);
                sub_mounted.push(entry.mount_point);
            }
        }
    }

    // 3. Bind-mount Linux kernel virtual filesystems required for `grub-install`, `update-initramfs`, `pacman`, `apt`.
    // CRITICAL: Immediately apply `mount --make-rslave` after every `--bind` so unmounting `<root>/dev/pts` or
    // `<root>/sys/firmware/efi/efivars` on cleanup NEVER propagates back to unmount the live Host OS!
    for vfs in ["/dev", "/dev/pts", "/proc", "/sys", "/run"] {
        let src = Path::new(vfs);
        if !src.exists() {
            continue;
        }
        let dest = rescue_root.join(vfs.trim_start_matches('/'));
        let _ = fs::create_dir_all(&dest);
        let dest_str = dest.to_string_lossy().to_string();
        if Command::new("mount")
            .args(["--bind", vfs, &dest_str])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            let _ = Command::new("mount").args(["--make-rslave", &dest_str]).status();
            mount_stack.push(dest_str);
        }
    }

    // 4. Optional efivarfs bind for UEFI `grub-install` / `efibootmgr` (strictly rslave!)
    let efivars = Path::new("/sys/firmware/efi/efivars");
    if efivars.is_dir() {
        let dest = rescue_root.join("sys/firmware/efi/efivars");
        if dest.is_dir() {
            let dest_str = dest.to_string_lossy().to_string();
            if Command::new("mount")
                .args(["--bind", "/sys/firmware/efi/efivars", &dest_str])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                let _ = Command::new("mount").args(["--make-rslave", &dest_str]).status();
                mount_stack.push(dest_str);
            }
        }
    }

    // 5. Best-effort DNS copy for package repair inside chroot
    let target_resolv = rescue_root.join("etc/resolv.conf");
    if Path::new("/etc/resolv.conf").is_file()
        && !target_resolv
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        let _ = fs::copy("/etc/resolv.conf", &target_resolv);
    }

    let session = RescueSession {
        id: format!("rescue_{}_{}", safe_name, rand::random::<u16>()),
        partition_uuid: part.gpt_uuid.clone(),
        device_node: part.device_node.clone(),
        resolved_name: part.resolved_name.clone(),
        rescue_root: root_str.clone(),
        mount_stack,
        created_at: Utc::now().to_rfc3339(),
    };
    sessions.push(session.clone());
    save_rescue_sessions(&sessions);
    invalidate_partition_cache();

    log(
        "INFO",
        &format!(
            "[RESCUE] Mounted OS Rescue chroot for {} ({}) at {} (sub-mounts: {:?})",
            part.resolved_name, part.device_node, root_str, sub_mounted
        ),
    );

    json!({
        "success": true,
        "session": session,
        "rescue_root": root_str,
        "root_mount": root_str,
        "sub_mounts": sub_mounted,
        "chroot_cmd": format!("sudo chroot {} /bin/bash", root_str),
        "message": format!(
            "SUKSES: OS Rescue environment ready at {} (bound /dev /proc /sys /run + {} fstab sub-mount(s)). Ready for grub-install / chroot!",
            root_str, sub_mounted.len()
        )
    })
}

/// Launch a desktop terminal window directly inside `unimount rescue <id>` (root chroot),
/// which automatically tears down all bind-mounts when the user exits or closes the terminal!
pub fn launch_rescue_terminal(id: &str) -> Value {
    let Some(part) = resolve_partition(id)
        .or_else(|| crate::linux_disk::inspect_explicit_block_partition(id))
    else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({ "success": false, "message": "PROTECTED: Refused OS Rescue on active Host OS partition." });
    }
    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": "FORENSIC WRITE-BLOCKER ACTIVE: Switch to Normal mode before launching writable OS Rescue terminal."
        });
    }

    let unimount_bin = find_binary("unimount").unwrap_or_else(|| "/usr/bin/unimount".to_string());
    let escalator = find_binary("pkexec").or_else(|| find_binary("sudo"));
    let Some(esc_bin) = escalator else {
        return json!({
            "success": false,
            "message": "Neither `pkexec` nor `sudo` found to elevate rescue chroot terminal."
        });
    };

    // Detect an installed Linux desktop terminal emulator
    let terms: &[(&str, &[&str])] = &[
        ("konsole", &["-e"]),
        ("gnome-terminal", &["--"]),
        ("xfce4-terminal", &["-x"]),
        ("kitty", &[]),
        ("alacritty", &["-e"]),
        ("foot", &[]),
        ("wezterm", &["start", "--"]),
        ("x-terminal-emulator", &["-e"]),
        ("xterm", &["-e"]),
    ];
    let mut picked: Option<(String, Vec<&str>)> = None;
    for (bin, flag) in terms {
        if let Some(full) = find_binary(bin) {
            picked = Some((full, flag.to_vec()));
            break;
        }
    }
    let Some((term_bin, term_flags)) = picked else {
        return json!({
            "success": false,
            "message": format!(
                "No graphical terminal emulator detected. Run in SSH/TTY: sudo unimount rescue {}",
                part.device_node
            )
        });
    };

    let mut inner_args: Vec<String> = term_flags.iter().map(|s| s.to_string()).collect();
    inner_args.push(esc_bin);
    inner_args.push(unimount_bin);
    inner_args.push("rescue".to_string());
    inner_args.push(part.gpt_uuid.clone());

    let spawned = if is_root() {
        let (uid, _, user, home_dir) = crate::security::resolve_desktop_user();
        let xdg_runtime = format!("/run/user/{}", uid);
        let wayland_sock = PathBuf::from(&xdg_runtime).join("wayland-0");
        let dbus_sock = PathBuf::from(&xdg_runtime).join("bus");
        let has_x11 = Path::new("/tmp/.X11-unix/X0").exists();
        let has_env_display =
            std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();

        if uid >= 1000 && !user.is_empty() && !has_env_display && !wayland_sock.exists() && !has_x11 {
            return json!({
                "success": true,
                "delegated_to_client": true,
                "terminal": term_bin,
                "partition_id": part.gpt_uuid,
                "message": format!(
                    "Delegated rescue terminal launch to desktop session (or run `sudo unimount rescue {}`).",
                    part.device_node
                )
            });
        }

        if uid >= 1000 && !user.is_empty() {
            if let Some(runuser) = find_binary("runuser") {
                let mut cmd = Command::new(runuser);
                cmd.arg("-u").arg(&user).arg("--");
                cmd.env("HOME", &home_dir)
                    .env("USER", &user)
                    .env("XDG_RUNTIME_DIR", &xdg_runtime);
                for k in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"] {
                    if let Ok(v) = std::env::var(k) {
                        cmd.env(k, v);
                    }
                }
                if std::env::var_os("WAYLAND_DISPLAY").is_none() && wayland_sock.exists() {
                    cmd.env("WAYLAND_DISPLAY", "wayland-0");
                }
                if std::env::var_os("DISPLAY").is_none() && has_x11 {
                    cmd.env("DISPLAY", ":0");
                }
                if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() && dbus_sock.exists() {
                    cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}/bus", xdg_runtime));
                }
                if std::env::var_os("XAUTHORITY").is_none() {
                    let user_xauth = home_dir.join(".Xauthority");
                    let gdm_xauth = PathBuf::from(&xdg_runtime).join("gdm/Xauthority");
                    if user_xauth.is_file() {
                        cmd.env("XAUTHORITY", user_xauth);
                    } else if gdm_xauth.is_file() {
                        cmd.env("XAUTHORITY", gdm_xauth);
                    }
                }
                cmd.arg(&term_bin)
                    .args(&inner_args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            } else {
                Command::new(&term_bin)
                    .args(&inner_args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            }
        } else {
            Command::new(&term_bin)
                .args(&inner_args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
        }
    } else {
        Command::new(&term_bin)
            .args(&inner_args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
    };

    match spawned {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            log("INFO", &format!("[RESCUE] Launched root chroot terminal ({}) for {}", term_bin, part.resolved_name));
            json!({
                "success": true,
                "terminal": term_bin,
                "message": format!(
                    "SUKSES: Launched {} running `unimount rescue {}` — all bind-mounts auto-cleanup when terminal closes.",
                    term_bin, part.resolved_name
                )
            })
        }
        Err(e) => json!({
            "success": false,
            "message": format!("Failed launching terminal {}: {} (run `sudo unimount rescue {}` manually).", term_bin, e, part.device_node)
        }),
    }
}

fn unmount_session_stack(session: &RescueSession) -> Vec<String> {
    let mut busy = Vec::new();
    // Sync before tearing down
    unsafe { libc::sync() };
    for mp in session.mount_stack.iter().rev() {
        let ok = Command::new("umount")
            .arg(mp)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            // Check if still mounted in /proc/self/mountinfo
            let still_mounted = read_active_mounts().iter().any(|m| m.mount_point == *mp);
            if still_mounted {
                let lazy_ok = Command::new("umount")
                    .args(["-l", mp])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !lazy_ok {
                    busy.push(mp.clone());
                }
            }
        }
    }
    if busy.is_empty() {
        let _ = fs::remove_dir(&session.rescue_root);
    }
    busy
}

/// Cleanly reverse-unmount a specific OS Rescue chroot session by ID, partition UUID, device, or root path.
pub fn cleanup_os_rescue(target: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to clean up OS Rescue chroot mounts."
        });
    }
    let mut sessions = list_rescue_sessions();
    let needle = target.trim();
    let Some(idx) = sessions.iter().position(|s| {
        s.id == needle
            || s.partition_uuid.eq_ignore_ascii_case(needle)
            || s.device_node == needle
            || s.rescue_root == needle
            || s.resolved_name.eq_ignore_ascii_case(needle)
    }) else {
        return json!({
            "success": false,
            "message": format!("Active rescue session '{}' not found.", target)
        });
    };

    let sess = sessions[idx].clone();
    let busy = unmount_session_stack(&sess);
    if !busy.is_empty() {
        return json!({
            "success": false,
            "busy_mounts": busy,
            "message": format!("Could not cleanly unmount rescue paths: {}", busy.join(", "))
        });
    }

    sessions.remove(idx);
    save_rescue_sessions(&sessions);
    invalidate_partition_cache();
    log("INFO", &format!("[RESCUE] Cleaned up chroot session at {}", sess.rescue_root));

    json!({
        "success": true,
        "message": format!("SUKSES: Unmounted all bind-mounts and cleaned up rescue session {}", sess.rescue_root)
    })
}

/// Tear down all active OS Rescue sessions (called during safe shutdown).
pub fn cleanup_all_rescue_sessions() -> usize {
    let sessions = list_rescue_sessions();
    let mut remaining = Vec::new();
    let mut cleaned = 0usize;
    for s in sessions {
        let busy = unmount_session_stack(&s);
        if busy.is_empty() {
            cleaned += 1;
        } else {
            remaining.push(s);
        }
    }
    save_rescue_sessions(&remaining);
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_target_fstab_entries() {
        let sample = r#"
# Target Linux /etc/fstab
UUID=1111-2222 / ext4 defaults 0 1
UUID=3333-4444 /boot/efi vfat umask=0077 0 2
UUID=5555-6666 /boot ext4 defaults 0 2
UUID=7777-8888 /home btrfs subvol=@home,compress=zstd 0 0
UUID=9999-0000 none swap sw 0 0
tmpfs /tmp tmpfs defaults 0 0
UUID=bad /../etc/evil ext4 defaults 0 0
"#;
        let entries = parse_target_fstab_entries(sample);
        assert_eq!(entries.len(), 3);
        // Shallowest first: /boot and /home before /boot/efi
        assert_eq!(entries[2].mount_point, "/boot/efi");
        assert!(entries.iter().any(|e| e.mount_point == "/boot"));
        assert!(entries.iter().any(|e| e.mount_point == "/home" && e.fs_type == "btrfs"));
    }
}
