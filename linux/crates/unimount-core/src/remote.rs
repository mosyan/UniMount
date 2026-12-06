//! Homelab & Sysadmin Remote / Network Storage Mounter:
//! - SSHFS remote directory mounts (`sshfs`)
//! - NBD remote block device attachment (`nbd-client` for Proxmox / QEMU / remote exports)
//! - iSCSI Initiator quick discovery / login / logout (`iscsiadm` for TrueNAS / Proxmox / SAN)
//! - Ceph RBD quick block map / unmap (`rbd`)

use crate::config::{atomic_write, load_config};
use crate::engines::find_binary;
use crate::linux_disk::{default_mount_base, invalidate_partition_cache, read_active_mounts};
use crate::logging::{log, system_data_dir};
use crate::naming::sanitize_volume_name;
use crate::security::{is_root, resolve_desktop_user};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteMount {
    pub id: String,
    pub protocol: String, // "sshfs" | "nbd" | "iscsi" | "rbd"
    pub target: String,
    pub mount_point: String,
    pub dev_node: Option<String>,
    pub mode: String,
    pub mounted_at: String,
}

fn remote_mounts_path() -> PathBuf {
    system_data_dir().join("remote_mounts.json")
}

pub fn list_remote_mounts() -> Vec<RemoteMount> {
    fs::read_to_string(remote_mounts_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<RemoteMount>>(&s).ok())
        .unwrap_or_default()
}

fn save_remote_mounts(items: &[RemoteMount]) {
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let _ = atomic_write(&remote_mounts_path(), &json);
    }
}

pub fn validate_sshfs_spec(spec: &str) -> Result<(), String> {
    let s = spec.trim();
    if s.is_empty() || s.starts_with('-') || !s.contains(':') {
        return Err("Invalid SSHFS target (expected `user@host:/remote/path`).".to_string());
    }
    if s.chars()
        .any(|c| matches!(c, '\0' | '\r' | '\n' | ';' | '|' | '&' | '$' | '`' | '"' | '\''))
    {
        return Err("SSHFS target contains disallowed shell characters.".to_string());
    }
    Ok(())
}

pub fn validate_iscsi_portal(portal: &str) -> Result<(), String> {
    let s = portal.trim();
    if s.is_empty()
        || s.starts_with('-')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
    {
        return Err("Invalid iSCSI portal (expected host or ip:port).".to_string());
    }
    Ok(())
}

pub fn validate_rbd_spec(spec: &str) -> Result<(), String> {
    let s = spec.trim();
    if s.is_empty()
        || s.starts_with('-')
        || s.contains("..")
        || !s.contains('/')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '@'))
    {
        return Err("Invalid Ceph RBD image spec (expected `pool/image`).".to_string());
    }
    Ok(())
}

/// Mount a remote SSH server directory via `sshfs` into UniMount's unified mount base.
pub fn mount_sshfs(spec: &str, identity_file: Option<&str>, requested_ro: bool) -> Value {
    if let Err(e) = validate_sshfs_spec(spec) {
        return json!({ "success": false, "message": e });
    }
    let Some(sshfs) = find_binary("sshfs") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`sshfs` is not installed. Install `sshfs` to mount remote SSH directories."
        });
    };

    let cfg = load_config();
    let ro = requested_ro || cfg.global_settings.mount_profile == "forensic";
    let (uid, gid, user, home_dir) = resolve_desktop_user();

    let clean_name = sanitize_volume_name(&spec.replace([':', '/', '@'], "_"));
    let mount_dir = default_mount_base().join(format!("SSHFS_{}", clean_name));
    if let Err(e) = fs::create_dir_all(&mount_dir) {
        return json!({ "success": false, "message": e.to_string() });
    }
    let mp_str = mount_dir.to_string_lossy().to_string();

    let run_as_desktop_user = is_root() && uid >= 1000 && !user.is_empty() && find_binary("runuser").is_some();
    if run_as_desktop_user {
        if let Ok(cpath) = std::ffi::CString::new(mp_str.as_bytes()) {
            unsafe {
                libc::lchown(cpath.as_ptr(), uid, gid);
            }
        }
    }

    let mut opts = vec![
        "reconnect".to_string(),
        "ServerAliveInterval=15".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "BatchMode=yes".to_string(),
    ];
    if is_root() && !run_as_desktop_user {
        opts.push("allow_other".to_string());
        if uid >= 1000 {
            opts.push(format!("uid={}", uid));
            opts.push(format!("gid={}", gid));
        }
    }
    if ro {
        opts.push("ro".to_string());
    }
    if let Some(key) = identity_file.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let kp = Path::new(key);
        if !kp.is_absolute() || !kp.is_file() || key.contains(',') {
            let _ = fs::remove_dir(&mount_dir);
            return json!({ "success": false, "message": "Invalid SSH identity key path." });
        }
        opts.push(format!("IdentityFile={}", key));
    }

    let output = if run_as_desktop_user {
        let runuser = find_binary("runuser").unwrap_or_else(|| "runuser".to_string());
        let xdg_runtime = format!("/run/user/{}", uid);
        let mut cmd = Command::new(runuser);
        cmd.args(["-u", &user, "--", &sshfs, spec.trim(), &mp_str, "-o", &opts.join(",")])
            .env("HOME", &home_dir)
            .env("USER", &user)
            .env("XDG_RUNTIME_DIR", &xdg_runtime);
        for sock in [
            format!("{}/ssh-agent.socket", xdg_runtime),
            format!("{}/keyring/ssh", xdg_runtime),
            format!("{}/gnupg/S.gpg-agent.ssh", xdg_runtime),
        ] {
            if Path::new(&sock).exists() {
                cmd.env("SSH_AUTH_SOCK", sock);
                break;
            }
        }
        cmd.output()
    } else {
        Command::new(sshfs)
            .args([spec.trim(), &mp_str, "-o", &opts.join(",")])
            .output()
    };

    match output {
        Ok(o) if o.status.success() => {
            let item = RemoteMount {
                id: format!("sshfs_{}_{}", clean_name, rand::random::<u16>()),
                protocol: "sshfs".to_string(),
                target: spec.trim().to_string(),
                mount_point: mp_str.clone(),
                dev_node: None,
                mode: if ro { "ro" } else { "rw" }.to_string(),
                mounted_at: Utc::now().to_rfc3339(),
            };
            let mut list = list_remote_mounts();
            list.push(item.clone());
            save_remote_mounts(&list);
            log("INFO", &format!("[REMOTE] Mounted SSHFS {} at {}", spec.trim(), mp_str));
            json!({
                "success": true,
                "remote": item,
                "mount_point": mp_str,
                "message": format!("SUKSES: Mounted SSHFS '{}' at {}", spec.trim(), mp_str)
            })
        }
        Ok(o) => {
            let _ = fs::remove_dir(&mount_dir);
            json!({
                "success": false,
                "message": format!("sshfs failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            })
        }
        Err(e) => {
            let _ = fs::remove_dir(&mount_dir);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

fn find_free_nbd() -> Option<String> {
    let _ = Command::new("modprobe")
        .args(["nbd", "max_part=16"])
        .status();
    for i in 0..16 {
        let dev = format!("/dev/nbd{}", i);
        let pid_file = format!("/sys/block/nbd{}/pid", i);
        if Path::new(&dev).exists() && !Path::new(&pid_file).exists() {
            return Some(dev);
        }
    }
    None
}

/// Attach a remote NBD block export (`nbd-client`) from a Proxmox / QEMU / NBD server.
pub fn attach_nbd_remote(
    host: &str,
    port: u16,
    export_name: Option<&str>,
    requested_ro: bool,
) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for `nbd-client`." });
    }
    if let Err(e) = validate_iscsi_portal(host) {
        return json!({ "success": false, "message": format!("Invalid NBD host: {}", e) });
    }
    let Some(nbd_client) = find_binary("nbd-client") else {
        return json!({ "success": false, "missing_engine": true, "message": "`nbd-client` is not installed." });
    };
    let Some(nbd_dev) = find_free_nbd() else {
        return json!({ "success": false, "message": "No free /dev/nbdX device available." });
    };

    let cfg = load_config();
    let ro = requested_ro || cfg.global_settings.mount_profile == "forensic";
    let port_str = port.to_string();
    let mut args = vec![host.trim().to_string(), port_str.clone(), nbd_dev.clone()];
    if let Some(exp) = export_name.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !exp
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
        {
            return json!({ "success": false, "message": "Invalid NBD export name." });
        }
        args.push("-N".to_string());
        args.push(exp.to_string());
    }
    if ro {
        args.push("-readonly".to_string());
    }

    match Command::new(nbd_client).args(&args).output() {
        Ok(o) if o.status.success() => {
            let target_lbl = format!("nbd://{}:{}/{}", host.trim(), port, export_name.unwrap_or("default"));
            let item = RemoteMount {
                id: format!("nbd_{}_{}", sanitize_volume_name(host), rand::random::<u16>()),
                protocol: "nbd".to_string(),
                target: target_lbl.clone(),
                mount_point: String::new(),
                dev_node: Some(nbd_dev.clone()),
                mode: if ro { "ro" } else { "rw" }.to_string(),
                mounted_at: Utc::now().to_rfc3339(),
            };
            let mut list = list_remote_mounts();
            list.push(item.clone());
            save_remote_mounts(&list);
            invalidate_partition_cache();
            log("INFO", &format!("[REMOTE] Attached NBD {} on {}", target_lbl, nbd_dev));
            json!({
                "success": true,
                "remote": item,
                "device_node": nbd_dev,
                "message": format!("SUKSES: Attached {} as {} ({}).", target_lbl, nbd_dev, if ro { "R/O" } else { "R/W" })
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("nbd-client failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Discover iSCSI targets from a TrueNAS / Proxmox / SAN portal (`iscsiadm -m discovery`).
pub fn iscsi_discover(portal: &str) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for `iscsiadm`." });
    }
    if let Err(e) = validate_iscsi_portal(portal) {
        return json!({ "success": false, "message": e });
    }
    let Some(iscsiadm) = find_binary("iscsiadm") else {
        return json!({ "success": false, "missing_engine": true, "message": "`iscsiadm` (`open-iscsi`) is not installed." });
    };
    match Command::new(iscsiadm)
        .args(["-m", "discovery", "-t", "st", "-p", portal.trim()])
        .output()
    {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let targets: Vec<String> = stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            json!({
                "success": true,
                "portal": portal.trim(),
                "targets": targets,
                "message": format!("Discovered {} iSCSI target(s) on {}.", targets.len(), portal.trim())
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("iscsiadm discovery failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Login to an iSCSI target IQN so its LUNs appear as native local disks inside UniMount.
pub fn iscsi_login(portal: &str, iqn: &str) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for `iscsiadm`." });
    }
    if let Err(e) = validate_iscsi_portal(portal) {
        return json!({ "success": false, "message": e });
    }
    let clean_iqn = iqn.trim();
    if clean_iqn.is_empty()
        || !clean_iqn
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
    {
        return json!({ "success": false, "message": "Invalid iSCSI IQN." });
    }
    let Some(iscsiadm) = find_binary("iscsiadm") else {
        return json!({ "success": false, "missing_engine": true, "message": "`iscsiadm` (`open-iscsi`) is not installed." });
    };
    match Command::new(iscsiadm)
        .args(["-m", "node", "-T", clean_iqn, "-p", portal.trim(), "--login"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let item = RemoteMount {
                id: format!("iscsi_{}_{}", sanitize_volume_name(clean_iqn), rand::random::<u16>()),
                protocol: "iscsi".to_string(),
                target: clean_iqn.to_string(),
                mount_point: portal.trim().to_string(),
                dev_node: None,
                mode: "rw".to_string(),
                mounted_at: Utc::now().to_rfc3339(),
            };
            let mut list = list_remote_mounts();
            list.retain(|i| !(i.protocol == "iscsi" && i.target == clean_iqn));
            list.push(item.clone());
            save_remote_mounts(&list);
            invalidate_partition_cache();
            log("INFO", &format!("[ISCSI] Logged into {} on {}", clean_iqn, portal.trim()));
            json!({
                "success": true,
                "remote": item,
                "message": format!("SUKSES: Logged into iSCSI target {} ({}). LUNs now visible in UniMount.", clean_iqn, portal.trim())
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("iscsiadm login failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

pub fn iscsi_logout(iqn: &str) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for `iscsiadm`." });
    }
    let clean_iqn = iqn.trim();
    if clean_iqn.is_empty()
        || !clean_iqn
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
    {
        return json!({ "success": false, "message": "Invalid iSCSI IQN." });
    }
    let Some(iscsiadm) = find_binary("iscsiadm") else {
        return json!({ "success": false, "missing_engine": true, "message": "`iscsiadm` is not installed." });
    };
    match Command::new(iscsiadm)
        .args(["-m", "node", "-T", clean_iqn, "--logout"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let mut list = list_remote_mounts();
            list.retain(|i| !(i.protocol == "iscsi" && i.target == clean_iqn));
            save_remote_mounts(&list);
            invalidate_partition_cache();
            json!({ "success": true, "message": format!("SUKSES: Logged out iSCSI target {}.", clean_iqn) })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("iscsiadm logout failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Map a Ceph RBD block image (`pool/image`) as `/dev/rbdX` so it appears in UniMount.
pub fn rbd_map(spec: &str, requested_ro: bool) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for `rbd map`." });
    }
    if let Err(e) = validate_rbd_spec(spec) {
        return json!({ "success": false, "message": e });
    }
    let Some(rbd) = find_binary("rbd") else {
        return json!({ "success": false, "missing_engine": true, "message": "`rbd` (`ceph-common`) is not installed." });
    };
    let cfg = load_config();
    let ro = requested_ro || cfg.global_settings.mount_profile == "forensic";
    let mut args = vec!["map", spec.trim()];
    if ro {
        args.push("--read-only");
    }
    match Command::new(rbd).args(&args).output() {
        Ok(o) if o.status.success() => {
            let dev = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let item = RemoteMount {
                id: format!("rbd_{}_{}", sanitize_volume_name(spec), rand::random::<u16>()),
                protocol: "rbd".to_string(),
                target: spec.trim().to_string(),
                mount_point: String::new(),
                dev_node: Some(dev.clone()),
                mode: if ro { "ro" } else { "rw" }.to_string(),
                mounted_at: Utc::now().to_rfc3339(),
            };
            let mut list = list_remote_mounts();
            list.push(item.clone());
            save_remote_mounts(&list);
            invalidate_partition_cache();
            log("INFO", &format!("[RBD] Mapped Ceph RBD {} -> {}", spec.trim(), dev));
            json!({
                "success": true,
                "remote": item,
                "device_node": dev,
                "message": format!("SUKSES: Mapped Ceph RBD '{}' to {}.", spec.trim(), dev)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("rbd map failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

pub fn rbd_unmap(dev_or_spec: &str) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for `rbd unmap`." });
    }
    let clean = dev_or_spec.trim();
    if clean.is_empty() || clean.starts_with('-') {
        return json!({ "success": false, "message": "Invalid RBD device or pool/image spec." });
    }
    let Some(rbd) = find_binary("rbd") else {
        return json!({ "success": false, "missing_engine": true, "message": "`rbd` is not installed." });
    };
    if clean.starts_with("/dev/rbd") && has_mounted_child_partition(clean) {
        return json!({
            "success": false,
            "locked": true,
            "message": format!("Cannot unmap {}: one or more partitions on this RBD device are still mounted.", clean)
        });
    }
    match Command::new(rbd).args(["unmap", clean]).output() {
        Ok(o) if o.status.success() => {
            let mut list = list_remote_mounts();
            list.retain(|i| i.target != clean && i.dev_node.as_deref() != Some(clean));
            save_remote_mounts(&list);
            invalidate_partition_cache();
            json!({ "success": true, "message": format!("SUKSES: Unmapped Ceph RBD '{}'.", clean) })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("rbd unmap failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

fn has_mounted_child_partition(dev: &str) -> bool {
    let prefix = format!("{}p", dev);
    read_active_mounts()
        .iter()
        .any(|m| m.source == dev || m.source.starts_with(&prefix))
}

/// Safely detach a tracked SSHFS, NBD, iSCSI, or Ceph RBD remote mount.
pub fn unmount_remote_mount(target: &str) -> Value {
    let mut items = list_remote_mounts();
    let needle = target.trim();
    let Some(idx) = items.iter().position(|i| {
        i.id == needle
            || i.mount_point == needle
            || i.target == needle
            || i.dev_node.as_deref() == Some(needle)
    }) else {
        return json!({ "success": false, "message": format!("Remote mount '{}' not found.", target) });
    };

    let item = items[idx].clone();
    if item.protocol == "iscsi" {
        return iscsi_logout(&item.target);
    }

    if let Some(dev) = &item.dev_node {
        if has_mounted_child_partition(dev) {
            return json!({
                "success": false,
                "locked": true,
                "message": format!("Cannot detach {}: child partitions are still mounted. Unmount them first.", dev)
            });
        }
    }

    if !item.mount_point.is_empty() && item.protocol == "sshfs" {
        let mut ok = Command::new("umount")
            .arg(&item.mount_point)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            if let Some(fm) = find_binary("fusermount3").or_else(|| find_binary("fusermount")) {
                ok = Command::new(fm)
                    .args(["-u", &item.mount_point])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
            }
        }
        if !ok && read_active_mounts().iter().any(|m| m.mount_point == item.mount_point) {
            return json!({
                "success": false,
                "locked": true,
                "message": format!("Remote mount {} is busy.", item.mount_point)
            });
        }
        let _ = fs::remove_dir(&item.mount_point);
    }

    if let Some(dev) = &item.dev_node {
        if item.protocol == "nbd" {
            if let Some(nbd) = find_binary("nbd-client") {
                let _ = Command::new(nbd).args(["-d", dev]).status();
            }
        } else if item.protocol == "rbd" {
            if let Some(rbd) = find_binary("rbd") {
                let _ = Command::new(rbd).args(["unmap", dev]).status();
            }
        }
    }

    items.remove(idx);
    save_remote_mounts(&items);
    invalidate_partition_cache();
    json!({
        "success": true,
        "message": format!("SUKSES: Detached remote {} ({}).", item.protocol.to_uppercase(), item.target)
    })
}

pub fn unmount_all_remote_mounts() -> usize {
    let items = list_remote_mounts();
    let mut count = 0usize;
    for it in items {
        if unmount_remote_mount(&it.id)["success"].as_bool() == Some(true) {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_remote_validators() {
        assert!(validate_sshfs_spec("root@192.168.1.10:/srv/data").is_ok());
        assert!(validate_sshfs_spec("-oProxyCommand=evil").is_err());
        assert!(validate_sshfs_spec("user@host:/data;rm -rf /").is_err());
        assert!(validate_iscsi_portal("192.168.1.20:3260").is_ok());
        assert!(validate_iscsi_portal("bad;portal").is_err());
        assert!(validate_rbd_spec("rbd_pool/vm-100-disk-0").is_ok());
        assert!(validate_rbd_spec("../escape").is_err());
    }
}
