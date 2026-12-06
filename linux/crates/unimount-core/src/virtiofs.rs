//! 1-Click QEMU / KVM `virtiofs` Bridge (`virtiofsd`)
//!
//! Exposes any UniMount-mounted physical partition or CoW image directory directly to
//! local QEMU/KVM virtual machines over a hardened `virtiofsd` Unix socket with near-native
//! filesystem performance, and automatically terminates bridges before unmount/shutdown.

use crate::config::atomic_write;
use crate::engines::find_binary;
use crate::linux_disk::resolve_partition;
use crate::logging::{log, runtime_dir, system_data_dir};
use crate::naming::sanitize_volume_name;
use crate::security::{is_root, resolve_authorized_gid};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtiofsBridge {
    pub id: String,
    pub tag: String,
    pub shared_dir: String,
    pub socket_path: String,
    pub pid: u32,
    pub qemu_args: String,
    pub libvirt_xml: String,
    pub started_at: String,
}

fn virtiofs_state_path() -> PathBuf {
    system_data_dir().join("virtiofs_bridges.json")
}

fn find_virtiofsd() -> Option<String> {
    for p in [
        "/usr/libexec/virtiofsd",
        "/usr/lib/qemu/virtiofsd",
        "/usr/lib/virtiofsd",
        "/usr/bin/virtiofsd",
    ] {
        if Path::new(p).is_file() {
            return Some(p.to_string());
        }
    }
    find_binary("virtiofsd")
}

fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    (unsafe { libc::kill(pid as i32, 0) == 0 })
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub fn list_virtiofs_bridges() -> Vec<VirtiofsBridge> {
    let raw: Vec<VirtiofsBridge> = fs::read_to_string(virtiofs_state_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let alive: Vec<VirtiofsBridge> = raw.into_iter().filter(|b| is_pid_alive(b.pid)).collect();
    alive
}

fn save_virtiofs_bridges(items: &[VirtiofsBridge]) {
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let _ = atomic_write(&virtiofs_state_path(), &json);
    }
}

pub fn build_qemu_virtiofs_snippets(socket_path: &str, tag: &str) -> (String, String) {
    let qemu_args = format!(
        "-chardev socket,id=char_{tag},path={sock} -device vhost-user-fs-pci,queue-size=1024,chardev=char_{tag},tag={tag}",
        tag = tag,
        sock = socket_path
    );
    let libvirt_xml = format!(
        "<filesystem type='mount' accessmode='passthrough'>\n  <driver type='virtiofs'/>\n  <source socket='{sock}'/>\n  <target dir='{tag}'/>\n</filesystem>",
        sock = socket_path,
        tag = tag
    );
    (qemu_args, libvirt_xml)
}

fn is_virtiofsd_pid(pid: u32) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    fs::read_to_string(format!("/proc/{}/comm", pid))
        .map(|s| s.trim().to_lowercase().contains("virtiofsd"))
        .unwrap_or(false)
}

fn is_allowed_virtiofs_dir(canon: &Path) -> bool {
    if crate::security::is_protected_linux_path(canon) {
        return false;
    }
    let mount_base = crate::linux_disk::default_mount_base();
    let img_mounts = crate::engines::staging_base_dir("mounts");
    if canon.starts_with(&mount_base) && canon != mount_base {
        return true;
    }
    if canon.starts_with(&img_mounts) && canon != img_mounts {
        return true;
    }
    let canon_str = canon.to_string_lossy();
    let is_non_host_part = crate::linux_disk::list_partitions(false)
        .into_iter()
        .any(|p| !p.is_host_os_drive && p.mounted && p.mount_point == canon_str);
    if is_non_host_part {
        return true;
    }
    crate::config::load_mounted_images_raw()
        .into_iter()
        .any(|img| img.mount_point == canon_str)
}

fn virtiofsd_uses_rust_cli(vfsd: &str) -> bool {
    Command::new(vfsd)
        .arg("--help")
        .output()
        .map(|o| {
            let txt = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            txt.contains("--shared-dir")
        })
        .unwrap_or(true)
}

/// Start a `virtiofsd` bridge exporting a mounted partition or CoW directory to QEMU/KVM.
pub fn start_virtiofs_bridge(target: &str, custom_tag: Option<&str>) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required to start `virtiofsd`." });
    }
    let Some(vfsd) = find_virtiofsd() else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`virtiofsd` is not installed. Install `virtiofsd` (or `qemu-system-common`) for 1-click QEMU/KVM sharing."
        });
    };

    let (shared_dir, default_name) = if let Some(part) = resolve_partition(target) {
        if part.is_host_os_drive {
            return json!({ "success": false, "message": "PROTECTED: Refused exporting live Host OS partition via virtiofsd." });
        }
        if !part.mounted || part.mount_point.is_empty() {
            return json!({ "success": false, "message": format!("{} must be mounted before starting a virtiofs bridge.", part.resolved_name) });
        }
        (part.mount_point, part.resolved_name)
    } else if Path::new(target.trim()).is_absolute() && Path::new(target.trim()).is_dir() {
        let Ok(canon) = fs::canonicalize(target.trim()) else {
            return json!({ "success": false, "message": "Failed canonicalizing target directory." });
        };
        if !is_allowed_virtiofs_dir(&canon) {
            return json!({
                "success": false,
                "message": format!("SECURITY BLOCK: Refused exporting '{}' via virtiofsd — only mounted non-Host-OS UniMount volumes/images are permitted.", canon.display())
            });
        }
        let name = canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("share")
            .to_string();
        (canon.to_string_lossy().to_string(), name)
    } else {
        return json!({ "success": false, "message": format!("Mounted partition or directory '{}' not found.", target) });
    };

    let tag = sanitize_volume_name(custom_tag.unwrap_or(&default_name)).to_lowercase();
    let existing = list_virtiofs_bridges();
    if let Some(dup) = existing
        .iter()
        .find(|b| b.tag == tag || b.shared_dir == shared_dir)
    {
        return json!({
            "success": false,
            "bridge": dup,
            "message": format!("A virtiofs bridge is already active for tag '{}' / '{}' (PID {}). Stop it first.", dup.tag, dup.shared_dir, dup.pid)
        });
    }

    let sock_dir = runtime_dir();
    let _ = fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join(format!("virtiofs_{}.sock", tag));
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let sock_str = sock_path.to_string_lossy().to_string();

    let mut cmd = Command::new(&vfsd);
    if virtiofsd_uses_rust_cli(&vfsd) {
        cmd.args([
            "--socket-path",
            &sock_str,
            "--shared-dir",
            &shared_dir,
            "--sandbox",
            "none",
        ]);
    } else {
        // Legacy C QEMU virtiofsd (`--socket-path=... -o source=<dir>`)
        cmd.args([
            &format!("--socket-path={}", sock_str),
            "-o",
            &format!("source={}", shared_dir),
        ]);
    }

    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn();

    let Ok(mut proc_child) = child else {
        return json!({ "success": false, "message": format!("Failed spawning {}", vfsd) });
    };
    let pid = proc_child.id();

    // Poll up to 1.5s for virtiofsd to bind its Unix socket and confirm it did not crash on startup
    let mut ready = false;
    for _ in 0..15 {
        if let Ok(Some(status)) = proc_child.try_wait() {
            let mut err_txt = String::new();
            if let Some(mut se) = proc_child.stderr.take() {
                use std::io::Read;
                let _ = se.read_to_string(&mut err_txt);
            }
            return json!({
                "success": false,
                "message": format!(
                    "virtiofsd exited immediately (status {:?}): {}",
                    status.code(),
                    err_txt.trim()
                )
            });
        }
        if sock_path.exists() {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    if !ready {
        let _ = proc_child.kill();
        let _ = proc_child.wait();
        let _ = fs::remove_file(&sock_path);
        return json!({
            "success": false,
            "message": format!("virtiofsd failed to create socket {} within timeout.", sock_str)
        });
    }

    // Reap child in background thread so daemon never accumulates zombie virtiofsd processes
    std::thread::spawn(move || {
        let _ = proc_child.wait();
    });

    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660));
    if let Some(gid) = resolve_authorized_gid() {
        if let Ok(cp) = std::ffi::CString::new(sock_str.as_bytes()) {
            unsafe {
                libc::chown(cp.as_ptr(), 0, gid);
            }
        }
    }

    let (qemu_args, libvirt_xml) = build_qemu_virtiofs_snippets(&sock_str, &tag);
    let bridge = VirtiofsBridge {
        id: format!("vfs_{}_{}", tag, pid),
        tag: tag.clone(),
        shared_dir: shared_dir.clone(),
        socket_path: sock_str.clone(),
        pid,
        qemu_args,
        libvirt_xml,
        started_at: Utc::now().to_rfc3339(),
    };

    let mut list = list_virtiofs_bridges();
    list.push(bridge.clone());
    save_virtiofs_bridges(&list);
    log(
        "INFO",
        &format!("[VIRTIOFS] Started QEMU/KVM bridge '{}' ({} -> {}, PID {})", tag, shared_dir, sock_str, pid),
    );

    json!({
        "success": true,
        "bridge": bridge,
        "message": format!(
            "SUKSES: QEMU/KVM virtiofs bridge '{}' active on {} (guest: `mount -t virtiofs {} /mnt`).",
            tag, sock_str, tag
        )
    })
}

pub fn stop_virtiofs_bridge(target: &str) -> Value {
    let mut list = list_virtiofs_bridges();
    let needle = target.trim();
    let Some(idx) = list.iter().position(|b| {
        b.id == needle || b.tag == needle || b.shared_dir == needle || b.socket_path == needle
    }) else {
        return json!({ "success": false, "message": format!("virtiofs bridge '{}' not found.", target) });
    };
    let b = list.remove(idx);
    if is_virtiofsd_pid(b.pid) {
        unsafe {
            libc::kill(b.pid as i32, libc::SIGTERM);
        }
        for _ in 0..10 {
            if !is_virtiofsd_pid(b.pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if is_virtiofsd_pid(b.pid) {
            unsafe {
                libc::kill(b.pid as i32, libc::SIGKILL);
            }
        }
    }
    let _ = fs::remove_file(&b.socket_path);
    save_virtiofs_bridges(&list);
    log("INFO", &format!("[VIRTIOFS] Stopped bridge '{}' (PID {})", b.tag, b.pid));
    json!({
        "success": true,
        "message": format!("SUKSES: Stopped QEMU/KVM virtiofs bridge '{}'.", b.tag)
    })
}

pub fn stop_virtiofs_for_path(mount_point: &str) {
    let bridges = list_virtiofs_bridges();
    for b in bridges {
        if b.shared_dir == mount_point {
            let _ = stop_virtiofs_bridge(&b.id);
        }
    }
}

pub fn stop_all_virtiofs_bridges() -> usize {
    let bridges = list_virtiofs_bridges();
    let mut count = 0usize;
    for b in bridges {
        if stop_virtiofs_bridge(&b.id)["success"].as_bool() == Some(true) {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_qemu_virtiofs_snippets() {
        let (qemu, xml) = build_qemu_virtiofs_snippets("/run/unimount/virtiofs_win11.sock", "win11");
        assert!(qemu.contains("vhost-user-fs-pci"));
        assert!(qemu.contains("tag=win11"));
        assert!(xml.contains("<driver type='virtiofs'/>"));
        assert!(xml.contains("virtiofs_win11.sock"));
    }
}
