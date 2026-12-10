//! Tier 2 — `Micro-FreeBSD Bridge` for macOS (Native FreeBSD Kernel UFS2 `SU+J` R/W & Safe Disk Doctor)
//!
//! Hardware-aware acceleration (identical AMD Hackintosh safety policy as `vm_bridge.rs`):
//! - Apple Silicon / Intel Mac with VT-x (`hv_support && !is_amd_hackintosh`): `-accel hvf`
//! - AMD Hackintosh (`AuthenticAMD` / `kern.hv_support == 0`): `-accel tcg,thread=multi` (NEVER invokes HVF!)
//!
//! Strictly isolates **single-partition passthrough** (`-drive file=/dev/diskXsY,if=virtio,cache=none`)
//! and exports the native FreeBSD mount over loopback NFS (`127.0.0.1`) to macOS `/Volumes/...`.

use crate::config::atomic_write;
use crate::logging::{log, system_data_dir};
use crate::macho_guard::find_trusted_binary;
use crate::platform_probe::get_platform_capabilities;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreebsdBridgeStatus {
    pub ready: bool,
    pub qemu_binary: Option<String>,
    pub accel: String,
    pub amd_safe_mode: bool,
    pub image_path: String,
    pub image_exists: bool,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveFreebsdBridge {
    pub id: String,
    pub device_node: String,
    pub mount_point: String,
    pub pid: u32,
    pub nfs_port: u16,
    pub monitor_sock: String,
    pub read_only: bool,
    pub started_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsckDryRunAnalysis {
    pub clean: bool,
    pub root_inode_dup_detected: bool,
    pub safe_for_auto_yes: bool,
    pub cg_integrity_failures: Vec<u32>,
    pub dup_count: usize,
    pub recommendation: String,
}

pub fn freebsd_bridge_dir() -> PathBuf {
    system_data_dir().join("freebsd-bridge")
}

fn freebsd_bridge_state_path() -> PathBuf {
    system_data_dir().join("freebsd_bridges.json")
}

fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    (unsafe { libc::kill(pid as i32, 0) == 0 })
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub fn list_active_bridges() -> Vec<ActiveFreebsdBridge> {
    let raw: Vec<ActiveFreebsdBridge> = fs::read_to_string(freebsd_bridge_state_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    raw.into_iter().filter(|b| is_pid_alive(b.pid)).collect()
}

fn save_active_bridges(items: &[ActiveFreebsdBridge]) {
    if let Ok(s) = serde_json::to_string_pretty(items) {
        let _ = atomic_write(&freebsd_bridge_state_path(), &s);
    }
}

pub fn probe_freebsd_bridge() -> FreebsdBridgeStatus {
    let caps = get_platform_capabilities(false);
    let (qemu_name, img_name) = if caps.is_apple_silicon {
        ("qemu-system-aarch64", "freebsd-bridge-arm64.img")
    } else {
        ("qemu-system-x86_64", "freebsd-bridge-amd64.img")
    };

    let qemu_bin = find_trusted_binary(qemu_name).map(|p| p.to_string_lossy().to_string());
    let img_path = freebsd_bridge_dir().join(img_name);
    let image_exists = img_path.is_file();

    let accel = if caps.hv_support && !caps.is_amd_hackintosh {
        "hvf".to_string()
    } else {
        "tcg,thread=multi".to_string()
    };

    let ready = qemu_bin.is_some() && image_exists;
    let hint = if ready {
        format!(
            "Micro-FreeBSD Bridge ready on macOS (accel={}, image={}).",
            accel,
            img_path.display()
        )
    } else if qemu_bin.is_none() {
        format!(
            "Install `qemu` (`brew install qemu`) and run `scripts/build-freebsd-bridge.sh` to enable Tier 2 native FreeBSD SU+J Read-Write on macOS.",
        )
    } else {
        format!(
            "Micro-FreeBSD image missing at {}. Run `scripts/build-freebsd-bridge.sh` to enable Tier 2 native FreeBSD SU+J Read-Write.",
            img_path.display()
        )
    };

    FreebsdBridgeStatus {
        ready,
        qemu_binary: qemu_bin,
        accel,
        amd_safe_mode: caps.is_amd_hackintosh,
        image_path: img_path.to_string_lossy().to_string(),
        image_exists,
        hint,
    }
}

pub fn build_single_partition_qemu_args(
    bridge_image: &str,
    device_node: &str,
    read_only: bool,
    accel: &str,
    is_apple_silicon: bool,
    nfs_port: u16,
    monitor_sock: &str,
) -> Vec<String> {
    let machine = if is_apple_silicon {
        format!("virt,accel={}", accel)
    } else {
        format!("q35,accel={}", accel)
    };
    let ro_opt = if read_only { ",readonly=on" } else { "" };

    vec![
        "-machine".to_string(),
        machine,
        "-m".to_string(),
        "512".to_string(),
        "-smp".to_string(),
        "2".to_string(),
        "-display".to_string(),
        "none".to_string(),
        "-drive".to_string(),
        format!("file={},format=raw,if=virtio,snapshot=on", bridge_image),
        "-drive".to_string(),
        format!(
            "file={},format=raw,if=virtio,cache=none{}",
            device_node, ro_opt
        ),
        "-netdev".to_string(),
        format!(
            "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:{}-:2049",
            nfs_port
        ),
        "-device".to_string(),
        "virtio-net-pci,netdev=n0".to_string(),
        "-monitor".to_string(),
        format!("unix:{},server,nowait", monitor_sock),
    ]
}

fn pick_ephemeral_loopback_port() -> Option<u16> {
    TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

pub fn is_safe_qemu_path(p: &str) -> bool {
    !p.is_empty()
        && !p.contains(',')
        && !p.contains('\0')
        && !p.contains('\n')
        && !p.contains('\r')
}

pub fn mount_ufs2_via_freebsd_bridge(
    device_node: &str,
    mount_point: &str,
    read_only: bool,
) -> Value {
    if !is_safe_qemu_path(device_node) {
        return json!({
            "success": false,
            "message": "SECURITY GUARD: Refused unsafe device path containing QEMU option delimiters."
        });
    }
    let status = probe_freebsd_bridge();
    if !status.ready {
        return json!({
            "success": false,
            "missing_engine": true,
            "bridge_status": status,
            "message": status.hint
        });
    }

    let Some(qemu_bin) = status.qemu_binary else {
        return json!({ "success": false, "missing_engine": true, "message": status.hint });
    };
    let Some(nfs_port) = pick_ephemeral_loopback_port() else {
        return json!({ "success": false, "message": "Failed allocating ephemeral loopback port for Micro-FreeBSD Bridge." });
    };

    let caps = get_platform_capabilities(false);
    let id = format!(
        "fbsd_{}_{}",
        std::process::id(),
        Utc::now().timestamp_millis() % 100_000
    );
    let monitor_sock = format!("/tmp/unimount_{}.qmon.sock", id);
    let args = build_single_partition_qemu_args(
        &status.image_path,
        device_node,
        read_only,
        &status.accel,
        caps.is_apple_silicon,
        nfs_port,
        &monitor_sock,
    );

    let Ok(mut child) = Command::new(&qemu_bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return json!({ "success": false, "message": format!("Failed spawning Micro-FreeBSD Bridge ({}).", qemu_bin) });
    };

    let pid = child.id();
    let mut ready_net = false;
    for _ in 0..32 {
        if let Ok(Some(_)) = child.try_wait() {
            return json!({ "success": false, "message": "Micro-FreeBSD Bridge VM exited prematurely before exporting NFS." });
        }
        if std::net::TcpStream::connect(("127.0.0.1", nfs_port)).is_ok() {
            ready_net = true;
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    if !ready_net {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(&monitor_sock);
        return json!({ "success": false, "message": "Timed out waiting for Micro-FreeBSD Bridge NFS export on 127.0.0.1." });
    }

    let _ = fs::create_dir_all(mount_point);
    let nfs_opts = format!(
        "vers=4,tcp,port={},resvport,nolocks,{}",
        nfs_port,
        if read_only { "ro" } else { "rw" }
    );
    let mnt = Command::new("/sbin/mount_nfs")
        .args(["-o", &nfs_opts, "127.0.0.1:/mnt", mount_point])
        .output();

    match mnt {
        Ok(o) if o.status.success() => {
            thread::spawn(move || {
                let _ = child.wait();
            });
            let mut active = list_active_bridges();
            active.push(ActiveFreebsdBridge {
                id: id.clone(),
                device_node: device_node.to_string(),
                mount_point: mount_point.to_string(),
                pid,
                nfs_port,
                monitor_sock: monitor_sock.clone(),
                read_only,
                started_at: Utc::now().to_rfc3339(),
            });
            save_active_bridges(&active);
            log(
                "INFO",
                &format!(
                    "[FREEBSD-BRIDGE] Mounted {} via native FreeBSD kernel VM (pid={}, nfs=127.0.0.1:{}, ro={}) at {}",
                    device_node, pid, nfs_port, read_only, mount_point
                ),
            );
            json!({
                "success": true,
                "driver": "freebsd-bridge",
                "pid": pid,
                "nfs_port": nfs_port,
                "mount_point": mount_point,
                "message": format!("Mounted {} via Tier 2 Micro-FreeBSD Bridge (native FreeBSD kernel SU+J).", device_node)
            })
        }
        Ok(o) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&monitor_sock);
            json!({
                "success": false,
                "message": format!("macOS mount_nfs to Micro-FreeBSD Bridge failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            })
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&monitor_sock);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

pub fn stop_freebsd_bridge_for_mount(mount_point: &str) -> bool {
    let active = list_active_bridges();
    let mut remaining = Vec::new();
    let mut stopped_any = false;

    for b in active {
        if b.mount_point == mount_point {
            stopped_any = true;
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::net::UnixStream;
                if let Ok(mut sock) = UnixStream::connect(&b.monitor_sock) {
                    let _ = sock.write_all(b"system_powerdown\n");
                }
            }
            for _ in 0..25 {
                if !is_pid_alive(b.pid) {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
            if is_pid_alive(b.pid) {
                unsafe {
                    libc::kill(b.pid as i32, libc::SIGTERM);
                }
            }
            let _ = fs::remove_file(&b.monitor_sock);
            log(
                "INFO",
                &format!(
                    "[FREEBSD-BRIDGE] Stopped Micro-FreeBSD VM pid={} for {}",
                    b.pid, b.mount_point
                ),
            );
        } else {
            remaining.push(b);
        }
    }

    if stopped_any {
        save_active_bridges(&remaining);
    }
    stopped_any
}

pub fn analyze_fsck_dry_run(output: &str) -> FsckDryRunAnalysis {
    let mut root_dup = false;
    let mut cg_failures = Vec::new();
    let mut dup_count = 0usize;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("DUPS/BAD IN ROOT INODE")
            || trimmed.contains("CANNOT ALLOCATE ROOT INODE")
        {
            root_dup = true;
        }
        if trimmed.contains(" DUP I=") {
            dup_count += 1;
        }
        if let Some(rest) = trimmed.strip_prefix("CYLINDER GROUP ") {
            if rest.contains("INTEGRITY CHECK FAILED") {
                if let Some(num_str) = rest.split(':').next() {
                    if let Ok(cg_num) = num_str.trim().parse::<u32>() {
                        if !cg_failures.contains(&cg_num) {
                            cg_failures.push(cg_num);
                        }
                    }
                }
            }
        }
    }

    let clean = !root_dup
        && cg_failures.is_empty()
        && dup_count == 0
        && !output.contains("UNEXPECTED")
        && !output.contains("INCONSISTENCY")
        && !output.contains("UNKNOWN FILE TYPE")
        && !output.contains("BAD SUPER BLOCK")
        && !output.contains("CORRUPT CYLINDER GROUP");

    let safe_for_auto_yes = !root_dup;
    let recommendation = if clean {
        "UFS2 filesystem passed read-only `fsck_ufs -n -f` with zero inconsistencies.".to_string()
    } else if root_dup {
        "BLOCKED AUTO-REPAIR: `DUPS/BAD IN ROOT INODE` detected! Running blind `fsck_ufs -y` risks wiping inode 2 (root `/`). Perform a Read-Only backup (`/etc`, `/home`, `/var/db/pkg`) first, inspect via `fsdb -r`, clear the phantom duplicate (`clri <dup_ino>`), then run `fsck_ufs -y -f`.".to_string()
    } else {
        format!(
            "Safe for guided FreeBSD repair (`fsck_ufs -y -f`; {} CG check-hash failure(s), {} DUP block(s)). If `.sujournal` is missing afterwards, run `tunefs -j disable && tunefs -j enable`.",
            cg_failures.len(),
            dup_count
        )
    };

    FsckDryRunAnalysis {
        clean,
        root_inode_dup_detected: root_dup,
        safe_for_auto_yes,
        cg_integrity_failures: cg_failures,
        dup_count,
        recommendation,
    }
}
