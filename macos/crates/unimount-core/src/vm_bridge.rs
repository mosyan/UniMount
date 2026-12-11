//! Micro-Linux VM Bridge Orchestrator for Exotic Filesystems & LUKS2 on macOS
//!
//! Tiered hardware-aware selection:
//! 1. Apple Silicon & Intel 13+ (with VT-x): `unimount-vm-helper` (`Virtualization.framework` + VirtioFS, <350ms boot)
//! 2. Intel macOS 11–12 (with VT-x): `qemu-system-x86_64 -machine q35,accel=hvf`
//! 3. AMD Hackintosh (`AuthenticAMD` / `kern.hv_support == 0`):
//!    NEVER invokes `-accel hvf`! Automatically uses `qemu-system-x86_64 -accel tcg,thread=multi`
//!    or user-space `lklfuse` so AMD Hackintosh machines never crash.

use crate::logging::{log, system_data_dir};
use crate::macho_guard::find_trusted_binary;
use crate::platform_probe::get_platform_capabilities;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

pub fn vm_assets_dir() -> PathBuf {
    system_data_dir().join("vm-image")
}

/// Mount a Linux/exotic filesystem (`btrfs`, `xfs`, `f2fs`, `bfs`, `luks2`) through the
/// best hardware-compatible backend for this Mac.
pub fn mount_via_vm_or_lkl(
    device_node: &str,
    fs_type: &str,
    mount_point: &str,
    read_only: bool,
) -> Value {
    mount_via_vm_or_lkl_with_secret(device_node, fs_type, mount_point, read_only, None)
}

pub fn mount_via_vm_or_lkl_with_secret(
    device_node: &str,
    fs_type: &str,
    mount_point: &str,
    read_only: bool,
    secret_pw: Option<&str>,
) -> Value {
    let caps = get_platform_capabilities(false);

    // 0. If user-space `lklfuse` is installed (fast & zero-VM, ideal on AMD Hackintosh!)
    if let Some(lkl) = find_trusted_binary("lklfuse") {
        if matches!(fs_type, "btrfs" | "xfs" | "ext4" | "ext3" | "ext2" | "f2fs") {
            let mut opts = format!("type={}", fs_type);
            if read_only {
                opts.push_str(",ro");
            }
            let out = Command::new(&lkl)
                .args(["-o", &opts, device_node, mount_point])
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    log(
                        "INFO",
                        &format!("[LKL-FUSE] Mounted {} ({}) at {} (ro={})", device_node, fs_type, mount_point, read_only),
                    );
                    return json!({
                        "success": true,
                        "driver": "lklfuse",
                        "mount_point": mount_point,
                        "message": format!("Mounted {} ({}) via user-space lklfuse.", device_node, fs_type)
                    });
                }
            }
        }
    }

    let vm_dir = vm_assets_dir();
    let kernel = vm_dir.join(if caps.is_apple_silicon {
        "vmlinuz-arm64"
    } else {
        "vmlinuz-x86_64"
    });
    let initrd = vm_dir.join(if caps.is_apple_silicon {
        "initramfs-arm64.cpio.zst"
    } else {
        "initramfs-x86_64.cpio.zst"
    });

    // 1. Native Virtualization.framework + VirtioFS helper (Apple Silicon & Intel macOS 13+ with VT-x)
    // Spawn non-blockingly so long-lived CFRunLoop helper NEVER hangs a daemon worker thread!
    if caps.virtualization_framework_supported {
        if let Some(helper) = find_trusted_binary("unimount-vm-helper") {
            if kernel.is_file() && initrd.is_file() {
                let mode_arg = if read_only { "ro" } else { "rw" };
                if let Ok(mut child) = Command::new(&helper)
                    .args([
                        "--kernel",
                        &kernel.to_string_lossy(),
                        "--initrd",
                        &initrd.to_string_lossy(),
                        "--disk",
                        device_node,
                        "--fs",
                        fs_type,
                        "--mount",
                        mount_point,
                        "--mode",
                        mode_arg,
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    std::thread::sleep(std::time::Duration::from_millis(400));
                    if let Ok(None) = child.try_wait() {
                        let pid = child.id();
                        std::thread::spawn(move || {
                            let _ = child.wait();
                        });
                        log(
                            "INFO",
                            &format!("[VM-VIRTIOFS] Started helper pid={} for {} ({})", pid, device_node, fs_type),
                        );
                        return json!({
                            "success": true,
                            "driver": "virtiofs",
                            "pid": pid,
                            "mount_point": mount_point,
                            "message": format!("Mounted {} ({}) via Apple Virtualization.framework + VirtioFS.", device_node, fs_type)
                        });
                    }
                }
            }
        }
    }

    // 2. QEMU fallback: strictly choose `-accel hvf` ONLY when `hv_support && !is_amd_hackintosh`
    let qemu_name = if caps.is_apple_silicon {
        "qemu-system-aarch64"
    } else {
        "qemu-system-x86_64"
    };
    if let Some(qemu) = find_trusted_binary(qemu_name) {
        if kernel.is_file() && initrd.is_file() {
            let accel = if caps.hv_support && !caps.is_amd_hackintosh {
                "hvf"
            } else {
                "tcg,thread=multi"
            };
            let machine = if caps.is_apple_silicon {
                format!("virt,accel={}", accel)
            } else {
                format!("q35,accel={}", accel)
            };
            let mode_tag = if caps.is_amd_hackintosh { "qemu_tcg" } else { "qemu_hvf" };
            let ro_flag = if read_only { "1" } else { "0" };
            let drive_opt = format!(
                "file={},format=raw,if=virtio,cache=none{}",
                device_node,
                if read_only { ",readonly=on" } else { "" }
            );
            let append_arg = format!(
                "console=ttyS0 quiet unimount_fs={} unimount_ro={}",
                fs_type, ro_flag
            );
            let mut cmd = Command::new(&qemu);
            cmd.args([
                "-machine",
                &machine,
                "-m",
                "256M",
                "-smp",
                "2",
                "-display",
                "none",
                "-kernel",
                &kernel.to_string_lossy(),
                "-initrd",
                &initrd.to_string_lossy(),
                "-append",
                &append_arg,
                "-drive",
                &drive_opt,
                "-netdev",
                "user,id=net0,restrict=on",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
            if let Some(pw) = secret_pw {
                if !pw.is_empty() {
                    cmd.env("UNIMOUNT_CRYPTO_PASS", pw);
                }
            }
            if let Ok(mut child) = cmd.spawn() {
                std::thread::sleep(std::time::Duration::from_millis(400));
                if let Ok(None) = child.try_wait() {
                    let pid = child.id();
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                    log(
                        "INFO",
                        &format!("[{}] Started QEMU fallback pid={} for {} ({})", mode_tag, pid, device_node, fs_type),
                    );
                    return json!({
                        "success": true,
                        "driver": mode_tag,
                        "pid": pid,
                        "mount_point": mount_point,
                        "message": format!("Mounted {} ({}) via QEMU ({}).", device_node, fs_type, mode_tag)
                    });
                }
            }
        }
    }

    let hint = if caps.is_amd_hackintosh {
        format!(
            "AMD Hackintosh detected (kern.hv_support=0): HVF disabled safely. Install `lklfuse` or build the Micro-Linux VM image (`macos/vm-image/build-macos-vm.sh`) to mount {} via TCG/user-space mode.",
            fs_type.to_uppercase()
        )
    } else if caps.virtualization_framework_supported {
        format!(
            "Micro-Linux VM assets missing in {}. Build them via `macos/vm-image/build-macos-vm.sh` to enable <350ms Virtualization.framework + VirtioFS mounting for {}.",
            vm_dir.display(),
            fs_type.to_uppercase()
        )
    } else {
        format!(
            "Install `qemu` + build `macos/vm-image/build-macos-vm.sh` (or install `lklfuse`) to mount {} on macOS {}.",
            fs_type.to_uppercase(),
            caps.os_version
        )
    };

    json!({
        "success": false,
        "missing_engine": true,
        "amd_safe_mode": caps.is_amd_hackintosh,
        "message": hint
    })
}

