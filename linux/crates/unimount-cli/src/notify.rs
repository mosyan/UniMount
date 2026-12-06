//! Interactive Desktop Hotplug Notifications (`notify-send --action` + `udevadm monitor`)
//!
//! Monitors Linux kernel block hotplug events in the desktop session and pops native
//! D-Bus notifications (GNOME, KDE Plasma, Hyprland/dunst/mako/swaync, Sway) with
//! direct 1-click action buttons: "Mount R/W", "Forensic R/O", or "Open Control Center".

use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use unimount_core::engines::find_binary;

const MAX_ACTIVE_NOTIFY_WORKERS: usize = 4;

fn notify_send_supports_actions(notify_send: &str) -> bool {
    Command::new(notify_send)
        .arg("--help")
        .output()
        .map(|o| {
            let txt = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            txt.contains("--action")
        })
        .unwrap_or(false)
}

pub fn run_hotplug_notifier<F>(call_api: F) -> Result<(), String>
where
    F: Fn(&str, Value) -> Value + Send + Sync + 'static,
{
    let Some(udevadm) = find_binary("udevadm") else {
        return Err("`udevadm` is required for hotplug block monitoring.".to_string());
    };
    let Some(notify_send) = find_binary("notify-send") else {
        return Err("`notify-send` (`libnotify`) is required for desktop notifications.".to_string());
    };

    let supports_actions = notify_send_supports_actions(&notify_send);
    let api = Arc::new(call_api);
    let active_workers = Arc::new(AtomicUsize::new(0));

    println!(
        "[UniMount Notify] Listening for Linux block hotplug events (actions={}, Ctrl+C to stop)...",
        supports_actions
    );
    let mut child = Command::new(udevadm)
        .args(["monitor", "--udev", "--subsystem-match=block"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed spawning udevadm monitor: {}", e))?;

    let Some(stdout) = child.stdout.take() else {
        return Err("Failed capturing udevadm stdout.".to_string());
    };

    let reader = BufReader::new(stdout);
    for line in reader.lines().map_while(Result::ok) {
        // Example: `UDEV  [1234.56] add      /devices/.../block/sdb/sdb1 (block)`
        if !line.contains(" add ") {
            continue;
        }
        let Some(dev_path_part) = line.split_whitespace().nth(3) else {
            continue;
        };
        let Some(kname) = dev_path_part.rsplit('/').next() else {
            continue;
        };
        if kname.starts_with("loop")
            || kname.starts_with("ram")
            || kname.starts_with("zram")
            || kname.starts_with("nbd")
            || kname.starts_with("dm-")
            || kname.starts_with("sr")
        {
            continue;
        }
        // Only trigger for actual block partitions (checks `/sys/class/block/<dev>/partition`,
        // avoiding false triggers on whole disks like `nvme0n1` or `mmcblk0`!).
        let part_marker = format!("/sys/class/block/{}/partition", kname);
        if !Path::new(&part_marker).exists() {
            continue;
        }

        if active_workers.fetch_add(1, Ordering::SeqCst) >= MAX_ACTIVE_NOTIFY_WORKERS {
            active_workers.fetch_sub(1, Ordering::SeqCst);
            continue;
        }

        let dev_id = kname.to_string();
        let ns_bin = notify_send.clone();
        let api_c = api.clone();
        let workers_c = active_workers.clone();

        std::thread::spawn(move || {
            struct WorkerGuard(Arc<AtomicUsize>);
            impl Drop for WorkerGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _wg = WorkerGuard(workers_c);

            // Wait briefly for kernel/udev blkid properties to settle
            std::thread::sleep(std::time::Duration::from_millis(650));

            // Skip if partition is already mounted, ignored, Host OS, or system partition
            let st = api_c("status", json!({}));
            if let Some(parts) = st["partitions"].as_array() {
                if let Some(p) = parts.iter().find(|p| p["bsd_name"].as_str() == Some(dev_id.as_str())) {
                    if p["mounted"].as_bool().unwrap_or(false)
                        || p["rule"]["ignored"].as_bool().unwrap_or(false)
                        || p["is_host_os_drive"].as_bool().unwrap_or(false)
                        || p["is_system_partition"].as_bool().unwrap_or(false)
                    {
                        return;
                    }
                }
            }

            let summary = format!("UniMount: New Volume Detected (/dev/{})", dev_id);
            let body = if supports_actions {
                "Choose how to mount this drive safely:"
            } else {
                "Run `unimount ls` or open UniMount Control Center to mount this volume."
            };

            let mut args = vec![
                "--app-name=UniMount",
                "--icon=com.mosyans.UniMount",
                "--expire-time=12000",
            ];
            if supports_actions {
                args.extend([
                    "--action=rw=Mount R/W",
                    "--action=ro=Forensic R/O",
                    "--action=cow=CoW Sandbox",
                ]);
            }
            args.extend(["--", &summary, body]);

            if let Ok(out) = Command::new(&ns_bin).args(&args).output() {
                if !supports_actions {
                    return;
                }
                let choice = String::from_utf8_lossy(&out.stdout).trim().to_string();
                match choice.as_str() {
                    "rw" => {
                        let res = api_c("mount", json!({ "id": dev_id, "mode": "rw" }));
                        let _ = Command::new(&ns_bin)
                            .args(["--app-name=UniMount", "--", "UniMount R/W", res["message"].as_str().unwrap_or("Done.")])
                            .status();
                    }
                    "ro" => {
                        let _ = api_c("toggle_write_blocker", json!({ "id": dev_id, "enabled": true }));
                        let res = api_c("mount", json!({ "id": dev_id, "mode": "ro" }));
                        let _ = Command::new(&ns_bin)
                            .args(["--app-name=UniMount", "--", "UniMount Forensic R/O (BLKROSET)", res["message"].as_str().unwrap_or("Done.")])
                            .status();
                    }
                    "cow" => {
                        let res = api_c("mount_cow_sandbox", json!({ "id": dev_id }));
                        let _ = Command::new(&ns_bin)
                            .args(["--app-name=UniMount", "--", "UniMount CoW Sandbox (RAM)", res["message"].as_str().unwrap_or("Done.")])
                            .status();
                    }
                    _ => {}
                }
            }
        });
    }
    Ok(())
}
