//! Interactive Desktop Hotplug Notifications (`notify-send --action` + `udevadm monitor`)
//!
//! Monitors Linux kernel block hotplug events in the desktop session and pops native
//! D-Bus notifications (GNOME, KDE Plasma, Hyprland/dunst/mako/swaync, Sway) with
//! direct 1-click action buttons: "Mount R/W", "Forensic R/O", or "Open Control Center".

use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use unimount_core::engines::find_binary;

pub fn run_hotplug_notifier<F>(mut call_api: F) -> Result<(), String>
where
    F: FnMut(&str, Value) -> Value,
{
    let Some(udevadm) = find_binary("udevadm") else {
        return Err("`udevadm` is required for hotplug block monitoring.".to_string());
    };
    let Some(notify_send) = find_binary("notify-send") else {
        return Err("`notify-send` (`libnotify`) is required for desktop notifications.".to_string());
    };

    println!("[UniMount Notify] Listening for Linux block hotplug events (Ctrl+C to stop)...");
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
        {
            continue;
        }
        // Only trigger for partitions (ends with digit, e.g. sdb1, nvme1n1p1)
        if !kname.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }

        // Wait briefly for kernel/udev blkid properties to settle
        std::thread::sleep(std::time::Duration::from_millis(600));
        let dev_id = kname.to_string();
        let summary = format!("UniMount: New Volume Detected (/dev/{})", dev_id);
        let body = "Choose how to mount this drive safely:";

        if let Ok(out) = Command::new(&notify_send)
            .args([
                "--app-name=UniMount",
                "--icon=com.mosyans.UniMount",
                "--action=rw=Mount R/W",
                "--action=ro=Forensic R/O",
                "--action=wb=0-Bit Write-Block + R/O",
                "--expire-time=12000",
                &summary,
                body,
            ])
            .output()
        {
            let choice = String::from_utf8_lossy(&out.stdout).trim().to_string();
            match choice.as_str() {
                "rw" => {
                    let res = call_api("mount", json!({ "id": dev_id, "mode": "rw" }));
                    let _ = Command::new(&notify_send)
                        .args(["--app-name=UniMount", "UniMount R/W", res["message"].as_str().unwrap_or("Done.")])
                        .status();
                }
                "ro" => {
                    let res = call_api("mount", json!({ "id": dev_id, "mode": "ro" }));
                    let _ = Command::new(&notify_send)
                        .args(["--app-name=UniMount", "UniMount Forensic R/O", res["message"].as_str().unwrap_or("Done.")])
                        .status();
                }
                "wb" => {
                    let _ = call_api("toggle_write_blocker", json!({ "id": dev_id, "enabled": true }));
                    let res = call_api("mount", json!({ "id": dev_id, "mode": "ro" }));
                    let _ = Command::new(&notify_send)
                        .args(["--app-name=UniMount", "UniMount 0-Bit Write-Blocker", res["message"].as_str().unwrap_or("Done.")])
                        .status();
                }
                _ => {}
            }
        }
    }
    Ok(())
}
