//! BSD Native Encrypted Volume Unlocker (GELI, OpenZFS, NetBSD CGD, OpenBSD softraid)

use crate::engines::find_trusted_binary;
use crate::logging::log;
use crate::security::{validate_device_node, zeroize_string};
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

pub fn unlock_encrypted_volume(
    device_or_dataset: &str,
    enc_type: &str,
    passphrase: &str,
    read_only: bool,
) -> Value {
    let mut pw = passphrase.to_string();
    let enc = enc_type.trim().to_ascii_lowercase();

    let res = match enc.as_str() {
        "geli" => {
            if let Err(e) = validate_device_node(device_or_dataset) {
                zeroize_string(&mut pw);
                return json!({ "success": false, "message": e });
            }
            let Some(geli) = find_trusted_binary("geli") else {
                zeroize_string(&mut pw);
                return json!({ "success": false, "missing_engine": true, "message": "geli binary not found (FreeBSD base)." });
            };
            let mut cmd = Command::new(geli);
            cmd.args(["attach", "-j", "-"]);
            if read_only {
                cmd.arg("-r");
            }
            cmd.arg(device_or_dataset)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(pw.as_bytes());
                    }
                    match child.wait_with_output() {
                        Ok(o) if o.status.success() => {
                            log("INFO", &format!("Unlocked FreeBSD GELI volume {}", device_or_dataset));
                            json!({
                                "success": true,
                                "encryption_type": "geli",
                                "unlocked_device": format!("{}.eli", device_or_dataset),
                                "message": format!("Unlocked GELI device {}.eli.", device_or_dataset)
                            })
                        }
                        Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                        Err(e) => json!({ "success": false, "message": e.to_string() }),
                    }
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "zfs" | "zfs_native" => {
            let Some(zfs) = find_trusted_binary("zfs") else {
                zeroize_string(&mut pw);
                return json!({ "success": false, "missing_engine": true, "message": "zfs binary not found." });
            };
            let mut cmd = Command::new(&zfs);
            cmd.args(["load-key", device_or_dataset.trim()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "{}", pw);
                    }
                    match child.wait_with_output() {
                        Ok(o) if o.status.success() => {
                            let _ = Command::new(&zfs).args(["mount", device_or_dataset.trim()]).output();
                            json!({
                                "success": true,
                                "encryption_type": "zfs_native",
                                "message": format!("Unlocked and mounted OpenZFS dataset '{}'.", device_or_dataset.trim())
                            })
                        }
                        Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                        Err(e) => json!({ "success": false, "message": e.to_string() }),
                    }
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "softraid" => {
            let Some(bioctl) = find_trusted_binary("bioctl") else {
                zeroize_string(&mut pw);
                return json!({ "success": false, "missing_engine": true, "message": "bioctl not found (OpenBSD base)." });
            };
            let mut cmd = Command::new(bioctl);
            cmd.args(["-c", "C", "-l", device_or_dataset, "softraid0"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "{}", pw);
                    }
                    match child.wait_with_output() {
                        Ok(o) if o.status.success() => json!({
                            "success": true,
                            "encryption_type": "softraid",
                            "message": format!("Unlocked OpenBSD softraid crypto volume {}.", device_or_dataset)
                        }),
                        Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                        Err(e) => json!({ "success": false, "message": e.to_string() }),
                    }
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        other => json!({
            "success": false,
            "message": format!("Encryption type '{}' requires Micro-VM bridge or unsupported on this BSD flavor.", other)
        }),
    };

    zeroize_string(&mut pw);
    res
}
