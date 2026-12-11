//! Unified Encrypted Volume Unlocker for macOS:
//! - BitLocker (`dislocker` / `dislocker-fuse` + `ntfs-3g`, password or 48-digit recovery key)
//! - LUKS / LUKS2 (Virtualization.framework VirtioFS / HVF / AMD TCG Micro-VM bridge)
//! - VeraCrypt / TrueCrypt (`.hc`/`.tc` via `veracrypt --stdin`)
//! - OpenZFS Native Encryption (`zfs load-key` via stdin)
//! - Seamless macOS Keychain + Touch ID secret retrieval & volatile `zeroize_string()` scrubbing.

use crate::darwin_disk::find_partition;
use crate::keychain::{retrieve_volume_secret, store_volume_secret};
use crate::logging::{log, system_data_dir};
use crate::macho_guard::find_trusted_binary;
use crate::naming::sanitize_volume_name;
use crate::security::{validate_recovery_key, zeroize_string};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[allow(clippy::too_many_arguments)]
pub fn unlock_encrypted_volume(
    target: &str,
    password: Option<&str>,
    recovery_key: Option<&str>,
    encryption_type: Option<&str>,
    mode: &str,
    use_keychain: bool,
    save_to_keychain: bool,
) -> Value {
    let mut secret_pw = password.unwrap_or("").to_string();
    let mut secret_rk = recovery_key.unwrap_or("").to_string();

    if !validate_recovery_key(&secret_rk) {
        zeroize_string(&mut secret_pw);
        zeroize_string(&mut secret_rk);
        return json!({
            "success": false,
            "message": "Invalid BitLocker 48-digit recovery key format."
        });
    }

    let part = find_partition(target);
    let (dev_node, key_id, detected_enc, vol_label) = if let Some(ref p) = part {
        (
            p.device_node.clone(),
            p.gpt_uuid.clone(),
            encryption_type
                .map(|s| s.to_lowercase())
                .or_else(|| p.encryption_type.clone())
                .unwrap_or_else(|| p.filesystem.clone()),
            sanitize_volume_name(&p.resolved_name),
        )
    } else {
        let p = Path::new(target.trim());
        if !p.exists() {
            zeroize_string(&mut secret_pw);
            zeroize_string(&mut secret_rk);
            return json!({ "success": false, "message": format!("Target '{}' not found.", target) });
        }
        let magic = crate::magic::detect_image_magic(p);
        let enc = encryption_type
            .map(|s| s.to_lowercase())
            .unwrap_or_else(|| magic.format);
        let name = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("CRYPTO");
        (
            target.trim().to_string(),
            target.trim().to_string(),
            enc,
            sanitize_volume_name(name),
        )
    };

    // Retrieve secret from macOS Keychain if requested and none supplied
    if use_keychain && secret_pw.is_empty() && secret_rk.is_empty() {
        match retrieve_volume_secret(&key_id) {
            Ok(stored) => {
                if validate_recovery_key(&stored) && stored.len() >= 48 {
                    secret_rk = stored;
                } else {
                    secret_pw = stored;
                }
            }
            Err(e) => {
                return json!({ "success": false, "message": e });
            }
        }
    }

    let cfg = crate::config::load_config();
    let ro = mode.eq_ignore_ascii_case("ro")
        || cfg.global_settings.mount_profile == "forensic"
        || part.as_ref().map(|p| p.rule.write_blocker).unwrap_or(false);

    let mp = format!("/Volumes/{}", vol_label);
    let result = match detected_enc.as_str() {
        "bitlocker" => {
            let Some(dislocker) =
                find_trusted_binary("dislocker").or_else(|| find_trusted_binary("dislocker-fuse"))
            else {
                zeroize_string(&mut secret_pw);
                zeroize_string(&mut secret_rk);
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": "dislocker not found. Install via `brew install dislocker`."
                });
            };
            let stage = system_data_dir().join("staging").join(format!("bl_{}", vol_label));
            let _ = fs::create_dir_all(&stage);
            let _ = fs::create_dir_all(&mp);

            let mut args = vec!["-V".to_string(), dev_node.clone()];
            if !secret_rk.is_empty() {
                args.push(format!("-p{}", secret_rk));
            } else {
                args.push(format!("-u{}", secret_pw));
            }
            if ro {
                args.push("-r".to_string());
            }
            args.push("--".to_string());
            args.push(stage.to_string_lossy().to_string());

            let dl_out = Command::new(&dislocker).args(&args).output();
            for a in &mut args {
                zeroize_string(a);
            }
            match dl_out {
                Ok(o) if o.status.success() => {
                    let dl_file = stage.join("dislocker-file");
                    if let Some(ntfs3g) = find_trusted_binary("ntfs-3g") {
                        let mut opts = format!("local,allow_other,volname={}", vol_label);
                        if ro {
                            opts.push_str(",ro");
                        }
                        match Command::new(&ntfs3g)
                            .args([dl_file.to_string_lossy().as_ref(), &mp, "-o", &opts])
                            .output()
                        {
                            Ok(mo) if mo.status.success() => json!({
                                "success": true,
                                "encryption_type": "bitlocker",
                                "mount_point": mp,
                                "mode": if ro { "ro" } else { "rw" },
                                "message": format!("BitLocker unlocked and mounted at {}.", mp)
                            }),
                            Ok(mo) => json!({
                                "success": false,
                                "message": format!("BitLocker decrypted, but ntfs-3g mount failed: {}", String::from_utf8_lossy(&mo.stderr).trim())
                            }),
                            Err(e) => json!({ "success": false, "message": e.to_string() }),
                        }
                    } else {
                        json!({
                            "success": true,
                            "encryption_type": "bitlocker",
                            "mount_point": stage.to_string_lossy(),
                            "message": format!("BitLocker unlocked to {} (install ntfs-3g to auto-mount inner NTFS).", dl_file.display())
                        })
                    }
                }
                Ok(o) => json!({
                    "success": false,
                    "message": format!("dislocker failed: {}", String::from_utf8_lossy(&o.stderr).trim())
                }),
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "veracrypt" | "hc" | "tc" => {
            let vc = find_trusted_binary("veracrypt").or_else(|| {
                let p = Path::new("/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt");
                p.is_file().then(|| p.to_path_buf())
            });
            let Some(vc_bin) = vc else {
                zeroize_string(&mut secret_pw);
                zeroize_string(&mut secret_rk);
                return json!({
                    "success": false,
                    "missing_engine": true,
                    "message": "VeraCrypt not found. Install via `brew install --cask veracrypt`."
                });
            };
            let _ = fs::create_dir_all(&mp);
            let mut cmd = Command::new(&vc_bin);
            cmd.args([
                "--text",
                "--non-interactive",
                "--stdin",
                "--pim=0",
                "--keyfiles=",
                "--protect-hidden=no",
                "--mount",
                &dev_node,
                &mp,
            ]);
            if ro {
                cmd.args(["-m", "ro"]);
            }
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "{}", secret_pw);
                    }
                    match child.wait_with_output() {
                        Ok(o) if o.status.success() => json!({
                            "success": true,
                            "encryption_type": "veracrypt",
                            "mount_point": mp,
                            "mode": if ro { "ro" } else { "rw" },
                            "message": format!("VeraCrypt volume unlocked and mounted at {}.", mp)
                        }),
                        Ok(o) => json!({
                            "success": false,
                            "message": format!("VeraCrypt failed: {}", String::from_utf8_lossy(&o.stderr).trim())
                        }),
                        Err(e) => json!({ "success": false, "message": e.to_string() }),
                    }
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "zfs" => {
            let Some(zfs) = find_trusted_binary("zfs") else {
                zeroize_string(&mut secret_pw);
                zeroize_string(&mut secret_rk);
                return json!({ "success": false, "missing_engine": true, "message": "OpenZFS `zfs` CLI not installed." });
            };
            let mut cmd = Command::new(&zfs);
            cmd.args(["load-key", target.trim()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "{}", secret_pw);
                    }
                    match child.wait_with_output() {
                        Ok(o) if o.status.success() => {
                            let _ = Command::new(&zfs).args(["mount", target.trim()]).output();
                            json!({
                                "success": true,
                                "encryption_type": "zfs_native",
                                "message": format!("OpenZFS encrypted dataset '{}' unlocked and mounted.", target.trim())
                            })
                        }
                        Ok(o) => json!({ "success": false, "message": String::from_utf8_lossy(&o.stderr).trim() }),
                        Err(e) => json!({ "success": false, "message": e.to_string() }),
                    }
                }
                Err(e) => json!({ "success": false, "message": e.to_string() }),
            }
        }
        "luks" | "luks2" => {
            crate::vm_bridge::mount_via_vm_or_lkl_with_secret(
                &dev_node,
                &detected_enc,
                &mp,
                ro,
                (!secret_pw.is_empty()).then_some(secret_pw.as_str()),
            )
        }
        other => json!({
            "success": false,
            "message": format!("Unsupported encryption type '{}'. Supported: bitlocker, luks, luks2, veracrypt, zfs.", other)
        }),
    };

    if result["success"] == true && save_to_keychain {
        let to_store = if !secret_rk.is_empty() { &secret_rk } else { &secret_pw };
        if !to_store.is_empty() {
            let _ = store_volume_secret(&key_id, to_store);
            log("INFO", &format!("[KEYCHAIN] Saved unlock key for {} in macOS Keychain.", key_id));
        }
    }

    zeroize_string(&mut secret_pw);
    zeroize_string(&mut secret_rk);
    result
}

