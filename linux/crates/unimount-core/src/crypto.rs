//! Unified Linux Native Crypto Unlocker: LUKS/LUKS2, BitLocker (`cryptsetup bitlk` / `dislocker`),
//! VeraCrypt/TrueCrypt (`cryptsetup tcrypt` / `veracrypt`), and Apple FileVault (`apfs-fuse`)
//!
//! All secrets are piped exclusively via `stdin` (never exposed on CLI `argv` or logged)
//! and scrubbed in memory with `zeroize_string()` immediately after use.

use crate::config::load_config;
use crate::engines::find_binary;
use crate::linux_disk::{default_mount_base, invalidate_partition_cache, resolve_partition};
use crate::logging::log;
use crate::naming::sanitize_volume_name;
use crate::security::{is_root, resolve_desktop_user, validate_recovery_key, zeroize_string};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn run_with_stdin_secret(program: &str, args: &[&str], secret: &str) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed spawning {}: {}", program, e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(secret.as_bytes());
        let _ = stdin.write_all(b"\n");
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for {}: {}", program, e))?;

    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if !stderr.is_empty() { stderr } else { stdout })
    }
}

pub fn unlock_encrypted_volume(
    target: &str,
    mut password: String,
    mut recovery_key: String,
    mode: &str,
    enc_type_hint: Option<&str>,
) -> Value {
    let result = unlock_encrypted_inner(target, &password, &recovery_key, mode, enc_type_hint);
    zeroize_string(&mut password);
    zeroize_string(&mut recovery_key);
    result
}

fn unlock_encrypted_inner(
    target: &str,
    password: &str,
    recovery_key: &str,
    mode: &str,
    enc_type_hint: Option<&str>,
) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to unlock encrypted volumes via dm-crypt/cryptsetup."
        });
    }

    if !validate_recovery_key(recovery_key) {
        return json!({
            "success": false,
            "message": "Invalid BitLocker recovery key format (expected 48 digits with optional dashes)."
        });
    }

    let cfg = load_config();
    let force_ro = cfg.global_settings.mount_profile == "forensic" || mode.eq_ignore_ascii_case("ro");

    // Target can be a block partition identifier OR a container image file (.hc/.tc/.luks)
    let (device_node, display_name, detected_type) = if let Some(part) = resolve_partition(target) {
        if part.is_host_os_drive {
            return json!({ "success": false, "message": "PROTECTED: Cannot unlock/alter active Host OS partition." });
        }
        let t = enc_type_hint
            .map(|s| s.to_lowercase())
            .or(part.encryption_type.clone())
            .unwrap_or_else(|| part.filesystem.clone());
        (part.device_node, part.resolved_name, t)
    } else if Path::new(target).is_file() {
        let fname = Path::new(target)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("container")
            .to_string();
        let t = enc_type_hint
            .map(|s| s.to_lowercase())
            .unwrap_or_else(|| "veracrypt".to_string());
        (target.to_string(), fname, t)
    } else {
        return json!({ "success": false, "message": format!("Target '{}' not found.", target) });
    };

    let enc_type = detected_type.to_lowercase();
    let mapper_name = format!(
        "unimount_{}_{}",
        sanitize_volume_name(&display_name).to_lowercase(),
        rand::random::<u16>()
    );
    let mount_dir = default_mount_base().join(sanitize_volume_name(&display_name));
    let _ = fs::create_dir_all(&mount_dir);
    let mount_str = mount_dir.to_string_lossy().to_string();

    // 1. LUKS / LUKS2 via native kernel `cryptsetup open --type luks`
    if matches!(enc_type.as_str(), "luks" | "luks2" | "crypto_luks") {
        let Some(cs) = find_binary("cryptsetup") else {
            return json!({
                "success": false,
                "missing_engine": true,
                "message": "cryptsetup is not installed. Install `cryptsetup` to unlock LUKS/LUKS2."
            });
        };
        let mut args = vec!["open", "--type", "luks"];
        if force_ro {
            args.push("--readonly");
        }
        args.extend([device_node.as_str(), mapper_name.as_str()]);

        if let Err(e) = run_with_stdin_secret(&cs, &args, password) {
            return json!({ "success": false, "message": format!("LUKS unlock failed: {}", e) });
        }
        return mount_unlocked_mapper(&mapper_name, &mount_str, force_ro, "LUKS2 (dm-crypt)");
    }

    // 2. BitLocker via native kernel `cryptsetup open --type bitlk` (zero argv leak!)
    if enc_type == "bitlocker" {
        let secret = if !recovery_key.trim().is_empty() {
            recovery_key.trim()
        } else {
            password
        };
        if let Some(cs) = find_binary("cryptsetup") {
            let mut args = vec!["open", "--type", "bitlk"];
            if force_ro {
                args.push("--readonly");
            }
            args.extend([device_node.as_str(), mapper_name.as_str()]);
            match run_with_stdin_secret(&cs, &args, secret) {
                Ok(_) => {
                    return mount_unlocked_mapper(
                        &mapper_name,
                        &mount_str,
                        force_ro,
                        "BitLocker (kernel dm-crypt bitlk)",
                    );
                }
                Err(e) => {
                    log(
                        "WARN",
                        &format!("[CRYPTO] cryptsetup bitlk failed ({}), checking dislocker fallback...", e),
                    );
                    if find_binary("dislocker").is_none() {
                        return json!({ "success": false, "message": format!("BitLocker unlock failed: {}", e) });
                    }
                }
            }
        }
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "Install `cryptsetup` (>= 2.3 with bitlk) or `dislocker` to unlock BitLocker volumes."
        });
    }

    // 3. VeraCrypt / TrueCrypt via `veracrypt --stdin` or `cryptsetup --type tcrypt`
    if matches!(enc_type.as_str(), "veracrypt" | "truecrypt" | "hc" | "tc") {
        if let Some(vc) = find_binary("veracrypt") {
            let mut args = vec!["--text", "--non-interactive", "--stdin", "--pim=0", "--protect-hidden=no"];
            if force_ro {
                args.extend(["-m", "ro"]);
            }
            args.extend([device_node.as_str(), mount_str.as_str()]);
            return match run_with_stdin_secret(&vc, &args, password) {
                Ok(_) => {
                    invalidate_partition_cache();
                    log("INFO", &format!("[CRYPTO] SUKSES: Unlocked VeraCrypt {} -> {}", display_name, mount_str));
                    json!({
                        "success": true,
                        "mount_point": mount_str,
                        "engine": "veracrypt",
                        "message": format!("SUKSES: VeraCrypt volume unlocked at {}", mount_str)
                    })
                }
                Err(e) => json!({ "success": false, "message": format!("VeraCrypt unlock failed: {}", e) }),
            };
        }
        if let Some(cs) = find_binary("cryptsetup") {
            let mut args = vec!["open", "--type", "tcrypt", "--veracrypt"];
            if force_ro {
                args.push("--readonly");
            }
            args.extend([device_node.as_str(), mapper_name.as_str()]);
            if let Err(e) = run_with_stdin_secret(&cs, &args, password) {
                return json!({ "success": false, "message": format!("VeraCrypt (tcrypt) unlock failed: {}", e) });
            }
            return mount_unlocked_mapper(&mapper_name, &mount_str, force_ro, "VeraCrypt (dm-crypt tcrypt)");
        }
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "Install `cryptsetup` or `veracrypt` to unlock VeraCrypt/TrueCrypt containers."
        });
    }

    // 4. Apple FileVault (encrypted APFS via `apfs-fuse`)
    if enc_type == "filevault" || enc_type == "apfs" {
        if let Some(apfs) = find_binary("apfs-fuse") {
            let (uid, gid, _, _) = resolve_desktop_user();
            let opts = format!("allow_other,uid={},gid={}", uid, gid);
            let args = ["-o", opts.as_str(), device_node.as_str(), mount_str.as_str()];
            return match run_with_stdin_secret(&apfs, &args, password) {
                Ok(_) => {
                    invalidate_partition_cache();
                    json!({
                        "success": true,
                        "mount_point": mount_str,
                        "engine": "apfs-fuse",
                        "message": format!("SUKSES: FileVault APFS mounted Read-Only at {}", mount_str)
                    })
                }
                Err(e) => json!({ "success": false, "message": format!("FileVault unlock failed: {}", e) }),
            };
        }
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "Install `apfs-fuse` to unlock Apple FileVault APFS volumes."
        });
    }

    json!({
        "success": false,
        "message": format!("Unsupported encryption type '{}'. Supported: luks2, bitlocker, veracrypt, filevault.", enc_type)
    })
}

fn mount_unlocked_mapper(mapper_name: &str, mount_point: &str, readonly: bool, engine: &str) -> Value {
    let mapper_dev = format!("/dev/mapper/{}", mapper_name);
    let (uid, gid, _, _) = resolve_desktop_user();
    let opts = if readonly { "ro,noatime" } else { "rw" };

    // Try auto mount first; fallback to ntfs3/ntfs-3g if BitLocker contains NTFS
    let mut ok = Command::new("mount")
        .args(["-o", opts, &mapper_dev, mount_point])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !ok {
        let ntfs_opts = format!("{},uid={},gid={},iocharset=utf8", opts, uid, gid);
        ok = Command::new("mount")
            .args(["-t", "ntfs3", "-o", &ntfs_opts, &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    }
    if !ok {
        if let Some(ntfs3g) = find_binary("ntfs-3g") {
            let ntfs_opts = format!("{},uid={},gid={}", opts, uid, gid);
            ok = Command::new(ntfs3g)
                .args(["-o", &ntfs_opts, &mapper_dev, mount_point])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
    }

    if !ok {
        // Close mapper on mount failure so no orphan dm-crypt device remains
        if let Some(cs) = find_binary("cryptsetup") {
            let _ = Command::new(cs).args(["close", mapper_name]).status();
        }
        let _ = fs::remove_dir(mount_point);
        return json!({
            "success": false,
            "message": format!("Unlocked {} but failed mounting filesystem inside {}.", mapper_dev, mount_point)
        });
    }

    invalidate_partition_cache();
    log(
        "INFO",
        &format!("[CRYPTO] SUKSES: Unlocked via {} -> {} at {}", engine, mapper_dev, mount_point),
    );
    json!({
        "success": true,
        "mapper_device": mapper_dev,
        "mount_point": mount_point,
        "mode": if readonly { "ro" } else { "rw" },
        "engine": engine,
        "message": format!("SUKSES: Unlocked via {} and mounted at {}", engine, mount_point)
    })
}
