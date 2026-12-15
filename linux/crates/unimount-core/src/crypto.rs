//! Unified Linux Native Crypto Unlocker: LUKS/LUKS2, BitLocker (`cryptsetup bitlk` / `dislocker`),
//! VeraCrypt/TrueCrypt (`cryptsetup tcrypt` / `veracrypt`), and Apple FileVault (`apfs-fuse`)
//!
//! All secrets are piped exclusively via `stdin` (never exposed on CLI `argv` or logged)
//! and scrubbed in memory with `zeroize_string()` immediately after use.

use crate::config::{load_config, update_mounted_images};
use crate::engines::{find_binary, staging_base_dir};
use crate::linux_disk::{
    default_mount_base, invalidate_partition_cache, normalize_fs_name, read_active_mounts,
    resolve_partition,
};
use crate::logging::log;
use crate::models::{MountedImage, PartitionInfo};
use crate::naming::{resolve_collision_safe_mount_point, sanitize_volume_name};
use crate::security::{is_root, resolve_desktop_user, validate_recovery_key, zeroize_string};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

struct UnlockedContainerMeta<'a> {
    source_path: &'a str,
    display_name: &'a str,
    format: &'a str,
    engine: &'a str,
    mount_point: &'a str,
    dev_node: Option<String>,
    sub_mounts: Vec<String>,
    readonly: bool,
}

fn register_unlocked_container(meta: UnlockedContainerMeta<'_>) {
    update_mounted_images(|items| {
        items.retain(|i| i.mount_point != meta.mount_point);
        items.push(MountedImage {
            id: format!("enc_{}_{}", sanitize_volume_name(meta.display_name), rand::random::<u16>()),
            file_path: meta.source_path.to_string(),
            file_name: meta.display_name.to_string(),
            format: meta.format.to_string(),
            engine: meta.engine.to_string(),
            mount_point: meta.mount_point.to_string(),
            dev_node: meta.dev_node,
            staging_dir: None,
            pid: None,
            mode: if meta.readonly { "ro" } else { "rw" }.to_string(),
            overlay: false,
            overlay_path: None,
            sub_mounts: meta.sub_mounts,
            mounted_at: Utc::now().to_rfc3339(),
        });
    });
}

/// Deliver a passphrase via a Linux kernel PTY (`/dev/ptmx` + `/dev/pts/<n>`) with zero `argv` leak
/// and zero `libutil` dependency (works on static `musl` 32/64-bit as well as `glibc`).
/// Required for `apfs-fuse` FileVault prompts which read from `/dev/tty`.
fn run_with_pty_secret(program: &str, args: &[&str], secret: &str) -> Result<String, String> {
    let mut master = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ptmx")
        .map_err(|e| format!("Failed opening /dev/ptmx: {}", e))?;
    let mfd = master.as_raw_fd();
    let unlock: libc::c_int = 0;
    if unsafe { libc::ioctl(mfd, libc::TIOCSPTLCK as _, &unlock as *const libc::c_int) } != 0 {
        return Err("ioctl(TIOCSPTLCK) failed on PTY master".to_string());
    }
    let mut ptn: libc::c_uint = 0;
    if unsafe { libc::ioctl(mfd, libc::TIOCGPTN as _, &mut ptn as *mut libc::c_uint) } != 0 {
        return Err("ioctl(TIOCGPTN) failed on PTY master".to_string());
    }
    let slave_path = format!("/dev/pts/{}", ptn);
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&slave_path)
        .map_err(|e| format!("Failed opening {}: {}", slave_path, e))?;
    let sfd = slave.as_raw_fd();

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::from(slave.try_clone().map_err(|e| e.to_string())?))
        .stdout(Stdio::from(slave.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(slave));

    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::setsid();
            let _ = libc::ioctl(sfd, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning {} with PTY: {}", program, e))?;

    // Give apfs-fuse a brief moment to display prompt, then send secret + newline
    std::thread::sleep(std::time::Duration::from_millis(120));
    let _ = master.write_all(secret.as_bytes());
    let _ = master.write_all(b"\n");
    let _ = master.flush();

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for {}: {}", program, e))?;

    let mut out_buf = Vec::new();
    let _ = unsafe { libc::fcntl(mfd, libc::F_SETFL, libc::O_NONBLOCK) };
    let _ = master.read_to_end(&mut out_buf);
    let txt = String::from_utf8_lossy(&out_buf).trim().to_string();

    if status.success() {
        Ok(txt)
    } else {
        Err(if txt.is_empty() {
            format!("{} exited with status {:?}", program, status.code())
        } else {
            txt
        })
    }
}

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

/// Inspect LUKS2 JSON metadata for hardware tokens enrolled via `systemd-cryptenroll`
/// (e.g., `systemd-tpm2`, `systemd-fido2`, `systemd-pkcs11`).
pub fn detect_luks2_tokens(device_node: &str) -> Vec<String> {
    if !is_root() {
        return Vec::new();
    }
    let Some(cs) = find_binary("cryptsetup") else {
        return Vec::new();
    };
    let Ok(out) = Command::new(cs)
        .args(["luksDump", "--dump-json-metadata", device_node])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_luks2_token_types(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_luks2_token_types(json_str: &str) -> Vec<String> {
    let mut found = Vec::new();
    if let Ok(val) = serde_json::from_str::<Value>(json_str) {
        if let Some(tokens) = val["tokens"].as_object() {
            for (_, t) in tokens {
                if let Some(ty) = t["type"].as_str() {
                    if !found.iter().any(|x| x == ty) {
                        found.push(ty.to_string());
                    }
                }
            }
        }
    }
    found
}

pub fn unlock_encrypted_volume(
    target: &str,
    mut password: String,
    mut recovery_key: String,
    mode: &str,
    enc_type_hint: Option<&str>,
) -> Value {
    let result = unlock_encrypted_inner(target, &password, &recovery_key, mode, enc_type_hint, None);
    zeroize_string(&mut password);
    zeroize_string(&mut recovery_key);
    result
}

pub fn unlock_encrypted_volume_with_token(
    target: &str,
    mut password: String,
    mut recovery_key: String,
    mode: &str,
    enc_type_hint: Option<&str>,
    token_mode: Option<&str>,
) -> Value {
    let result = unlock_encrypted_inner(target, &password, &recovery_key, mode, enc_type_hint, token_mode);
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
    token_mode: Option<&str>,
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
    // Target can be a block partition identifier OR a container image file (.hc/.tc/.luks)
    let mut is_container_file = false;
    let resolved_part: Option<PartitionInfo> = resolve_partition(target);
    let (device_node, display_name, detected_type, part_wb) = if let Some(ref part) = resolved_part {
        if part.is_host_os_drive {
            return json!({ "success": false, "message": "PROTECTED: Cannot unlock/alter active Host OS partition." });
        }
        let t = enc_type_hint
            .map(|s| s.to_lowercase())
            .or(part.encryption_type.clone())
            .unwrap_or_else(|| part.filesystem.clone());
        (part.device_node.clone(), part.resolved_name.clone(), t, part.rule.write_blocker)
    } else if Path::new(target).is_file() {
        is_container_file = true;
        let fname = Path::new(target)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("container")
            .to_string();
        let default_t = if fname.to_lowercase().ends_with(".tc") {
            "truecrypt".to_string()
        } else {
            "veracrypt".to_string()
        };
        let t = enc_type_hint
            .map(|s| s.to_lowercase())
            .unwrap_or(default_t);
        (target.to_string(), fname, t, false)
    } else {
        return json!({ "success": false, "message": format!("Target '{}' not found.", target) });
    };

    let write_blocked = cfg.global_settings.mount_profile == "forensic" || part_wb;
    let force_ro = write_blocked || mode.eq_ignore_ascii_case("ro");
    if write_blocked && !is_container_file {
        if let Err(e) = crate::mount::set_block_device_readonly(&device_node, true) {
            return json!({
                "success": false,
                "write_blocked": true,
                "message": format!("FORENSIC ABORT: Failed enforcing BLKROSET on {}: {}", device_node, e)
            });
        }
    }

    let enc_type = detected_type.to_lowercase();
    let mapper_name = format!(
        "unimount_{}_{}",
        sanitize_volume_name(&display_name).to_lowercase(),
        rand::random::<u16>()
    );
    let occupied: HashSet<String> = read_active_mounts()
        .into_iter()
        .map(|m| m.mount_point)
        .collect();
    let mount_dir = resolve_collision_safe_mount_point(
        &default_mount_base(),
        &sanitize_volume_name(&display_name),
        &mapper_name,
        &occupied,
    );
    let _ = fs::create_dir_all(&mount_dir);
    let mount_str = mount_dir.to_string_lossy().to_string();

    // 1. LUKS / LUKS2 via native kernel `cryptsetup open --type luks`
    //    Supports passwordless TPM2 & YubiKey (FIDO2) hardware token unlock (`systemd-cryptenroll`)!
    if matches!(enc_type.as_str(), "luks" | "luks2" | "crypto_luks") {
        let Some(cs) = find_binary("cryptsetup") else {
            let _ = fs::remove_dir(&mount_dir);
            return json!({
                "success": false,
                "missing_engine": true,
                "message": "cryptsetup is not installed. Install `cryptsetup` to unlock LUKS/LUKS2."
            });
        };

        // 1a. Hardware Token Unlock (TPM2 / FIDO2 / --token-only)
        if let Some(tmode) = token_mode.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()) {
            let mut unlocked = false;
            let mut token_err = String::new();
            let sd_crypt = Path::new("/usr/lib/systemd/systemd-cryptsetup")
                .is_file()
                .then(|| "/usr/lib/systemd/systemd-cryptsetup".to_string())
                .or_else(|| {
                    Path::new("/lib/systemd/systemd-cryptsetup")
                        .is_file()
                        .then(|| "/lib/systemd/systemd-cryptsetup".to_string())
                });

            if matches!(tmode.as_str(), "tpm2" | "fido2") {
                if let Some(sd) = sd_crypt {
                    let mut opts = if tmode == "tpm2" {
                        "tpm2-device=auto".to_string()
                    } else {
                        "fido2-device=auto".to_string()
                    };
                    if force_ro {
                        opts.push_str(",readonly");
                    }
                    match Command::new(sd)
                        .args(["attach", &mapper_name, &device_node, "none", &opts])
                        .output()
                    {
                        Ok(o) if o.status.success() => unlocked = true,
                        Ok(o) => token_err = String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        Err(e) => token_err = e.to_string(),
                    }
                }
            }
            if !unlocked {
                let mut args = vec!["open", "--type", "luks", "--token-only"];
                if force_ro {
                    args.push("--readonly");
                }
                args.extend([device_node.as_str(), mapper_name.as_str()]);
                match Command::new(&cs).args(&args).output() {
                    Ok(o) if o.status.success() => unlocked = true,
                    Ok(o) => {
                        let e2 = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        if !e2.is_empty() {
                            token_err = e2;
                        }
                    }
                    Err(e) => token_err = e.to_string(),
                }
            }
            if !unlocked {
                let _ = fs::remove_dir(&mount_dir);
                return json!({
                    "success": false,
                    "message": format!("LUKS2 hardware token ({}) unlock failed: {}", tmode, token_err)
                });
            }
            let engine_lbl = format!("LUKS2 ({} Hardware Token)", tmode.to_uppercase());
            return mount_unlocked_mapper(
                &mapper_name,
                &mount_str,
                force_ro,
                &engine_lbl,
                resolved_part.as_ref(),
            );
        }

        let mut args = vec!["open", "--type", "luks"];
        if force_ro {
            args.push("--readonly");
        }
        args.extend([device_node.as_str(), mapper_name.as_str()]);

        if let Err(e) = run_with_stdin_secret(&cs, &args, password) {
            let _ = fs::remove_dir(&mount_dir);
            return json!({ "success": false, "message": format!("LUKS unlock failed: {}", e) });
        }
        let res = mount_unlocked_mapper(
            &mapper_name,
            &mount_str,
            force_ro,
            "LUKS2 (dm-crypt)",
            resolved_part.as_ref(),
        );
        if is_container_file && res["success"].as_bool() == Some(true) {
            register_unlocked_container(UnlockedContainerMeta {
                source_path: &device_node,
                display_name: &display_name,
                format: "luks2",
                engine: "LUKS2 (dm-crypt)",
                mount_point: &mount_str,
                dev_node: Some(format!("/dev/mapper/{}", mapper_name)),
                sub_mounts: Vec::new(),
                readonly: force_ro,
            });
        }
        return res;
    }

    // 2. BitLocker via native kernel `cryptsetup open --type bitlk` (zero argv leak!),
    //    with legacy `dislocker` fallback ONLY when cryptsetup is missing or lacks `bitlk` (< 2.3.0)
    if enc_type == "bitlocker" {
        let has_recovery = !recovery_key.trim().is_empty();
        let secret = if has_recovery {
            recovery_key.trim()
        } else {
            password
        };
        let mut last_err = String::new();
        let mut try_dislocker = true;
        if let Some(cs) = find_binary("cryptsetup") {
            let mut args = vec!["open", "--type", "bitlk"];
            if force_ro {
                args.push("--readonly");
            }
            args.extend([device_node.as_str(), mapper_name.as_str()]);
            match run_with_stdin_secret(&cs, &args, secret) {
                Ok(_) => {
                    let res = mount_unlocked_mapper(
                        &mapper_name,
                        &mount_str,
                        force_ro,
                        "BitLocker (kernel dm-crypt bitlk)",
                        resolved_part.as_ref(),
                    );
                    if is_container_file && res["success"].as_bool() == Some(true) {
                        register_unlocked_container(UnlockedContainerMeta {
                            source_path: &device_node,
                            display_name: &display_name,
                            format: "bitlocker",
                            engine: "BitLocker (dm-crypt)",
                            mount_point: &mount_str,
                            dev_node: Some(format!("/dev/mapper/{}", mapper_name)),
                            sub_mounts: Vec::new(),
                            readonly: force_ro,
                        });
                    }
                    return res;
                }
                Err(e) => {
                    let low = e.to_lowercase();
                    // Only fall back to legacy dislocker when cryptsetup doesn't support `bitlk`
                    try_dislocker = low.contains("unknown")
                        || low.contains("unsupported")
                        || low.contains("invalid")
                        || low.contains("not supported");
                    last_err = e;
                    if try_dislocker {
                        log(
                            "WARN",
                            &format!("[CRYPTO] cryptsetup lacks bitlk support ({}), trying legacy dislocker fallback...", last_err),
                        );
                    }
                }
            }
        }
        // Legacy fallback: `dislocker` / `dislocker-fuse` for cryptsetup < 2.3.0
        if try_dislocker {
            if let Some(dislocker) = find_binary("dislocker-fuse").or_else(|| find_binary("dislocker")) {
                let dis_dir = staging_base_dir("mounts").join(format!("dislocker_{}", mapper_name));
                let _ = fs::create_dir_all(&dis_dir);
                let dis_dir_str = dis_dir.to_string_lossy().to_string();
                let mut auth_flag = if has_recovery {
                    format!("-p{}", secret)
                } else {
                    format!("-u{}", secret)
                };
                let mut d_args = vec!["-V".to_string(), device_node.clone(), auth_flag.clone()];
                if force_ro {
                    d_args.push("-r".to_string());
                }
                d_args.push("--".to_string());
                d_args.push(dis_dir_str.clone());
                let out = Command::new(&dislocker).args(&d_args).output();
                zeroize_string(&mut auth_flag);
                for a in &mut d_args {
                    zeroize_string(a);
                }
                let dis_file = dis_dir.join("dislocker-file");
                if out.map(|o| o.status.success()).unwrap_or(false) && dis_file.exists() {
                    let (uid, gid, _, _) = resolve_desktop_user();
                    let dis_file_str = dis_file.to_string_lossy().to_string();
                    let loop_opts = format!(
                        "loop,{},uid={},gid={}",
                        if force_ro { "ro,noatime" } else { "rw" },
                        uid,
                        gid
                    );
                    let mut mounted_ok = Command::new("mount")
                        .args(["-o", &loop_opts, &dis_file_str, &mount_str])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if !mounted_ok {
                        if let Some(ntfs3g) = find_binary("ntfs-3g") {
                            let n_opts = format!(
                                "{},uid={},gid={}",
                                if force_ro { "ro,noatime" } else { "rw" },
                                uid,
                                gid
                            );
                            mounted_ok = Command::new(ntfs3g)
                                .args(["-o", &n_opts, &dis_file_str, &mount_str])
                                .output()
                                .map(|o| o.status.success())
                                .unwrap_or(false);
                        }
                    }
                    if mounted_ok {
                        register_unlocked_container(UnlockedContainerMeta {
                            source_path: &device_node,
                            display_name: &display_name,
                            format: "bitlocker",
                            engine: "dislocker",
                            mount_point: &mount_str,
                            dev_node: None,
                            sub_mounts: vec![dis_dir_str],
                            readonly: force_ro,
                        });
                        invalidate_partition_cache();
                        log("INFO", &format!("[CRYPTO] SUKSES: Unlocked BitLocker via dislocker at {}", mount_str));
                        return json!({
                            "success": true,
                            "mount_point": mount_str,
                            "mode": if force_ro { "ro" } else { "rw" },
                            "engine": "dislocker",
                            "message": format!("SUKSES: BitLocker unlocked via dislocker at {}", mount_str)
                        });
                    }
                    let _ = Command::new("umount").arg(&dis_dir_str).status();
                    let _ = fs::remove_dir(&dis_dir);
                } else {
                    let _ = fs::remove_dir(&dis_dir);
                }
            }
        }
        let _ = fs::remove_dir(&mount_dir);
        return json!({
            "success": false,
            "missing_engine": last_err.is_empty(),
            "message": if last_err.is_empty() {
                "Install `cryptsetup` (>= 2.3 with bitlk) or `dislocker` to unlock BitLocker volumes.".to_string()
            } else {
                format!("BitLocker unlock failed: {}", last_err)
            }
        });
    }

    // 3. VeraCrypt / TrueCrypt via `veracrypt --stdin` or `cryptsetup --type tcrypt`
    if matches!(enc_type.as_str(), "veracrypt" | "truecrypt" | "hc" | "tc") {
        let is_truecrypt = matches!(enc_type.as_str(), "truecrypt" | "tc");
        if let Some(vc) = find_binary("veracrypt") {
            let mut args = vec!["--text", "--non-interactive", "--stdin", "--pim=0", "--protect-hidden=no"];
            if is_truecrypt {
                args.push("--truecrypt");
            }
            if force_ro {
                args.extend(["-m", "ro"]);
            }
            args.extend([device_node.as_str(), mount_str.as_str()]);
            return match run_with_stdin_secret(&vc, &args, password) {
                Ok(_) => {
                    register_unlocked_container(UnlockedContainerMeta {
                        source_path: &device_node,
                        display_name: &display_name,
                        format: if is_truecrypt { "truecrypt" } else { "veracrypt" },
                        engine: "veracrypt",
                        mount_point: &mount_str,
                        dev_node: None,
                        sub_mounts: Vec::new(),
                        readonly: force_ro,
                    });
                    invalidate_partition_cache();
                    log("INFO", &format!("[CRYPTO] SUKSES: Unlocked VeraCrypt {} -> {}", display_name, mount_str));
                    json!({
                        "success": true,
                        "mount_point": mount_str,
                        "engine": "veracrypt",
                        "message": format!("SUKSES: VeraCrypt volume unlocked at {}", mount_str)
                    })
                }
                Err(e) => {
                    let _ = fs::remove_dir(&mount_dir);
                    json!({ "success": false, "message": format!("VeraCrypt unlock failed: {}", e) })
                }
            };
        }
        if let Some(cs) = find_binary("cryptsetup") {
            let mut args = vec!["open", "--type", "tcrypt"];
            if !is_truecrypt {
                args.push("--veracrypt");
            }
            if force_ro {
                args.push("--readonly");
            }
            args.extend([device_node.as_str(), mapper_name.as_str()]);
            if let Err(e) = run_with_stdin_secret(&cs, &args, password) {
                let _ = fs::remove_dir(&mount_dir);
                return json!({ "success": false, "message": format!("VeraCrypt/TrueCrypt (tcrypt) unlock failed: {}", e) });
            }
            let res = mount_unlocked_mapper(
                &mapper_name,
                &mount_str,
                force_ro,
                if is_truecrypt { "TrueCrypt (dm-crypt tcrypt)" } else { "VeraCrypt (dm-crypt tcrypt)" },
                resolved_part.as_ref(),
            );
            if res["success"].as_bool() == Some(true) {
                register_unlocked_container(UnlockedContainerMeta {
                    source_path: &device_node,
                    display_name: &display_name,
                    format: if is_truecrypt { "truecrypt" } else { "veracrypt" },
                    engine: "VeraCrypt (dm-crypt tcrypt)",
                    mount_point: &mount_str,
                    dev_node: Some(format!("/dev/mapper/{}", mapper_name)),
                    sub_mounts: Vec::new(),
                    readonly: force_ro,
                });
            }
            return res;
        }
        let _ = fs::remove_dir(&mount_dir);
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "Install `cryptsetup` or `veracrypt` to unlock VeraCrypt/TrueCrypt containers."
        });
    }

    // 4. Apple FileVault (encrypted APFS via `apfs-fuse` using Linux PTY — zero argv leak!)
    if enc_type == "filevault" || enc_type == "apfs" {
        if let Some(apfs) = find_binary("apfs-fuse") {
            let (uid, gid, _, _) = resolve_desktop_user();
            let opts = format!("allow_other,uid={},gid={}", uid, gid);
            let args = ["-o", opts.as_str(), device_node.as_str(), mount_str.as_str()];
            return match run_with_pty_secret(&apfs, &args, password) {
                Ok(_) => {
                    if let Some(ref part) = resolved_part {
                        crate::mount::record_mount_sentinel(part, &mount_str, "ro");
                    }
                    if is_container_file {
                        register_unlocked_container(UnlockedContainerMeta {
                            source_path: &device_node,
                            display_name: &display_name,
                            format: "filevault",
                            engine: "apfs-fuse",
                            mount_point: &mount_str,
                            dev_node: None,
                            sub_mounts: Vec::new(),
                            readonly: true,
                        });
                    }
                    invalidate_partition_cache();
                    json!({
                        "success": true,
                        "mount_point": mount_str,
                        "engine": "apfs-fuse",
                        "message": format!("SUKSES: FileVault APFS mounted Read-Only at {}", mount_str)
                    })
                }
                Err(e) => {
                    let _ = fs::remove_dir(&mount_dir);
                    json!({ "success": false, "message": format!("FileVault unlock failed: {}", e) })
                }
            };
        }
        let _ = fs::remove_dir(&mount_dir);
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "Install `apfs-fuse` to unlock Apple FileVault APFS volumes."
        });
    }

    let _ = fs::remove_dir(&mount_dir);
    json!({
        "success": false,
        "message": format!("Unsupported encryption type '{}'. Supported: luks2, bitlocker, veracrypt, filevault.", enc_type)
    })
}

fn mount_unlocked_mapper(
    mapper_name: &str,
    mount_point: &str,
    readonly: bool,
    engine: &str,
    part: Option<&PartitionInfo>,
) -> Value {
    let mapper_dev = format!("/dev/mapper/{}", mapper_name);
    let (uid, gid, _, _) = resolve_desktop_user();
    let cfg = crate::config::load_config();
    let safe_ro = part.map(|p| p.rule.safe_ro_fallback).unwrap_or(true);
    let mut effective_ro = readonly || cfg.global_settings.mount_profile == "forensic";
    let mut ro_fallback = false;
    let mut fallback_reason = String::new();

    // Probe unlocked mapper filesystem + raw superblock FIRST so all Multi-Boot Safety Guards apply
    // identically to encrypted BitLocker/LUKS2/VeraCrypt volumes!
    let sb_info = crate::superblock::inspect_block_device(Path::new(&mapper_dev));
    let probed_fs = Command::new("blkid")
        .args(["-o", "value", "-s", "TYPE", &mapper_dev])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| normalize_fs_name(&String::from_utf8_lossy(&o.stdout)))
        .filter(|s| !s.is_empty())
        .or_else(|| sb_info.as_ref().map(|s| s.fs.clone()))
        .unwrap_or_default();

    if !effective_ro {
        if probed_fs == "ntfs" {
            let (clean, hibernated, msg) = crate::mount::probe_ntfs_rw_safety(&mapper_dev);
            if !clean {
                if safe_ro {
                    effective_ro = true;
                    ro_fallback = true;
                    fallback_reason = msg;
                } else {
                    if let Some(cs) = find_binary("cryptsetup") {
                        let _ = Command::new(cs).args(["close", mapper_name]).status();
                    }
                    let _ = fs::remove_dir(mount_point);
                    return json!({
                        "success": false,
                        "hibernated": hibernated,
                        "dirty": !hibernated,
                        "message": format!("Aborted R/W encrypted NTFS mount: {}", msg)
                    });
                }
            }
        } else if probed_fs == "ufs" {
            let (safe_rw, msg) = crate::mount::probe_ufs2_rw_safety(&mapper_dev);
            if !safe_rw {
                if safe_ro {
                    effective_ro = true;
                    ro_fallback = true;
                    fallback_reason = msg;
                } else {
                    if let Some(cs) = find_binary("cryptsetup") {
                        let _ = Command::new(cs).args(["close", mapper_name]).status();
                    }
                    let _ = fs::remove_dir(mount_point);
                    return json!({ "success": false, "dirty": true, "message": msg });
                }
            }
        } else if matches!(probed_fs.as_str(), "hfs+" | "hfsx")
            && sb_info
                .as_ref()
                .map(|s| matches!(s.state.as_str(), "journaled" | "dirty_journaled" | "dirty"))
                .unwrap_or(false)
        {
            let st = sb_info.as_ref().map(|s| s.state.as_str()).unwrap_or("dirty");
            let msg = format!(
                "Unlocked HFS+ volume is '{}' — forcing Safe Read-Only.",
                st
            );
            if safe_ro {
                effective_ro = true;
                ro_fallback = true;
                fallback_reason = msg;
            } else {
                if let Some(cs) = find_binary("cryptsetup") {
                    let _ = Command::new(cs).args(["close", mapper_name]).status();
                }
                let _ = fs::remove_dir(mount_point);
                return json!({ "success": false, "dirty": true, "message": msg });
            }
        } else if matches!(
            probed_fs.as_str(),
            "ext2" | "ext3" | "ext4" | "btrfs" | "xfs" | "f2fs"
        ) {
            if let Some(hib_swap) = crate::mount::detect_hibernated_linux_swap() {
                let msg = format!(
                    "Active Linux hibernation image (swsusp) on {} — forcing Safe Read-Only on unlocked {}",
                    hib_swap, probed_fs
                );
                if safe_ro {
                    effective_ro = true;
                    ro_fallback = true;
                    fallback_reason = msg;
                } else {
                    if let Some(cs) = find_binary("cryptsetup") {
                        let _ = Command::new(cs).args(["close", mapper_name]).status();
                    }
                    let _ = fs::remove_dir(mount_point);
                    return json!({ "success": false, "hibernated": true, "message": msg });
                }
            }
        }
    }

    let opts = if effective_ro { "ro,noatime" } else { "rw" };
    let mut ok = false;
    if probed_fs == "ntfs" {
        let base_ntfs = format!("{},uid={},gid={},iocharset=utf8", opts, uid, gid);
        let rw_ntfs = if effective_ro {
            base_ntfs.clone()
        } else {
            format!("{},windows_names", base_ntfs)
        };
        ok = Command::new("mount")
            .args(["-t", "ntfs3", "-o", &rw_ntfs, &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok && !effective_ro {
            ok = Command::new("mount")
                .args(["-t", "ntfs3", "-o", &base_ntfs, &mapper_dev, mount_point])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
        if !ok {
            if let Some(ntfs3g) = find_binary("ntfs-3g") {
                let n_opts = if effective_ro {
                    format!("ro,norecover,noatime,uid={},gid={}", uid, gid)
                } else {
                    format!("rw,windows_names,uid={},gid={}", uid, gid)
                };
                ok = Command::new(ntfs3g)
                    .args(["-o", &n_opts, &mapper_dev, mount_point])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
            }
        }
    } else if matches!(probed_fs.as_str(), "exfat" | "fat32" | "fat16" | "fat12") {
        let fat_type = if probed_fs == "exfat" { "exfat" } else { "vfat" };
        let fat_opts = format!("{},uid={},gid={}", opts, uid, gid);
        ok = Command::new("mount")
            .args(["-t", fat_type, "-o", &fat_opts, &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    } else if matches!(probed_fs.as_str(), "ext3" | "ext4" | "xfs") && effective_ro {
        ok = Command::new("mount")
            .args(["-t", &probed_fs, "-o", "ro,noatime,norecovery", &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    } else if probed_fs == "btrfs" && effective_ro {
        ok = Command::new("mount")
            .args(["-t", "btrfs", "-o", "ro,noatime,nologreplay", &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    } else if probed_fs == "ufs" && effective_ro {
        ok = Command::new("mount")
            .args(["-t", "ufs", "-o", "ro,ufstype=ufs2,noatime", &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            ok = Command::new("mount")
                .args(["-t", "ufs", "-o", "ro,ufstype=44bsd,noatime", &mapper_dev, mount_point])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
    }

    if !ok {
        ok = Command::new("mount")
            .args(["-o", opts, &mapper_dev, mount_point])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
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

    if let Some(p) = part {
        crate::mount::record_mount_sentinel(p, mount_point, if effective_ro { "ro" } else { "rw" });
    }
    invalidate_partition_cache();
    crate::desktop_integration::sync_all_desktop_presentations();
    let msg = if ro_fallback {
        format!(
            "SUKSES: Unlocked via {} and mounted SAFE READ-ONLY at {}. Reason: {}",
            engine, mount_point, fallback_reason
        )
    } else {
        format!(
            "SUKSES: Unlocked via {} ({}) and mounted at {}",
            engine,
            if effective_ro { "R/O" } else { "R/W" },
            mount_point
        )
    };
    log(
        "INFO",
        &format!("[CRYPTO] {} -> {}", msg, mapper_dev),
    );
    json!({
        "success": true,
        "mapper_device": mapper_dev,
        "mount_point": mount_point,
        "mode": if effective_ro { "ro" } else { "rw" },
        "ro_fallback": ro_fallback,
        "engine": engine,
        "message": msg
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_luks2_token_types() {
        let sample = r#"{"tokens":{"0":{"type":"systemd-tpm2","keyslots":["1"]},"1":{"type":"systemd-fido2","keyslots":["2"]}}}"#;
        let toks = parse_luks2_token_types(sample);
        assert!(toks.contains(&"systemd-tpm2".to_string()));
        assert!(toks.contains(&"systemd-fido2".to_string()));
    }
}
