//! Linux Desktop Keyring Integration (`org.freedesktop.secrets` via `secret-tool`)
//!
//! Linux equivalent of macOS `keychain.rs`: securely stores, looks up, and clears
//! encrypted volume passphrases (BitLocker, VeraCrypt, FileVault, LUKS2) in GNOME Keyring /
//! KWallet via `secret-tool` using `stdin` pipes only (zero `argv` exposure + volatile zeroization),
//! automatically resolving the active desktop user's `DBUS_SESSION_BUS_ADDRESS`.

use crate::engines::find_binary;
use crate::logging::log;
use crate::security::{is_root, resolve_desktop_user, zeroize_string};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn is_valid_key_uuid(uuid: &str) -> bool {
    let s = uuid.trim();
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
}

/// Resolve the active desktop user's D-Bus session bus address & runtime directory so a root
/// daemon can safely talk to the user's GNOME Keyring / KWallet / GVFS daemon.
pub fn resolve_desktop_dbus_env() -> Option<(u32, String, String, String, String)> {
    let (uid, _gid, user, home) = resolve_desktop_user();
    if uid < 1000 || user.is_empty() {
        return None;
    }
    let runtime_dir = format!("/run/user/{}", uid);
    let default_bus = format!("{}/bus", runtime_dir);
    let dbus_addr = if Path::new(&default_bus).exists() {
        format!("unix:path={}", default_bus)
    } else if let Ok(env_bus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        env_bus
    } else {
        return None;
    };
    Some((uid, user, home.to_string_lossy().to_string(), runtime_dir, dbus_addr))
}

fn build_user_command(bin: &str, args: &[&str]) -> Option<Command> {
    if is_root() {
        let (_uid, user, home, runtime_dir, dbus_addr) = resolve_desktop_dbus_env()?;
        let runuser = find_binary("runuser")?;
        let mut cmd = Command::new(runuser);
        cmd.args(["-u", &user, "--", bin])
            .args(args)
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("DBUS_SESSION_BUS_ADDRESS", &dbus_addr);
        Some(cmd)
    } else {
        let mut cmd = Command::new(bin);
        cmd.args(args);
        Some(cmd)
    }
}

/// Probe Secret Service (`secret-tool`) & desktop D-Bus session readiness.
pub fn keyring_status() -> Value {
    let bin = find_binary("secret-tool");
    let dbus_ok = !is_root() || resolve_desktop_dbus_env().is_some();
    json!({
        "available": bin.is_some() && dbus_ok,
        "secret_tool_installed": bin.is_some(),
        "binary": bin.unwrap_or_default(),
        "desktop_dbus_ready": dbus_ok,
        "backend": "org.freedesktop.secrets (GNOME Keyring / KWallet)"
    })
}

/// Store a volume passphrase in the active desktop user's Secret Service keyring via `stdin`.
pub fn keyring_store_secret(uuid: &str, label: &str, mut secret: String) -> Value {
    let res = keyring_store_inner(uuid, label, &secret);
    zeroize_string(&mut secret);
    res
}

fn keyring_store_inner(uuid: &str, label: &str, secret: &str) -> Value {
    let u = uuid.trim();
    if !is_valid_key_uuid(u) {
        return json!({ "success": false, "message": "Invalid volume UUID for keyring." });
    }
    if secret.is_empty() {
        return json!({ "success": false, "message": "Refused storing empty passphrase." });
    }
    let Some(tool) = find_binary("secret-tool") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`secret-tool` (libsecret-tools) is not installed."
        });
    };
    let clean_label = format!(
        "UniMount Volume ({})",
        if label.trim().is_empty() { u } else { label.trim() }
    );
    let Some(mut cmd) = build_user_command(
        &tool,
        &[
            "store",
            "--label",
            &clean_label,
            "service",
            "unimount",
            "uuid",
            u,
        ],
    ) else {
        return json!({ "success": false, "message": "Active desktop D-Bus session not found." });
    };

    let Ok(mut child) = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return json!({ "success": false, "message": "Failed spawning secret-tool." });
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(secret.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => {
            log("INFO", &format!("[KEYRING] Stored encrypted volume passphrase for UUID {}", u));
            json!({
                "success": true,
                "uuid": u,
                "message": format!("SUKSES: Stored passphrase for {} securely in Linux Desktop Keyring.", u)
            })
        }
        Ok(out) => json!({
            "success": false,
            "message": format!("secret-tool store failed: {}", String::from_utf8_lossy(&out.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Look up a saved passphrase from the user's Secret Service keyring (never logged).
pub fn keyring_lookup_secret(uuid: &str) -> Option<String> {
    let u = uuid.trim();
    if !is_valid_key_uuid(u) {
        return None;
    }
    let tool = find_binary("secret-tool")?;
    let mut cmd = build_user_command(&tool, &["lookup", "service", "unimount", "uuid", u])?;
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    if val.is_empty() { None } else { Some(val) }
}

/// Remove a saved passphrase from the user's Secret Service keyring.
pub fn keyring_clear_secret(uuid: &str) -> Value {
    let u = uuid.trim();
    if !is_valid_key_uuid(u) {
        return json!({ "success": false, "message": "Invalid volume UUID for keyring." });
    }
    let Some(tool) = find_binary("secret-tool") else {
        return json!({ "success": false, "missing_engine": true, "message": "`secret-tool` is not installed." });
    };
    let Some(mut cmd) = build_user_command(&tool, &["clear", "service", "unimount", "uuid", u]) else {
        return json!({ "success": false, "message": "Active desktop D-Bus session not found." });
    };
    match cmd.output() {
        Ok(out) if out.status.success() => {
            log("INFO", &format!("[KEYRING] Cleared saved passphrase for UUID {}", u));
            json!({ "success": true, "uuid": u, "message": format!("SUKSES: Removed saved passphrase for {} from Desktop Keyring.", u) })
        }
        Ok(out) => json!({ "success": false, "message": String::from_utf8_lossy(&out.stderr).trim() }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}
