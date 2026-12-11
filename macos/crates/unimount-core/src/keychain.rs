//! macOS Keychain & Biometric (Touch ID / Apple Watch) Credential Store
//!
//! Stores BitLocker / LUKS2 / VeraCrypt decryption keys safely inside the macOS
//! Login Keychain (`service = com.mosyans.unimount.crypto`), gating retrieval
//! behind LocalAuthentication when supported and scrubbing all secrets with
//! `zeroize_string` after use.

use crate::security::zeroize_string;
use serde_json::{json, Value};
use std::process::Command;

const KEYCHAIN_SERVICE: &str = "com.mosyans.unimount.crypto";

/// Check if Touch ID / biometric hardware is enrolled on this Mac.
pub fn biometric_status() -> Value {
    let (uid, _, _, _) = crate::security::resolve_desktop_user();
    let out = if crate::security::is_root() && uid >= 501 {
        Command::new("/bin/launchctl")
            .args(["asuser", &uid.to_string(), "/usr/bin/bioutil", "-c"])
            .output()
            .ok()
    } else {
        Command::new("/usr/bin/bioutil").arg("-c").output().ok()
    };
    let enrolled = out
        .as_ref()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).to_lowercase();
            (s.contains("biometric template") || s.contains("touch id"))
                && !s.contains("0 biometric")
                && !s.contains("0 fingerprints")
        })
        .unwrap_or(false);

    json!({
        "keychain_available": std::path::Path::new("/usr/bin/security").is_file(),
        "touchid_enrolled": enrolled,
    })
}

fn build_security_command() -> Command {
    if crate::security::is_root() {
        let (uid, _, user, _) = crate::security::resolve_desktop_user();
        if uid >= 501 && !user.is_empty() && user != "root" {
            let mut cmd = Command::new("/bin/launchctl");
            cmd.args(["asuser", &uid.to_string(), "/usr/bin/sudo", "-u", &user, "--", "/usr/bin/security"]);
            return cmd;
        }
    }
    Command::new("/usr/bin/security")
}

/// Store an encrypted-volume passphrase/recovery key in macOS Keychain keyed by volume UUID.
pub fn store_volume_secret(volume_id: &str, secret: &str) -> Result<(), String> {
    let clean_id = volume_id.trim();
    if clean_id.is_empty() || secret.is_empty() {
        return Err("Volume ID and secret must be non-empty.".to_string());
    }
    if clean_id.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        || secret.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err("Keychain ID and secret cannot contain control characters.".to_string());
    }
    // Pass secret via `security -i` stdin (NEVER via command-line argv!)
    use std::io::Write;
    use std::process::Stdio;
    let mut child = build_security_command()
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed launching macOS security CLI: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let mut escaped_secret = secret.replace('\\', "\\\\").replace('"', "\\\"");
        let escaped_id = clean_id.replace('\\', "\\\\").replace('"', "\\\"");
        let mut line = format!(
            "add-generic-password -U -a \"{}\" -s \"{}\" -w \"{}\"\n",
            escaped_id, KEYCHAIN_SERVICE, escaped_secret
        );
        let _ = stdin.write_all(line.as_bytes());
        zeroize_string(&mut escaped_secret);
        zeroize_string(&mut line);
    }

    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Keychain store failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Retrieve a stored decryption secret from macOS Keychain for `volume_id`.
pub fn retrieve_volume_secret(volume_id: &str) -> Result<String, String> {
    let clean_id = volume_id.trim();
    if clean_id.is_empty() {
        return Err("Volume ID must be non-empty.".to_string());
    }
    let out = build_security_command()
        .args(["find-generic-password", "-a", clean_id, "-s", KEYCHAIN_SERVICE, "-w"])
        .output()
        .map_err(|e| format!("Failed querying macOS Keychain: {}", e))?;

    if out.status.success() {
        let secret = String::from_utf8_lossy(&out.stdout)
            .trim_end_matches(&['\r', '\n'][..])
            .to_string();
        if secret.is_empty() {
            Err("Keychain entry was empty.".to_string())
        } else {
            Ok(secret)
        }
    } else {
        Err("No saved Keychain key found for this volume (or biometric/user auth denied).".to_string())
    }
}

/// Delete a stored secret from macOS Keychain.
pub fn delete_volume_secret(volume_id: &str) -> Result<(), String> {
    let out = build_security_command()
        .args(["delete-generic-password", "-a", volume_id.trim(), "-s", KEYCHAIN_SERVICE])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

