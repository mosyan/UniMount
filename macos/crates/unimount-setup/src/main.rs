//! UniMount macOS 4-Step Interactive Setup Wizard (Tauri v2)
//!
//! Step 1: Hardware / Chip / macOS 11–27 / OCLP / AMD Hackintosh / Dual-Homebrew Audit
//! Step 2: Profile & Engine Preset (`workstation` | `forensic` | `developer`)
//! Step 3: Privileged LaunchDaemon + CLI + Completions + Quick Action Install Stream
//! Step 4: Full Disk Access Deep-Link (Big Sur vs Ventura–macOS 27 URL) & Daemon Verification

use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use tauri::{AppHandle, Emitter};
use tauri_plugin_opener::OpenerExt;
use unimount_core::engines::detect_engines;
use unimount_core::platform_probe::get_platform_capabilities;
use unimount_core::security::read_api_token;

#[tauri::command]
fn probe_macos_environment() -> Value {
    let caps = get_platform_capabilities(true);
    let engines = detect_engines();
    let daemon_running = read_api_token().is_some();
    let plist_exists = Path::new("/Library/LaunchDaemons/com.mosyans.unimountd.plist").is_file();
    json!({
        "capabilities": caps,
        "engines": engines,
        "daemon_running": daemon_running,
        "plist_installed": plist_exists
    })
}

#[tauri::command]
async fn run_macos_install(app: AppHandle, preset: String) -> Result<Value, String> {
    let preset_clean = match preset.as_str() {
        "forensic" => "forensic",
        "developer" => "developer",
        _ => "workstation",
    }
    .to_string();

    tauri::async_runtime::spawn_blocking(move || {
        let _ = app.emit("setup-progress", json!({ "pct": 15, "msg": "Preparing privileged macOS installer..." }));
        let profile = if preset_clean == "forensic" { "forensic" } else { "normal" };
        let _ = unimount_core::config::set_mount_profile(profile);

        let _ = app.emit("setup-progress", json!({ "pct": 45, "msg": "Requesting macOS Administrator authorization..." }));
        let script_candidates = [
            "/Applications/UniMount.app/Contents/Resources/scripts/install-macos-rust.sh",
            "/Library/Application Support/UniMount/scripts/install-macos-rust.sh",
        ];
        let installer = script_candidates
            .iter()
            .find(|p| Path::new(p).is_file())
            .copied();

        if let Some(script_path) = installer {
            let osa = format!(
                "do shell script \"/bin/sh '{}'\" with administrator privileges",
                script_path
            );
            let out = Command::new("/usr/bin/osascript")
                .args(["-e", &osa])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let _ = app.emit("setup-progress", json!({ "pct": 100, "msg": format!("Failed: {}", err) }));
                return Ok(json!({ "success": false, "message": err }));
            }
        } else {
            let _ = app.emit(
                "setup-progress",
                json!({ "pct": 80, "msg": "Running in portable/dev mode — profile configured without system script." }),
            );
        }

        let _ = app.emit("setup-progress", json!({ "pct": 100, "msg": "UniMount macOS Setup completed!" }));
        Ok(json!({
            "success": true,
            "preset": preset_clean,
            "message": "UniMount macOS setup completed successfully."
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_fda_settings(app: AppHandle) -> Result<(), String> {
    let caps = get_platform_capabilities(false);
    app.opener()
        .open_url(&caps.fda_settings_url, None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_daemon_health() -> Value {
    let token_present = read_api_token().is_some();
    json!({
        "daemon_ready": token_present,
        "plist_installed": Path::new("/Library/LaunchDaemons/com.mosyans.unimountd.plist").is_file()
    })
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            probe_macos_environment,
            run_macos_install,
            open_fda_settings,
            verify_daemon_health
        ])
        .run(tauri::generate_context!())
        .expect("error while running UniMount macOS Setup Wizard");
}
