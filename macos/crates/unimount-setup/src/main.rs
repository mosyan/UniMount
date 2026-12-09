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

fn probe_http_health() -> bool {
    let url = format!("http://{}:{}/health", unimount_core::API_HOST, unimount_core::active_api_port());
    ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(1))
        .timeout_read(std::time::Duration::from_secs(2))
        .build()
        .get(&url)
        .call()
        .map(|r| r.status() == 200)
        .unwrap_or(false)
}

#[tauri::command]
fn probe_macos_environment() -> Value {
    let caps = get_platform_capabilities(true);
    let engines = detect_engines();
    let daemon_running = probe_http_health();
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
            // Wait up to 4 seconds for root daemon to start, then persist selected profile via daemon API
            let _ = app.emit("setup-progress", json!({ "pct": 80, "msg": "Applying selected mount profile via root daemon..." }));
            for _ in 0..16 {
                if probe_http_health() && read_api_token().is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            if let Some(tok) = read_api_token() {
                let api_url = format!("http://{}:{}/api", unimount_core::API_HOST, unimount_core::active_api_port());
                let _ = ureq::post(&api_url)
                    .set("Content-Type", "application/json")
                    .set("X-UniMount-Token", &tok)
                    .send_json(json!({ "action": "set_mount_profile", "profile": profile }));
            }
        } else {
            let _ = unimount_core::config::set_mount_profile(profile);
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
    let http_ok = probe_http_health();
    let token_present = read_api_token().is_some();
    json!({
        "daemon_ready": http_ok && token_present,
        "http_health": http_ok,
        "token_readable": token_present,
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
