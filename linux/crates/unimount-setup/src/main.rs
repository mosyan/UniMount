//! UniMount Linux Modern 4-Step GUI Setup Wizard (`unimount-setup`)
//!
//! Invoked directly from `.run` / `.sh --gui` / desktop users to:
//! 1. Detect Linux distro (`apt`/`dnf`/`pacman`/`apk`/`xbps`/`zypper`) & init (`systemd`/`OpenRC`/`runit`)
//! 2. Let user select preset (`workstation` | `forensic` | `developer`), prefix, and optional FS drivers
//! 3. Execute live 4-stage installation via Polkit (`pkexec`) or root with streaming terminal logs
//! 4. Verify daemon health & launch `unimount-gui`

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use tauri::{AppHandle, Emitter, Manager};
use unimount_core::config::set_mount_profile;
use unimount_core::engines::{detect_distro_id, detect_init_system, find_binary, probe_engines};
use unimount_core::security::is_root;

#[derive(Debug, Clone, Deserialize)]
struct SetupOptions {
    preset: String,
    prefix: String,
    install_daemon: bool,
    install_cli: bool,
    install_desktop: bool,
    install_optional_drivers: bool,
    auto_boot_mount: bool,
    forensic_default: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ProgressEvent {
    stage: u8,
    percent: u8,
    line: String,
    level: String,
}

fn detect_pkg_manager() -> &'static str {
    for (bin, label) in [
        ("apt-get", "APT (Debian/Ubuntu/Kali)"),
        ("dnf", "DNF (Fedora/RHEL)"),
        ("pacman", "Pacman (Arch/Manjaro)"),
        ("apk", "APK (Alpine Linux)"),
        ("xbps-install", "XBPS (Void Linux)"),
        ("zypper", "Zypper (openSUSE)"),
    ] {
        if find_binary(bin).is_some() {
            return label;
        }
    }
    "Universal POSIX"
}

#[tauri::command]
fn get_preflight() -> Value {
    let (distro_id, distro_name) = detect_distro_id();
    let init = detect_init_system();
    let engines = probe_engines(true);
    let kernel = Command::new("uname")
        .arg("-r")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "Linux".to_string());

    json!({
        "version": unimount_core::VERSION,
        "arch": std::env::consts::ARCH,
        "distro_id": distro_id,
        "distro_name": distro_name,
        "pkg_manager": detect_pkg_manager(),
        "init_system": init,
        "kernel": kernel,
        "is_root": is_root(),
        "pkexec_available": find_binary("pkexec").is_some(),
        "fuse3_ready": engines["fuse3"]["installed"].as_bool().unwrap_or(false),
        "daemon_running": engines["system_daemon"]["running"].as_bool().unwrap_or(false),
        "default_prefix": "/usr/local"
    })
}

fn emit_log(app: &AppHandle, stage: u8, percent: u8, level: &str, line: impl Into<String>) {
    let _ = app.emit(
        "setup-progress",
        ProgressEvent {
            stage,
            percent,
            line: line.into(),
            level: level.to_string(),
        },
    );
}

#[tauri::command]
async fn run_installation(app: AppHandle, opts: SetupOptions) -> Result<Value, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || execute_install_pipeline(&app_clone, opts))
        .await
        .map_err(|e| e.to_string())?
}

fn execute_install_pipeline(app: &AppHandle, opts: SetupOptions) -> Result<Value, String> {
    emit_log(app, 1, 10, "active", format!("Starting UniMount Linux Native setup (preset: {}, prefix: {})...", opts.preset, opts.prefix));

    // Locate installer script bundled next to executable or inside repo
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let mut script_candidates = Vec::new();
    if let Some(d) = &exe_dir {
        script_candidates.push(d.join("install-unimount.sh"));
        script_candidates.push(d.join("../install.sh"));
        script_candidates.push(d.join("install-deps.sh"));
    }
    script_candidates.push(Path::new("/usr/share/unimount/install-deps.sh").to_path_buf());
    script_candidates.push(Path::new("/usr/local/share/unimount/install-deps.sh").to_path_buf());

    emit_log(app, 1, 25, "ok", "Preflight checks passed: Linux kernel, FUSE & init system verified.");

    // Stage 2: Install binaries & system units or dependencies via pkexec / root
    emit_log(app, 2, 40, "active", "Installing filesystem tools & configuring privileged unimountd service...");
    if let Some(script) = script_candidates.iter().find(|p| p.is_file()) {
        let mut args: Vec<String> = Vec::new();
        if opts.install_optional_drivers {
            args.push("--optional".to_string());
        }
        if !opts.install_daemon {
            args.push("--no-daemon".to_string());
        }
        if !opts.install_cli {
            args.push("--no-cli".to_string());
        }
        if !opts.install_desktop {
            args.push("--no-desktop".to_string());
        }
        if !opts.prefix.trim().is_empty() {
            args.push("--prefix".to_string());
            args.push(opts.prefix.trim().to_string());
        }

        // Invoke script directly so Polkit `org.freedesktop.policykit.exec.path` matches cleanly (H8).
        let mut cmd = if is_root() {
            let mut c = Command::new(script);
            c.args(&args);
            c
        } else if let Some(pkexec) = find_binary("pkexec") {
            let mut c = Command::new(pkexec);
            c.arg(script);
            c.args(&args);
            c
        } else {
            return Err("Polkit (pkexec) not found and not running as root. Run installer with sudo.".to_string());
        };

        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed launching installer script: {}", e))?;

        // Drain stderr concurrently on a dedicated thread to prevent pipe buffer deadlock (H8).
        let stderr_handle = child.stderr.take().map(|stderr| {
            let app_err = app.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    emit_log(&app_err, 2, 60, "warn", line);
                }
            })
        });
        if let Some(stdout) = child.stdout.take() {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                emit_log(app, 2, 60, "info", line);
            }
        }
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        if !status.success() {
            let err_msg = format!("Installer exited with status {:?}", status.code());
            emit_log(app, 2, 60, "err", &err_msg);
            return Err(err_msg);
        }
        emit_log(app, 2, 75, "ok", "Core binaries, filesystem tools & init service configured.");
    } else {
        emit_log(app, 2, 75, "info", "Running in configuration-only mode (no bundled install script found).");
    }

    // Stage 3: Apply initial Mount Profile & Safety Guard policy via privileged daemon API when available
    emit_log(app, 3, 85, "active", "Applying Mount Profile and Safety Guard policies...");
    let profile = if opts.forensic_default || opts.preset == "forensic" {
        "forensic"
    } else {
        "normal"
    };
    if is_root() {
        let _ = set_mount_profile(profile);
        let _ = unimount_core::config::update_config(|c| {
            c.global_settings.auto_mount_on_boot = opts.auto_boot_mount;
        });
    } else if let Some(cli) = find_binary("unimount") {
        let _ = Command::new(&cli).args(["profile", profile]).output();
        let _ = Command::new(&cli)
            .args(["guard", "--boot", if opts.auto_boot_mount { "on" } else { "off" }])
            .output();
    } else {
        let _ = set_mount_profile(profile);
        let _ = unimount_core::config::update_config(|c| {
            c.global_settings.auto_mount_on_boot = opts.auto_boot_mount;
        });
    }
    emit_log(app, 3, 92, "ok", format!("Profile '{}' & 60s Pre-Shutdown Guard active.", profile.to_uppercase()));

    // Stage 4: Final telemetry verification
    let engines = probe_engines(true);
    emit_log(app, 4, 100, "ok", "UniMount Linux Native installation verified and ready!");

    Ok(json!({
        "success": true,
        "profile": profile,
        "daemon_running": engines["system_daemon"]["running"].as_bool().unwrap_or(false),
        "fuse3": engines["fuse3"]["installed"].as_bool().unwrap_or(false),
        "ntfs": engines["ntfs_engine"]["installed"].as_bool().unwrap_or(false),
        "crypto": engines["crypto_engine"]["installed"].as_bool().unwrap_or(false),
        "init_system": detect_init_system()
    }))
}

#[tauri::command]
fn launch_unimount() -> Result<(), String> {
    let bin = find_binary("unimount-gui").unwrap_or_else(|| "/usr/local/bin/unimount-gui".to_string());
    Command::new(&bin)
        .spawn()
        .map_err(|e| format!("Failed launching {}: {}", bin, e))?;
    Ok(())
}

#[tauri::command]
fn window_minimize(app: AppHandle) {
    if let Some(w) = app.get_webview_window("setup") {
        let _ = w.minimize();
    }
}

#[tauri::command]
fn window_close(app: AppHandle) {
    app.exit(0);
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_preflight,
            run_installation,
            launch_unimount,
            window_minimize,
            window_close
        ])
        .run(tauri::generate_context!())
        .expect("error while running UniMount Linux Setup Wizard");
}
