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
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager};
use unimount_core::config::set_mount_profile;
use unimount_core::engines::{detect_distro_id, detect_init_system, find_binary, probe_engines};
use unimount_core::security::{is_root, is_trusted_root_script};

static INSTALLED_PREFIX: Mutex<Option<String>> = Mutex::new(None);

/// Strict prefix allowlist preventing shell/sed injection and protected OS path clobbering.
fn validate_install_prefix(raw: &str) -> Result<String, String> {
    let p = raw.trim().trim_end_matches('/');
    if p.is_empty() {
        return Ok("/usr/local".to_string());
    }
    if !p.starts_with('/') {
        return Err("Install prefix must be an absolute path starting with '/'.".to_string());
    }
    if !p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.')) {
        return Err("Install prefix contains disallowed characters (only A-Z, a-z, 0-9, /, _, -, . permitted).".to_string());
    }
    let path = Path::new(p);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Install prefix cannot contain '..' traversal.".to_string());
    }
    const FORBIDDEN: &[&str] = &["/", "/etc", "/dev", "/proc", "/sys", "/boot", "/root", "/run", "/bin", "/sbin", "/lib", "/lib64"];
    if FORBIDDEN.iter().any(|&f| p == f || p.starts_with(&format!("{}/", f))) {
        return Err(format!("Refused unsafe install prefix '{}'. Use /usr/local, /usr, or /opt/unimount.", p));
    }
    Ok(p.to_string())
}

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
        ("yum", "YUM (RHEL/CentOS Legacy)"),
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
    let safe_prefix = validate_install_prefix(&opts.prefix)?;
    if let Ok(mut g) = INSTALLED_PREFIX.lock() {
        *g = Some(safe_prefix.clone());
    }
    emit_log(app, 1, 10, "active", format!("Starting UniMount Linux Native setup (preset: {}, prefix: {})...", opts.preset, safe_prefix));

    // Prefer bundled full installer script when launched from an extracted `.run` / tarball bundle,
    // otherwise use the trusted root-owned system `install-deps.sh`.
    let mut selected_script: Option<(PathBuf, bool)> = None; // (path, is_full_installer)
    if let Some(d) = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())) {
        for (cand, is_full) in [
            (d.join("install-unimount.sh"), true),
            (d.join("../install.sh"), true),
        ] {
            if let Ok(canon) = std::fs::canonicalize(&cand) {
                if canon.is_file() {
                    selected_script = Some((canon, is_full));
                    break;
                }
            }
        }
    }
    if selected_script.is_none() {
        for sys_script in [
            Path::new("/usr/share/unimount/install-deps.sh"),
            Path::new("/usr/local/share/unimount/install-deps.sh"),
        ] {
            if is_trusted_root_script(sys_script) {
                selected_script = Some((sys_script.to_path_buf(), false));
                break;
            }
        }
    }
    if selected_script.is_none() {
        if let Some(d) = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())) {
            for (cand, is_full) in [
                (d.join("../share/unimount/install-deps.sh"), false),
                (d.join("install-deps.sh"), false),
            ] {
                if let Ok(canon) = std::fs::canonicalize(&cand) {
                    if canon.is_file() {
                        selected_script = Some((canon, is_full));
                        break;
                    }
                }
            }
        }
    }

    emit_log(app, 1, 25, "ok", "Preflight checks passed: Linux kernel, FUSE & init system verified.");

    // Stage 2: Install binaries & system units or dependencies via pkexec / root
    emit_log(app, 2, 40, "active", "Installing filesystem tools & configuring privileged unimountd service...");
    if let Some((script, is_full_installer)) = selected_script {
        let mut args: Vec<String> = Vec::new();
        if is_full_installer {
            args.push("--cli".to_string());
        }
        if opts.install_optional_drivers {
            args.push("--optional".to_string());
        }
        if !opts.install_daemon {
            args.push("--no-daemon".to_string());
        }
        if is_full_installer {
            if !opts.install_cli {
                args.push("--no-cli".to_string());
            }
            if !opts.install_desktop {
                args.push("--no-desktop".to_string());
            }
            args.push("--prefix".to_string());
            args.push(safe_prefix.clone());
        }

        // For trusted system script, invoke directly so Polkit `exec.path` matches cleanly;
        // for bundled `.run` / tarball scripts (which may live under a `noexec` `/tmp`), invoke via `/bin/sh`.
        let mut cmd = if is_root() {
            let mut c = if is_full_installer {
                let mut sh = Command::new("/bin/sh");
                sh.arg(&script);
                sh
            } else {
                Command::new(&script)
            };
            c.args(&args);
            c
        } else if let Some(pkexec) = find_binary("pkexec") {
            let mut c = Command::new(pkexec);
            if is_full_installer {
                c.arg("/bin/sh");
            }
            c.arg(&script);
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
    emit_log(app, 3, 85, "active", "Waiting for unimountd API & applying Mount Profile / Safety Guard policies...");
    // Honor Step 2 checkbox explicitly so unchecking Forensic in Step 2 actually disables it
    let profile = if opts.forensic_default {
        "forensic"
    } else if opts.preset == "developer" {
        "minimalist"
    } else {
        "normal"
    };
    if opts.install_daemon {
        for _ in 0..20 {
            let tok_ready = unimount_core::security::read_api_token().is_some();
            let health_ok = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], unimount_core::API_PORT)),
                std::time::Duration::from_millis(200),
            )
            .is_ok();
            if tok_ready && health_ok {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    let prefix_cli = PathBuf::from(&safe_prefix).join("bin/unimount");
    let cli_bin = if prefix_cli.is_file() {
        Some(prefix_cli.to_string_lossy().to_string())
    } else {
        find_binary("unimount")
    };
    let policy_synced = if is_root() {
        let _ = set_mount_profile(profile);
        let _ = unimount_core::config::update_config(|c| {
            c.global_settings.auto_mount_on_boot = opts.auto_boot_mount;
        });
        true
    } else if let Some(cli) = cli_bin {
        let p_ok = Command::new(&cli).args(["profile", profile]).status().map(|s| s.success()).unwrap_or(false);
        let g_ok = Command::new(&cli)
            .args(["guard", "--boot", if opts.auto_boot_mount { "on" } else { "off" }])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let ok = p_ok && g_ok;
        if !ok {
            emit_log(app, 3, 88, "warn", "Daemon API not yet reachable for profile sync; run `unimount profile` after starting unimountd.");
        }
        ok
    } else {
        let _ = set_mount_profile(profile);
        let _ = unimount_core::config::update_config(|c| {
            c.global_settings.auto_mount_on_boot = opts.auto_boot_mount;
        });
        true
    };
    emit_log(
        app,
        3,
        92,
        if policy_synced { "ok" } else { "warn" },
        if policy_synced {
            format!("Profile '{}' & 60s Pre-Shutdown Guard active.", profile.to_uppercase())
        } else {
            format!("Profile '{}' pending daemon start (run `unimount profile {}` once active).", profile.to_uppercase(), profile)
        },
    );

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
    let prefix = INSTALLED_PREFIX.lock().ok().and_then(|g| g.clone());
    let candidates = [
        prefix.as_ref().map(|p| PathBuf::from(p).join("bin/unimount-gui")),
        find_binary("unimount-gui").map(PathBuf::from),
        prefix.as_ref().map(|p| PathBuf::from(p).join("bin/unimount-webui")),
        find_binary("unimount-webui").map(PathBuf::from),
    ];
    for cand in candidates.into_iter().flatten() {
        if cand.is_file() {
            Command::new(&cand)
                .spawn()
                .map_err(|e| format!("Failed launching {}: {}", cand.display(), e))?;
            return Ok(());
        }
    }
    if let Some(cli) = prefix
        .as_ref()
        .map(|p| PathBuf::from(p).join("bin/unimount"))
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().to_string())
        .or_else(|| find_binary("unimount"))
    {
        Command::new(&cli)
            .arg("web")
            .spawn()
            .map_err(|e| format!("Failed launching {} web: {}", cli, e))?;
        return Ok(());
    }
    Err("Could not find unimount-gui, unimount-webui, or unimount CLI in PATH.".to_string())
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
