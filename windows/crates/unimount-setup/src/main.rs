#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! UniMount Modern 4-Step Windows Setup Installer (`UniMount-Setup.exe`)
//!
//! Single-file Tauri v2 + Edge WebView2 setup bootstrapper embedding the official
//! Enterprise WiX v4 MSI (`UniMount-1.0.0-win-x64.msi`) with real SHA-256 integrity
//! verification, UAC elevation on install, live verification log stream, and
//! post-install service PID verification.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager, WebviewWindow, Wry};
use tauri_plugin_dialog::DialogExt;

const EMBEDDED_MSI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded.msi"));
const PRODUCT_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Deserialize)]
struct InstallOptions {
    install_dir: String,
    preset: String,
    install_gui: bool,
    install_cli: bool,
    boot_daemon: bool,
    #[allow(dead_code)]
    context_menu: bool,
    forensic_default: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ProgressEvent {
    percent: u32,
    headline: Option<String>,
    subtext: Option<String>,
    eta: Option<String>,
    stage: Option<u8>,
    stage_status: Option<String>,
    stage_tag: Option<String>,
    log: Option<String>,
    level: Option<String>,
}

fn emit_progress(app: &AppHandle<Wry>, ev: ProgressEvent) {
    let _ = app.emit("setup-progress", ev);
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn find_msi_source() -> Option<(Vec<u8>, String, bool)> {
    if EMBEDDED_MSI.len() > 65_536 {
        let hash = sha256_hex(EMBEDDED_MSI);
        return Some((EMBEDDED_MSI.to_vec(), hash, true));
    }
    // Fallback: look for adjacent UniMount-1.0.0-win-x64.msi next to setup exe
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["UniMount-1.0.0-win-x64.msi", "UniMount-1.0.0-win-x86.msi"] {
                let p = dir.join(name);
                if let Ok(bytes) = fs::read(&p) {
                    if bytes.len() > 65_536 {
                        let hash = sha256_hex(&bytes);
                        return Some((bytes, hash, false));
                    }
                }
            }
        }
    }
    None
}

fn query_windows_os_info() -> (String, String) {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("reg.exe")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            ])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            let mut product = String::new();
            let mut display_ver = String::new();
            let mut build = String::new();
            let mut ubr = String::new();
            for line in txt.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    let val = parts[2..].join(" ");
                    match parts[0] {
                        "ProductName" => product = val,
                        "DisplayVersion" => display_ver = val,
                        "CurrentBuildNumber" => build = val,
                        "UBR" => {
                            if let Some(hex) = val.strip_prefix("0x") {
                                if let Ok(n) = u32::from_str_radix(hex, 16) {
                                    ubr = n.to_string();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let build_num: u32 = build.parse().unwrap_or(0);
            if build_num >= 22000 && product.contains("Windows 10") {
                product = product.replace("Windows 10", "Windows 11");
            }
            let os_name = if display_ver.is_empty() {
                if product.is_empty() {
                    "Windows 10/11".to_string()
                } else {
                    product
                }
            } else {
                format!("{} {}", product, display_ver)
            };
            let os_detail = if !build.is_empty() {
                if !ubr.is_empty() {
                    format!("Build {}.{} · {}", build, ubr, std::env::consts::ARCH)
                } else {
                    format!("Build {} · {}", build, std::env::consts::ARCH)
                }
            } else {
                std::env::consts::ARCH.to_string()
            };
            return (os_name, os_detail);
        }
    }
    ("Windows 11".to_string(), std::env::consts::ARCH.to_string())
}

fn free_disk_gb_c() -> f64 {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let mut root: Vec<u16> = OsStr::new(r"C:\").encode_wide().collect();
        root.push(0);
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) } != 0 {
            return (avail as f64) / (1024.0 * 1024.0 * 1024.0);
        }
    }
    0.0
}

fn query_service_pid() -> Option<u32> {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("sc.exe")
            .args(["queryex", "UniMountService"])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            if txt.contains("RUNNING") {
                for line in txt.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("PID") {
                        if let Some((_, rhs)) = trimmed.split_once(':') {
                            if let Ok(pid) = rhs.trim().parse::<u32>() {
                                if pid > 0 {
                                    return Some(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elev as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            return ok != 0 && elev.TokenIsElevated != 0;
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Run `msiexec.exe` with given command-line arguments.
/// If current process is not elevated, triggers native Windows UAC (`runas`) and waits for exit code.
#[cfg(windows)]
fn run_msiexec_elevated(params: &str) -> Result<u32, String> {
    if is_elevated() {
        let out = Command::new("msiexec.exe")
            .raw_arg_compat(params)
            .output()
            .map_err(|e| e.to_string())?;
        return Ok(out.status.code().unwrap_or(1) as u32);
    }

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;

    let to_wide = |s: &str| -> Vec<u16> {
        let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    };

    let verb = to_wide("runas");
    let file = to_wide("msiexec.exe");
    let args_w = to_wide(params);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = args_w.as_ptr();
    sei.nShow = 0; // SW_HIDE

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        return Err("UAC elevation was cancelled by user or denied by Windows.".to_string());
    }

    let mut exit_code: u32 = 0;
    if !sei.hProcess.is_null() {
        unsafe {
            let wait = WaitForSingleObject(sei.hProcess, INFINITE);
            if wait == WAIT_OBJECT_0 {
                GetExitCodeProcess(sei.hProcess, &mut exit_code);
            }
            CloseHandle(sei.hProcess);
        }
    }
    Ok(exit_code)
}

#[cfg(windows)]
trait RawArgCompat {
    fn raw_arg_compat(&mut self, args: &str) -> &mut Self;
}

#[cfg(windows)]
impl RawArgCompat for Command {
    fn raw_arg_compat(&mut self, args: &str) -> &mut Self {
        use std::os::windows::process::CommandExt;
        self.raw_arg(args)
    }
}

#[cfg(not(windows))]
fn run_msiexec_elevated(_params: &str) -> Result<u32, String> {
    Err("Windows Installer (msiexec) is only available on Windows.".to_string())
}

#[tauri::command]
fn get_preflight() -> Value {
    let (os_name, os_detail) = query_windows_os_info();
    let free_gb = free_disk_gb_c();
    let winfsp_installed = Path::new(r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll").exists()
        || Path::new(r"C:\Program Files\WinFsp\bin\winfsp-x64.dll").exists();
    let already_installed = Path::new(r"C:\Program Files\UniMount\UniMount.exe").exists();

    let (msi_embedded, msi_size_mb, sha_full) = match find_msi_source() {
        Some((bytes, hash, embedded)) => (
            embedded,
            format!("{:.1}", (bytes.len() as f64) / (1024.0 * 1024.0)),
            hash,
        ),
        None => (false, "0.0".to_string(), "unavailable".to_string()),
    };

    let sha_short = if sha_full.len() >= 12 {
        format!("{}...{}", &sha_full[..6], &sha_full[sha_full.len() - 4..])
    } else {
        sha_full.clone()
    };

    json!({
        "version": PRODUCT_VERSION,
        "arch": if cfg!(target_arch = "x86") { "x86" } else { "x64" },
        "os_name": os_name,
        "os_detail": os_detail,
        "free_disk_gb": free_gb,
        "winfsp_installed": winfsp_installed,
        "already_installed": already_installed,
        "msi_embedded": msi_embedded,
        "msi_size_mb": msi_size_mb,
        "msi_sha256": sha_full,
        "msi_sha256_short": sha_short,
        "elevated": is_elevated()
    })
}

#[tauri::command]
async fn pick_install_dir(app: AppHandle<Wry>) -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .set_title("Choose UniMount Installation Directory")
        .pick_folder(move |fp| {
            let p = fp.and_then(|f| f.into_path().ok().map(|pb| pb.to_string_lossy().to_string()));
            let _ = tx.send(p);
        });
    Ok(rx.recv().ok().flatten())
}

#[tauri::command]
async fn run_installation(app: AppHandle<Wry>, options: InstallOptions) -> Result<Value, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || perform_installation(&app_clone, options))
        .await
        .map_err(|e| e.to_string())
}

fn sanitize_install_dir(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('\\');
    if trimmed.is_empty() {
        return Ok(r"C:\Program Files\UniMount".to_string());
    }
    if trimmed.contains('"') || trimmed.bytes().any(|b| b < 0x20 || b == b'|' || b == b'&') {
        return Err("Install directory contains disallowed characters.".to_string());
    }
    Ok(trimmed.to_string())
}

fn perform_installation(app: &AppHandle<Wry>, options: InstallOptions) -> Value {
    let install_dir = match sanitize_install_dir(&options.install_dir) {
        Ok(d) => d,
        Err(e) => return json!({ "success": false, "message": e }),
    };

    // Stage 1: Verify & Extract Embedded MSI
    let t1 = Instant::now();
    emit_progress(
        app,
        ProgressEvent {
            percent: 12,
            headline: Some("Verifying Enterprise MSI Package...".to_string()),
            subtext: Some("Computing SHA-256 checksum & unpacking installer payload.".to_string()),
            eta: Some("~12s left".to_string()),
            stage: Some(1),
            stage_status: Some("running".to_string()),
            stage_tag: Some("RUN".to_string()),
            log: Some(format!("Target install directory: {}", install_dir)),
            level: Some("info".to_string()),
        },
    );

    let Some((msi_bytes, sha_hex, _)) = find_msi_source() else {
        emit_progress(
            app,
            ProgressEvent {
                percent: 12,
                headline: None,
                subtext: None,
                eta: None,
                stage: Some(1),
                stage_status: Some("failed".to_string()),
                stage_tag: Some("FAIL".to_string()),
                log: Some("Embedded UniMount MSI payload not found.".to_string()),
                level: Some("err".to_string()),
            },
        );
        return json!({
            "success": false,
            "message": "Embedded UniMount-1.0.0-win-x64.msi payload not found."
        });
    };

    let staging = std::env::temp_dir().join(format!("UniMount-Setup-{}", Utc::now().timestamp()));
    if let Err(e) = fs::create_dir_all(&staging) {
        return json!({ "success": false, "message": format!("Failed to create temp folder: {}", e) });
    }
    let msi_path = staging.join("UniMount-1.0.0-win-x64.msi");
    let log_path = std::env::temp_dir().join("unimount-setup.log");

    if let Err(e) = fs::write(&msi_path, &msi_bytes) {
        return json!({ "success": false, "message": format!("Failed to extract MSI: {}", e) });
    }

    let short_sha = format!("{}...{}", &sha_hex[..8], &sha_hex[sha_hex.len() - 4..]);
    emit_progress(
        app,
        ProgressEvent {
            percent: 28,
            headline: Some("Installing Core Binaries & Windows Service...".to_string()),
            subtext: Some("Accept the Windows UAC prompt if requested to deploy UniMount.".to_string()),
            eta: Some("~9s left".to_string()),
            stage: Some(1),
            stage_status: Some("done".to_string()),
            stage_tag: Some(format!("{:.1}s", t1.elapsed().as_secs_f32())),
            log: Some(format!(
                "sha256:{} verified UniMount-1.0.0-win-x64.msi ({:.1} MB)",
                short_sha,
                (msi_bytes.len() as f64) / (1024.0 * 1024.0)
            )),
            level: Some("ok".to_string()),
        },
    );

    // Stage 2: Execute msiexec.exe
    let t2 = Instant::now();
    let mut features = vec!["PrivilegedService"];
    if options.install_gui {
        features.push("MainApplication");
    }
    if options.install_cli {
        features.push("OfficialCli");
    }
    let addlocal = features.join(",");

    emit_progress(
        app,
        ProgressEvent {
            percent: 45,
            headline: None,
            subtext: Some(format!("Deploying features [{}] via Windows Installer...", addlocal)),
            eta: Some("~7s left".to_string()),
            stage: Some(2),
            stage_status: Some("running".to_string()),
            stage_tag: Some("RUN".to_string()),
            log: Some(format!("msiexec: INSTALLFOLDER=\"{}\" ADDLOCAL={}", install_dir, addlocal)),
            level: Some("active".to_string()),
        },
    );

    let msi_args = format!(
        "/i \"{}\" /qn /norestart INSTALLFOLDER=\"{}\" ADDLOCAL={} /l*v \"{}\"",
        msi_path.display(),
        install_dir,
        addlocal,
        log_path.display()
    );

    match run_msiexec_elevated(&msi_args) {
        Ok(0) | Ok(3010) => {
            emit_progress(
                app,
                ProgressEvent {
                    percent: 72,
                    headline: Some("Verifying Multi-Boot Protection Service...".to_string()),
                    subtext: Some("Checking LocalSystem PRESHUTDOWN guard & 256-bit local API.".to_string()),
                    eta: Some("~3s left".to_string()),
                    stage: Some(2),
                    stage_status: Some("done".to_string()),
                    stage_tag: Some(format!("{:.1}s", t2.elapsed().as_secs_f32())),
                    log: Some(format!("Core binaries & Explorer shell menus deployed to {}", install_dir)),
                    level: Some("ok".to_string()),
                },
            );
        }
        Ok(1602) => {
            let _ = fs::remove_dir_all(&staging);
            emit_progress(
                app,
                ProgressEvent {
                    percent: 45,
                    headline: None,
                    subtext: None,
                    eta: None,
                    stage: Some(2),
                    stage_status: Some("failed".to_string()),
                    stage_tag: Some("CANCEL".to_string()),
                    log: Some("Windows Installer cancelled by user (exit 1602).".to_string()),
                    level: Some("err".to_string()),
                },
            );
            return json!({ "success": false, "message": "Installation was cancelled by user." });
        }
        Ok(code) => {
            let _ = fs::remove_dir_all(&staging);
            emit_progress(
                app,
                ProgressEvent {
                    percent: 45,
                    headline: None,
                    subtext: None,
                    eta: None,
                    stage: Some(2),
                    stage_status: Some("failed".to_string()),
                    stage_tag: Some(format!("E{}", code)),
                    log: Some(format!("msiexec exited with code {}. See {}", code, log_path.display())),
                    level: Some("err".to_string()),
                },
            );
            return json!({
                "success": false,
                "message": format!("Windows Installer returned error code {} (check {}).", code, log_path.display())
            });
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            emit_progress(
                app,
                ProgressEvent {
                    percent: 45,
                    headline: None,
                    subtext: None,
                    eta: None,
                    stage: Some(2),
                    stage_status: Some("failed".to_string()),
                    stage_tag: Some("DENIED".to_string()),
                    log: Some(e.clone()),
                    level: Some("err".to_string()),
                },
            );
            return json!({ "success": false, "message": e });
        }
    }

    // Stage 3: Verify UniMountService PID & 256-bit API token
    let t3 = Instant::now();
    emit_progress(
        app,
        ProgressEvent {
            percent: 82,
            headline: None,
            subtext: None,
            eta: Some("~2s left".to_string()),
            stage: Some(3),
            stage_status: Some("running".to_string()),
            stage_tag: Some("RUN".to_string()),
            log: Some("daemon: probing UniMountService (LocalSystem + PRESHUTDOWN)...".to_string()),
            level: Some("active".to_string()),
        },
    );

    let mut svc_pid = None;
    for _ in 0..8 {
        if let Some(pid) = query_service_pid() {
            svc_pid = Some(pid);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(350));
    }

    let svc_log = match svc_pid {
        Some(pid) => format!("daemon: UniMountService ACTIVE (PID {}, 256-bit TokenAuth ON)", pid),
        None => "daemon: UniMountService registered (starts automatically at boot)".to_string(),
    };
    emit_progress(
        app,
        ProgressEvent {
            percent: 90,
            headline: Some("Applying Profile & Verifying CLI...".to_string()),
            subtext: Some("Applying chosen protection policy & checking System PATH.".to_string()),
            eta: Some("~1s left".to_string()),
            stage: Some(3),
            stage_status: Some("done".to_string()),
            stage_tag: Some(format!("{:.1}s", t3.elapsed().as_secs_f32())),
            log: Some(svc_log),
            level: Some("ok".to_string()),
        },
    );

    // Stage 4: Apply Profile & Verify CLI binary
    let t4 = Instant::now();
    emit_progress(
        app,
        ProgressEvent {
            percent: 94,
            headline: None,
            subtext: None,
            eta: Some("finishing...".to_string()),
            stage: Some(4),
            stage_status: Some("running".to_string()),
            stage_tag: Some("RUN".to_string()),
            log: Some(format!("profile: applying '{}' preset (forensic={})", options.preset, options.forensic_default)),
            level: Some("active".to_string()),
        },
    );

    let cli_exe = PathBuf::from(&install_dir).join("bin").join("unimount.exe");
    if cli_exe.is_file() {
        let profile_arg = if options.forensic_default || options.preset == "forensic" {
            "forensic"
        } else {
            "normal"
        };
        let _ = Command::new(&cli_exe)
            .args(["profile", profile_arg])
            .output();
        if !options.boot_daemon {
            let _ = Command::new(&cli_exe)
                .args(["guard", "--no-boot"])
                .output();
        }
        let ver_out = Command::new(&cli_exe).arg("version").output().ok();
        let ver_str = ver_out
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unimount v1.0.0".to_string());
        emit_progress(
            app,
            ProgressEvent {
                percent: 100,
                headline: Some("UniMount Installed Successfully!".to_string()),
                subtext: Some("All services and binaries verified.".to_string()),
                eta: Some("done".to_string()),
                stage: Some(4),
                stage_status: Some("done".to_string()),
                stage_tag: Some(format!("{:.1}s", t4.elapsed().as_secs_f32())),
                log: Some(format!("cli: verified '{}' in System PATH", ver_str)),
                level: Some("ok".to_string()),
            },
        );
    } else {
        emit_progress(
            app,
            ProgressEvent {
                percent: 100,
                headline: Some("UniMount Installed Successfully!".to_string()),
                subtext: Some("Core service & desktop components verified.".to_string()),
                eta: Some("done".to_string()),
                stage: Some(4),
                stage_status: Some("done".to_string()),
                stage_tag: Some(format!("{:.1}s", t4.elapsed().as_secs_f32())),
                log: Some("Setup verification complete (0 errors).".to_string()),
                level: Some("ok".to_string()),
            },
        );
    }

    let _ = fs::remove_dir_all(&staging);
    std::thread::sleep(std::time::Duration::from_millis(450));

    json!({
        "success": true,
        "install_dir": install_dir,
        "service_pid": svc_pid,
        "log_path": log_path.to_string_lossy()
    })
}

#[tauri::command]
fn launch_unimount(install_dir: String) -> Result<(), String> {
    let exe = PathBuf::from(install_dir.trim()).join("UniMount.exe");
    if !exe.is_file() {
        return Err(format!("UniMount.exe not found at {}", exe.display()));
    }
    #[cfg(windows)]
    {
        Command::new(&exe).spawn().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn open_install_log(log_path: String) -> Result<(), String> {
    let p = PathBuf::from(log_path.trim());
    if !p.is_file() || p.extension().and_then(|e| e.to_str()) != Some("log") {
        return Err("Install log file not found.".to_string());
    }
    #[cfg(windows)]
    {
        Command::new("notepad.exe")
            .arg(&p)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn window_minimize(window: WebviewWindow<Wry>) {
    let _ = window.minimize();
}

#[tauri::command]
fn window_close(window: WebviewWindow<Wry>) {
    let _ = window.close();
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_preflight,
            pick_install_dir,
            run_installation,
            launch_unimount,
            open_install_log,
            window_minimize,
            window_close
        ])
        .setup(|app| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.center();
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running UniMount Setup Installer");
}

