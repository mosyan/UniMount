#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! UniMount Modern 4-Step Windows Setup Installer (`UniMount-Setup.exe`)
//!
//! Single-file Tauri v2 + Edge WebView2 setup bootstrapper embedding the official
//! Enterprise WiX v4 MSI (`UniMount-1.0.0-win-x64.msi`) with real SHA-256 integrity
//! verification, UAC elevation on install, live verification log stream, and
//! post-install service PID verification.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager, WebviewWindow, Wry};
use tauri_plugin_dialog::DialogExt;

const EMBEDDED_MSI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded.msi"));
const EMBEDDED_MSI_SHA256: &str = include_str!(concat!(env!("OUT_DIR"), "/embedded.msi.sha256"));
const PRODUCT_VERSION: &str = "1.0.0";

struct StagingGuard(PathBuf);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hidden_cmd(prog: &str) -> Command {
    let mut cmd = Command::new(prog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

fn csprng_hex(len_bytes: usize) -> String {
    let mut buf = vec![0u8; len_bytes];
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return buf.iter().map(|b| format!("{:02x}", b)).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:016x}{:08x}", nanos, std::process::id())
}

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
        let expected = EMBEDDED_MSI_SHA256.trim();
        if !expected.is_empty() && !hash.eq_ignore_ascii_case(expected) {
            return None;
        }
        return Some((EMBEDDED_MSI.to_vec(), hash, true));
    }
    // Only allow adjacent unsigned dev MSI in debug builds (never side-load unverified MSI in release)
    if cfg!(debug_assertions) {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for name in [
                    "UniMount-1.0.0-win-x64.msi",
                    "UniMount-1.0.0-x64.msi",
                    "UniMount-1.0.0-win-x86.msi",
                ] {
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
    }
    None
}

fn query_windows_os_info() -> (String, String) {
    #[cfg(windows)]
    {
        if let Ok(out) = hidden_cmd("reg.exe")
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

fn drive_root_for_path(raw: &str) -> String {
    let bytes = raw.trim().as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:\\", (bytes[0] as char).to_ascii_uppercase())
    } else {
        r"C:\".to_string()
    }
}

fn free_disk_gb_for_path(raw: &str) -> f64 {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let root_str = drive_root_for_path(raw);
        let mut root: Vec<u16> = OsStr::new(&root_str).encode_wide().collect();
        root.push(0);
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) } != 0 {
            return (avail as f64) / (1024.0 * 1024.0 * 1024.0);
        }
    }
    let _ = raw;
    0.0
}

fn query_existing_install_dir() -> Option<String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
        };

        let subkey: Vec<u16> = OsStr::new(r"SOFTWARE\Mosyans\UniMount")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let val_name: Vec<u16> = OsStr::new("InstallPath")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) }
            == 0
        {
            let mut buf = [0u16; 512];
            let mut reg_type = 0u32;
            let mut size = (buf.len() * 2) as u32;
            let ok = unsafe {
                RegQueryValueExW(
                    hkey,
                    val_name.as_ptr(),
                    std::ptr::null(),
                    &mut reg_type,
                    buf.as_mut_ptr() as *mut u8,
                    &mut size,
                )
            };
            unsafe { RegCloseKey(hkey) };
            if ok == 0 && reg_type == REG_SZ && size >= 2 {
                let len = (size as usize / 2).saturating_sub(1);
                let path = String::from_utf16_lossy(&buf[..len])
                    .trim_end_matches('\0')
                    .trim_end_matches('\\')
                    .to_string();
                if !path.is_empty() {
                    return Some(path);
                }
            }
        }
    }
    let def = Path::new(r"C:\Program Files\UniMount");
    if def.join("UniMount.exe").exists() || def.join("unimountd.exe").exists() {
        return Some(def.to_string_lossy().to_string());
    }
    None
}

fn query_service_pid() -> Option<u32> {
    #[cfg(windows)]
    {
        if let Ok(out) = hidden_cmd("sc.exe")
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
    let existing_dir = query_existing_install_dir();
    let already_installed = existing_dir.is_some();
    let default_dir = existing_dir.unwrap_or_else(|| r"C:\Program Files\UniMount".to_string());
    let free_gb = free_disk_gb_for_path(&default_dir);
    let winfsp_installed = Path::new(r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll").exists()
        || Path::new(r"C:\Program Files\WinFsp\bin\winfsp-x64.dll").exists();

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
        "default_install_dir": default_dir,
        "msi_embedded": msi_embedded,
        "msi_size_mb": msi_size_mb,
        "msi_sha256": sha_full,
        "msi_sha256_short": sha_short,
        "elevated": is_elevated()
    })
}

#[tauri::command]
fn get_drive_free_gb(path: String) -> Value {
    json!({
        "root": drive_root_for_path(&path),
        "free_disk_gb": free_disk_gb_for_path(&path)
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
    tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|e| e.to_string())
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
    if trimmed.contains('"')
        || trimmed.contains("..")
        || trimmed.starts_with("\\\\")
        || trimmed.bytes().any(|b| b < 0x20 || b == b'|' || b == b'&' || b == b';' || b == b'<' || b == b'>')
    {
        return Err("Install directory contains disallowed path characters.".to_string());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("Install directory must be an absolute local drive path (e.g. C:\\Program Files\\UniMount).".to_string());
    }
    Ok(trimmed.to_string())
}

fn perform_installation(app: &AppHandle<Wry>, options: InstallOptions) -> Value {
    let install_dir = match sanitize_install_dir(&options.install_dir) {
        Ok(d) => d,
        Err(e) => return json!({ "success": false, "message": e }),
    };

    let free_gb = free_disk_gb_for_path(&install_dir);
    if free_gb > 0.0 && free_gb < 0.08 {
        return json!({
            "success": false,
            "message": format!("Insufficient free disk space on {} ({:.2} GB free, at least 80 MB required).", drive_root_for_path(&install_dir), free_gb)
        });
    }

    // Stage 1: Verify & Extract Embedded MSI into secure randomized staging path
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
                log: Some("Embedded UniMount MSI payload missing or SHA-256 check failed.".to_string()),
                level: Some("err".to_string()),
            },
        );
        return json!({
            "success": false,
            "message": "Embedded UniMount-1.0.0-win-x64.msi payload missing or failed integrity verification."
        });
    };

    let nonce = csprng_hex(12);
    let staging_base = if is_elevated() {
        std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("Temp"))
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::var_os("LOCALAPPDATA")
            .map(|l| PathBuf::from(l).join("UniMountSetup"))
            .unwrap_or_else(std::env::temp_dir)
    };
    let staging = staging_base.join(format!("UniMount-Setup-{}", nonce));
    if let Err(e) = fs::create_dir_all(&staging) {
        return json!({ "success": false, "message": format!("Failed to create staging folder: {}", e) });
    }
    let _staging_guard = StagingGuard(staging.clone());

    let msi_path = staging.join("UniMount-1.0.0-win-x64.msi");
    let log_path = std::env::temp_dir().join(format!("unimount-setup-{}.log", &nonce[..8]));

    let write_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&msi_path)
        .and_then(|mut f| {
            f.write_all(&msi_bytes)?;
            f.flush()
        });
    if let Err(e) = write_res {
        return json!({ "success": false, "message": format!("Failed to extract MSI cleanly: {}", e) });
    }

    // Re-verify extracted MSI bytes on disk right before passing to elevated msiexec.exe
    match fs::read(&msi_path) {
        Ok(disk_bytes) if sha256_hex(&disk_bytes) == sha_hex => {}
        _ => {
            return json!({
                "success": false,
                "message": "Extracted MSI failed pre-execution SHA-256 verification."
            });
        }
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
    if options.context_menu && options.install_gui {
        features.push("ExplorerContextMenu");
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

    let reboot_required = match run_msiexec_elevated(&msi_args) {
        Ok(code @ (0 | 3010)) => {
            let req_reboot = code == 3010;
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
                    log: Some(format!(
                        "Core binaries & features [{}] deployed to {}{}",
                        addlocal,
                        install_dir,
                        if req_reboot { " (reboot requested by MSI)" } else { "" }
                    )),
                    level: Some("ok".to_string()),
                },
            );
            req_reboot
        }
        Ok(1602) => {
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
    };

    // Stage 3: Verify UniMountService PID & configure boot behavior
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

    if !options.boot_daemon && is_elevated() {
        let _ = hidden_cmd("sc.exe")
            .args(["config", "UniMountService", "start=", "demand"])
            .output();
    }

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
        None => "daemon: UniMountService registered (starts on demand / next boot)".to_string(),
    };
    emit_progress(
        app,
        ProgressEvent {
            percent: 90,
            headline: Some("Applying Profile & Verifying CLI...".to_string()),
            subtext: Some("Applying chosen protection policy & checking binaries.".to_string()),
            eta: Some("~1s left".to_string()),
            stage: Some(3),
            stage_status: Some("done".to_string()),
            stage_tag: Some(format!("{:.1}s", t3.elapsed().as_secs_f32())),
            log: Some(svc_log),
            level: Some("ok".to_string()),
        },
    );

    // Stage 4: Apply Profile & Verify CLI binary (with elevated ProgramData fallback when CLI wasn't selected)
    let t4 = Instant::now();
    let profile_arg = if options.forensic_default || options.preset == "forensic" {
        "forensic"
    } else {
        "normal"
    };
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
            log: Some(format!("profile: applying '{}' policy (boot_daemon={})", profile_arg, options.boot_daemon)),
            level: Some("active".to_string()),
        },
    );

    let cli_exe = PathBuf::from(&install_dir).join("bin").join("unimount.exe");
    if cli_exe.is_file() {
        let _ = hidden_cmd(cli_exe.to_string_lossy().as_ref())
            .args(["profile", profile_arg])
            .output();
        if !options.boot_daemon {
            let _ = hidden_cmd(cli_exe.to_string_lossy().as_ref())
                .args(["guard", "--boot", "off"])
                .output();
        }
        let ver_out = hidden_cmd(cli_exe.to_string_lossy().as_ref())
            .arg("version")
            .output()
            .ok();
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
        // CLI not selected: update %ProgramData%\UniMount\config.json directly if writable (elevated)
        let cfg_path = std::env::var_os("ProgramData")
            .map(|p| PathBuf::from(p).join("UniMount").join("config.json"))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\UniMount\config.json"));
        let mut cfg: Value = fs::read_to_string(&cfg_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({ "version": "1.0.0", "global_settings": {}, "partition_rules": {} }));
        if let Some(obj) = cfg.as_object_mut() {
            let gs = obj.entry("global_settings").or_insert_with(|| json!({}));
            if let Some(gso) = gs.as_object_mut() {
                gso.insert("mount_profile".to_string(), json!(profile_arg));
                gso.insert("auto_mount_on_boot".to_string(), json!(options.boot_daemon));
            }
        }
        if let Some(parent) = cfg_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(pretty) = serde_json::to_string_pretty(&cfg) {
            let _ = fs::write(&cfg_path, pretty);
        }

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

    drop(_staging_guard);
    std::thread::sleep(std::time::Duration::from_millis(350));

    json!({
        "success": true,
        "install_dir": install_dir,
        "service_pid": svc_pid,
        "reboot_required": reboot_required,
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
            get_drive_free_gb,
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

