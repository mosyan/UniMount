//! UniMount macOS Native Tauri v2 Control Center (Strict Thin Client)
//!
//! - TCC Removable-Volume Bypass: GUI never reads `/dev/rdisk*` directly; all privileged I/O
//!   is delegated over `127.0.0.1:19845` (`X-UniMount-Token`) to root `unimountd`.
//! - OCLP & macOS 26/27 Adaptive Rendering: injects `data-gpu="legacy"` on non-Metal Macs,
//!   `data-macos-tier="liquid-glass"` on macOS 26+, and `data-touch-ui="true"` on macOS 27+.
//! - Identical 6-command Tauri IPC contract with `linux/` & `windows/` for shared `app/ui/`.

mod tray;

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Manager, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;
use unimount_core::dispatcher::handle_action;
use unimount_core::platform_probe::get_platform_capabilities;
use unimount_core::security::{is_safe_http_url, read_api_token};

static INITIAL_FILE_ARG: Mutex<Option<String>> = Mutex::new(None);
static TRAY_ACTIVE: AtomicBool = AtomicBool::new(false);
static HTTP_AGENT: OnceLock<ureq::Agent> = OnceLock::new();
static LONG_HTTP_AGENT: OnceLock<ureq::Agent> = OnceLock::new();

fn shared_http_agent() -> &'static ureq::Agent {
    HTTP_AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(15))
            .build()
    })
}

fn long_http_agent() -> &'static ureq::Agent {
    LONG_HTTP_AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(3600))
            .timeout_write(Duration::from_secs(15))
            .build()
    })
}

fn single_instance_sock_path() -> PathBuf {
    let (uid, _, _, _) = unimount_core::security::resolve_desktop_user();
    std::env::temp_dir().join(format!("unimount-macos-gui-{}.sock", uid))
}

fn try_focus_existing_instance(file_arg: Option<&str>) -> bool {
    let sock = single_instance_sock_path();
    if let Ok(mut stream) = UnixStream::connect(&sock) {
        let msg = match file_arg {
            Some(f) => format!("OPEN:{}\n", f),
            None => "FOCUS\n".to_string(),
        };
        let _ = stream.write_all(msg.as_bytes());
        return true;
    }
    false
}

fn spawn_single_instance_listener(app: AppHandle) {
    let sock = single_instance_sock_path();
    let _ = std::fs::remove_file(&sock);
    let Ok(listener) = UnixListener::bind(&sock) else {
        return;
    };
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut line = String::new();
            let mut reader = BufReader::new(stream);
            if reader.read_line(&mut line).is_ok() {
                let cmd = line.trim().to_string();
                let app_c = app.clone();
                let _ = app.run_on_main_thread(move || {
                    focus_main_window(&app_c);
                    if let Some(fp) = cmd.strip_prefix("OPEN:") {
                        if Path::new(fp).exists() {
                            if let Some(win) = app_c.get_webview_window("main") {
                                if let Ok(js_path) = serde_json::to_string(fp) {
                                    let _ = win.eval(format!(
                                        "if (typeof handleExternalImageArg === 'function') handleExternalImageArg({p}); else if (typeof switchTab === 'function') {{ switchTab('images'); const inp = document.getElementById('imagePathInput'); if (inp) inp.value = {p}; }}",
                                        p = js_path
                                    ));
                                }
                            }
                        }
                    }
                });
            }
        }
    });
}

fn validate_openable_dir(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    let p = Path::new(trimmed);
    if !p.is_absolute() || trimmed.starts_with('-') {
        return Err("Refused non-absolute directory path.".to_string());
    }
    let canon = std::fs::canonicalize(p).map_err(|_| format!("Directory does not exist: {}", trimmed))?;
    if !canon.is_dir() {
        return Err(format!("Path is not a directory: {}", canon.display()));
    }
    Ok(canon)
}

pub fn call_daemon_api(action: &str, mut payload: Value) -> Value {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_string(), json!(action));
    } else {
        payload = json!({ "action": action });
    }

    let is_long_op = matches!(
        action,
        "hash_device"
            | "convert_image"
            | "repair"
            | "install_system"
            | "compile_fuse2fs"
            | "install_openzfs"
            | "benchmark_partition"
            | "ddrescue_clone"
    );
    let agent = if is_long_op {
        long_http_agent()
    } else {
        shared_http_agent()
    };

    let url = format!("http://{}:{}/api", unimount_core::API_HOST, unimount_core::active_api_port());
    let mut req = agent.post(&url).set("Content-Type", "application/json");
    if let Some(tok) = read_api_token() {
        req = req.set("X-UniMount-Token", &tok);
    }

    match req.send_json(payload.clone()) {
        Ok(resp) => resp
            .into_json::<Value>()
            .unwrap_or_else(|e| json!({ "success": false, "message": format!("Invalid daemon JSON: {}", e) })),
        Err(ureq::Error::Status(code, resp)) => resp.into_json::<Value>().unwrap_or_else(|_| {
            json!({
                "success": false,
                "http_status": code,
                "message": format!("Daemon rejected request with HTTP {}", code)
            })
        }),
        Err(ureq::Error::Transport(t)) => {
            if matches!(
                t.kind(),
                ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns
            ) {
                handle_action(action, &payload)
            } else {
                json!({
                    "success": false,
                    "message": format!("Daemon transport error ({:?}): {}", t.kind(), t)
                })
            }
        }
    }
}

pub fn focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

pub fn open_volumes_in_finder() {
    let _ = Command::new("/usr/bin/open").arg("/Volumes").spawn();
}

#[tauri::command]
async fn api_call(app: AppHandle, action: String, payload: Value) -> Result<Value, String> {
    let act = action.clone();
    let res = tauri::async_runtime::spawn_blocking(move || call_daemon_api(&act, payload))
        .await
        .map_err(|e| e.to_string())?;

    if res["delegated_to_client"].as_bool() == Some(true) {
        if let Some(mp) = res["mount_point"].as_str() {
            if let Ok(safe_dir) = validate_openable_dir(mp) {
                let _ = Command::new("/usr/bin/open").arg(safe_dir).spawn();
            }
        }
    }

    if matches!(
        action.as_str(),
        "set_mount_profile"
            | "pin_recent_image"
            | "remove_recent_image"
            | "clear_recent_images"
            | "mount_image"
            | "mount_image_overlay"
            | "mount_image_ram_overlay"
            | "unmount_image"
    ) {
        tray::refresh_tray_menu(&app);
    }

    Ok(res)
}

#[tauri::command]
async fn pick_image_file(app: AppHandle) -> Result<Option<String>, String> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .add_filter(
                "Disk Images & Archives",
                &[
                    "iso", "img", "raw", "dd", "qcow2", "vmdk", "vdi", "vhd", "vhdx", "dmg",
                    "cdr", "sparseimage", "sparsebundle", "squashfs", "erofs", "appimage", "wim",
                    "esd", "zip", "tar", "gz", "xz", "zst", "bz2", "7z", "rar", "e01", "ex01",
                    "aff", "chd", "ova", "ipsw", "aar", "yaa", "hc", "tc", "bin",
                ],
            )
            .blocking_pick_file()
    })
    .await
    .map_err(|e| e.to_string())?;

    Ok(picked.and_then(|fp| fp.into_path().ok().map(|p| p.to_string_lossy().to_string())))
}

#[tauri::command]
async fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
    if !is_safe_http_url(&url) {
        return Err("Refused unsafe URL scheme (only http:// and https:// permitted).".to_string());
    }
    app.opener()
        .open_url(&url, None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_in_explorer(path: String) -> Result<(), String> {
    let safe_dir = validate_openable_dir(&path)?;
    Command::new("/usr/bin/open")
        .arg(safe_dir)
        .spawn()
        .map_err(|e| format!("Failed opening Finder: {}", e))?;
    Ok(())
}

#[tauri::command]
fn get_platform_info() -> Value {
    let caps = get_platform_capabilities(false);
    json!({
        "platform": "macos",
        "version": unimount_core::VERSION,
        "arch": std::env::consts::ARCH,
        "capabilities": caps
    })
}

#[tauri::command]
fn take_initial_file_arg() -> Option<String> {
    INITIAL_FILE_ARG.lock().ok().and_then(|mut g| g.take())
}

fn build_app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let app_about = MenuItem::with_id(app, "menu_about", "About UniMount", true, None::<&str>)?;
    let app_sep = PredefinedMenuItem::separator(app)?;
    let app_hide = MenuItem::with_id(app, "menu_hide", "Hide to Menu Bar", true, Some("Cmd+H"))?;
    let app_quit = MenuItem::with_id(app, "menu_quit", "Quit UniMount UI", true, Some("Cmd+Q"))?;
    let app_menu = Submenu::with_items(app, "UniMount", true, &[&app_about, &app_sep, &app_hide, &app_quit])?;

    let file_refresh = MenuItem::with_id(app, "menu_refresh", "Refresh Disks", true, Some("Cmd+R"))?;
    let file_mount_all = MenuItem::with_id(app, "menu_mount_all", "Mount All", true, Some("Cmd+M"))?;
    let file_unmount_all = MenuItem::with_id(app, "menu_unmount_all", "Safe Unmount All", true, Some("Cmd+U"))?;
    let file_open_vols = MenuItem::with_id(app, "menu_open_volumes", "Open /Volumes in Finder", true, Some("Cmd+O"))?;
    let file_close = MenuItem::with_id(app, "menu_close", "Close Window (Keep in Menu Bar)", true, Some("Cmd+W"))?;
    let sep = PredefinedMenuItem::separator(app)?;
    let file_menu = Submenu::with_items(
        app,
        "File",
        true,
        &[&file_refresh, &file_mount_all, &file_unmount_all, &file_open_vols, &sep, &file_close],
    )?;

    let tab1 = MenuItem::with_id(app, "tab_disks", "Disks & Partitions", true, Some("Cmd+1"))?;
    let tab2 = MenuItem::with_id(app, "tab_images", "Images & Archives", true, Some("Cmd+2"))?;
    let tab3 = MenuItem::with_id(app, "tab_rules", "Auto-Mount & Naming", true, Some("Cmd+3"))?;
    let tab4 = MenuItem::with_id(app, "tab_engines", "Engines & Drivers", true, Some("Cmd+4"))?;
    let tab5 = MenuItem::with_id(app, "tab_guard", "Safety Guard & Logs", true, Some("Cmd+5"))?;
    let view_menu = Submenu::with_items(app, "View", true, &[&tab1, &tab2, &tab3, &tab4, &tab5])?;

    let help_bundle = MenuItem::with_id(app, "menu_debug_bundle", "Export Debug Bundle (.zip)", true, None::<&str>)?;
    let help_menu = Submenu::with_items(app, "Help", true, &[&help_bundle])?;

    Menu::with_items(app, &[&app_menu, &file_menu, &view_menu, &help_menu])
}

pub fn run() {
    let initial_file = std::env::args()
        .nth(1)
        .filter(|arg| Path::new(arg).exists());

    if try_focus_existing_instance(initial_file.as_deref()) {
        return;
    }

    if let Some(arg) = initial_file {
        if let Ok(mut g) = INITIAL_FILE_ARG.lock() {
            *g = Some(arg);
        }
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            api_call,
            pick_image_file,
            open_external_url,
            open_in_explorer,
            get_platform_info,
            take_initial_file_arg
        ])
        .setup(|app| {
            spawn_single_instance_listener(app.handle().clone());
            if let Ok(menu) = build_app_menu(app.handle()) {
                let _ = app.set_menu(menu);
            }
            if tray::setup_tray(app).is_ok() {
                TRAY_ACTIVE.store(true, Ordering::SeqCst);
            }
            // Inject OCLP non-Metal GPU tier & macOS 26/27 Liquid Glass / Touch UI attributes
            let caps = get_platform_capabilities(false);
            if let Some(win) = app.get_webview_window("main") {
                let script = format!(
                    "document.documentElement.setAttribute('data-gpu', '{}');\
                     document.documentElement.setAttribute('data-hw-class', '{}');\
                     if ({}) document.documentElement.setAttribute('data-macos-tier', 'liquid-glass');\
                     if ({}) document.documentElement.setAttribute('data-touch-ui', 'true');",
                    caps.gpu_tier,
                    caps.hardware_class,
                    caps.liquid_glass_ui,
                    caps.touch_friendly_ui
                );
                let _ = win.eval(&script);
            }
            Ok(())
        })
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            let win = app.get_webview_window("main");
            match id {
                "menu_refresh" => {
                    if let Some(w) = win {
                        let _ = w.eval("if (typeof refreshStatus === 'function') refreshStatus(true);");
                    }
                }
                "menu_mount_all" => {
                    if let Some(w) = win {
                        let _ = w.eval("if (typeof triggerMountAll === 'function') triggerMountAll();");
                    }
                }
                "menu_unmount_all" => {
                    if let Some(w) = win {
                        let _ = w.eval("if (typeof triggerUnmountAll === 'function') triggerUnmountAll();");
                    }
                }
                "menu_open_volumes" => open_volumes_in_finder(),
                "menu_hide" | "menu_close" => {
                    if let Some(w) = win {
                        if TRAY_ACTIVE.load(Ordering::SeqCst) {
                            let _ = w.hide();
                        } else {
                            let _ = w.minimize();
                        }
                    }
                }
                "menu_quit" => app.exit(0),
                "menu_debug_bundle" => {
                    if let Some(w) = win {
                        let _ = w.eval("if (typeof exportDebugBundle === 'function') exportDebugBundle();");
                    }
                }
                "menu_about" => {
                    if let Some(w) = win {
                        let _ = w.eval("if (typeof openAboutModal === 'function') openAboutModal();");
                    }
                }
                t if t.starts_with("tab_") => {
                    let tab = &t[4..];
                    if let Some(w) = win {
                        let _ = w.eval(format!(
                            "if (typeof switchTab === 'function') switchTab('{}');",
                            tab
                        ));
                    }
                }
                _ => {}
            }
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if TRAY_ACTIVE.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while running UniMount macOS Control Center")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Opened { urls } = event {
                for url in urls {
                    if let Ok(path) = url.to_file_path() {
                        let p_str = path.to_string_lossy().to_string();
                        if let Ok(mut g) = INITIAL_FILE_ARG.lock() {
                            *g = Some(p_str.clone());
                        }
                        focus_main_window(app);
                        if let Some(win) = app.get_webview_window("main") {
                            let escaped = serde_json::to_string(&p_str).unwrap_or_default();
                            let _ = win.eval(format!(
                                "if (typeof handleExternalImageArg === 'function') handleExternalImageArg({});",
                                escaped
                            ));
                        }
                    }
                }
            }
        });
}
