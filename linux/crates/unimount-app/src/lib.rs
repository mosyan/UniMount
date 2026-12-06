//! UniMount Linux Native Tauri v2 Control Center
//!
//! Bridges the shared `app/ui/` frontend to the privileged `unimountd` daemon
//! (`127.0.0.1:19845` + `X-UniMount-Token`), native file picker, `xdg-open`,
//! Polkit (`pkexec`) interactive setup, native menu bar, and dynamic System Tray.

mod tray;

use serde_json::{json, Value};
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
use unimount_core::engines::find_binary;
use unimount_core::linux_disk::default_mount_base;
use unimount_core::security::{is_safe_http_url, read_api_token};

static INITIAL_FILE_ARG: Mutex<Option<String>> = Mutex::new(None);
static TRAY_ACTIVE: AtomicBool = AtomicBool::new(false);
static HTTP_AGENT: OnceLock<ureq::Agent> = OnceLock::new();

fn shared_http_agent() -> &'static ureq::Agent {
    HTTP_AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(60))
            .build()
    })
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

    let url = format!("http://{}:{}/api", unimount_core::API_HOST, unimount_core::API_PORT);
    let mut req = shared_http_agent()
        .post(&url)
        .set("Content-Type", "application/json");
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
        Err(ureq::Error::Transport(_)) => handle_action(action, &payload),
    }
}

pub fn focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

pub fn open_mount_root_dir() {
    let base = default_mount_base();
    let target = if base.is_dir() {
        base
    } else {
        Path::new("/mnt").to_path_buf()
    };
    if let Some(xdg) = find_binary("xdg-open") {
        let _ = Command::new(xdg).arg(target).spawn();
    }
}

#[tauri::command]
async fn api_call(app: AppHandle, action: String, payload: Value) -> Result<Value, String> {
    let act = action.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        // Run interactive Polkit setup in desktop session context so graphical auth prompt appears
        if act == "install_system" || act == "install_drivers" {
            return handle_action(&act, &payload);
        }
        call_daemon_api(&act, payload)
    })
    .await
    .map_err(|e| e.to_string())?;

    if res["delegated_to_client"].as_bool() == Some(true) {
        if let Some(mp) = res["mount_point"].as_str() {
            if let Ok(safe_dir) = validate_openable_dir(mp) {
                if let Some(xdg) = find_binary("xdg-open") {
                    let _ = Command::new(xdg).arg(safe_dir).spawn();
                }
            }
        }
    }

    if matches!(
        action.as_str(),
        "set_mount_profile" | "pin_recent_image" | "remove_recent_image" | "clear_recent_images" | "mount_image" | "mount_image_overlay"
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
                    "sparseimage", "squashfs", "erofs", "appimage", "wim", "esd", "zip", "tar",
                    "gz", "xz", "zst", "bz2", "7z", "rar", "e01", "ex01", "aff", "chd", "ova",
                    "ipsw", "hc", "tc", "bin",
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
    let Some(xdg) = find_binary("xdg-open") else {
        return Err("xdg-open is not installed.".to_string());
    };
    Command::new(xdg)
        .arg(safe_dir)
        .spawn()
        .map_err(|e| format!("Failed opening File Manager: {}", e))?;
    Ok(())
}

#[tauri::command]
fn get_platform_info() -> Value {
    json!({
        "platform": "linux",
        "version": unimount_core::VERSION,
        "arch": std::env::consts::ARCH
    })
}

#[tauri::command]
fn take_initial_file_arg() -> Option<String> {
    INITIAL_FILE_ARG.lock().ok().and_then(|mut g| g.take())
}

fn build_app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let file_refresh = MenuItem::with_id(app, "menu_refresh", "Refresh Disks", true, Some("CmdOrCtrl+R"))?;
    let file_mount_all = MenuItem::with_id(app, "menu_mount_all", "Mount All", true, Some("CmdOrCtrl+M"))?;
    let file_unmount_all = MenuItem::with_id(app, "menu_unmount_all", "Safe Unmount All", true, Some("CmdOrCtrl+U"))?;
    let file_open_mounts = MenuItem::with_id(app, "menu_open_mounts", "Open Mount Folder", true, Some("CmdOrCtrl+O"))?;
    let file_hide = MenuItem::with_id(app, "menu_hide", "Hide to Tray", true, Some("CmdOrCtrl+W"))?;
    let file_quit = MenuItem::with_id(app, "menu_quit", "Quit UI", true, Some("CmdOrCtrl+Q"))?;
    let sep = PredefinedMenuItem::separator(app)?;
    let file_menu = Submenu::with_items(
        app,
        "File",
        true,
        &[&file_refresh, &file_mount_all, &file_unmount_all, &file_open_mounts, &sep, &file_hide, &file_quit],
    )?;

    let tab1 = MenuItem::with_id(app, "tab_disks", "Disks & Partitions", true, Some("CmdOrCtrl+1"))?;
    let tab2 = MenuItem::with_id(app, "tab_images", "Images & Archives", true, Some("CmdOrCtrl+2"))?;
    let tab3 = MenuItem::with_id(app, "tab_rules", "Auto-Mount & Naming", true, Some("CmdOrCtrl+3"))?;
    let tab4 = MenuItem::with_id(app, "tab_engines", "Engines & Drivers", true, Some("CmdOrCtrl+4"))?;
    let tab5 = MenuItem::with_id(app, "tab_guard", "Safety Guard & Logs", true, Some("CmdOrCtrl+5"))?;
    let view_menu = Submenu::with_items(app, "View", true, &[&tab1, &tab2, &tab3, &tab4, &tab5])?;

    let help_bundle = MenuItem::with_id(app, "menu_debug_bundle", "Export Debug Bundle (.zip)", true, None::<&str>)?;
    let help_about = MenuItem::with_id(app, "menu_about", "About UniMount", true, None::<&str>)?;
    let help_menu = Submenu::with_items(app, "Help", true, &[&help_bundle, &help_about])?;

    Menu::with_items(app, &[&file_menu, &view_menu, &help_menu])
}

pub fn run() {
    if let Some(arg) = std::env::args().nth(1) {
        if Path::new(&arg).is_file() {
            if let Ok(mut g) = INITIAL_FILE_ARG.lock() {
                *g = Some(arg);
            }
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
            if let Ok(menu) = build_app_menu(app.handle()) {
                let _ = app.set_menu(menu);
            }
            if tray::setup_tray(app).is_ok() {
                TRAY_ACTIVE.store(true, Ordering::SeqCst);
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
                "menu_open_mounts" => open_mount_root_dir(),
                "menu_hide" => {
                    if let Some(w) = win {
                        let _ = w.hide();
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
            // Only hide-to-tray when a system tray icon is actually active; otherwise close cleanly
            // (prevents invisible trapped process on GNOME Wayland without AppIndicator or Flatpak)
            if let WindowEvent::CloseRequested { api, .. } = event {
                if TRAY_ACTIVE.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running UniMount Linux Control Center");
}
