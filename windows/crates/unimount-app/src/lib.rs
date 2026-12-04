//! UniMount Windows Native Tauri v2 Library — Native Menu Bar, IPC Commands & Tray

mod tray;

use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;
use tauri::menu::{Menu, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
use tauri::{AppHandle, Manager, State, WindowEvent, Wry};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;
use unimount_core::dispatcher::handle_action;
use unimount_core::{API_HOST, API_PORT, VERSION};

struct InitialFileArg(Mutex<Option<String>>);

pub fn call_daemon_api(action: &str, mut payload: Value, timeout_secs: u64) -> Value {
    if !payload.is_object() {
        payload = json!({});
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_string(), json!(action));
    }
    let url = format!("http://{}:{}/api", API_HOST, API_PORT);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(2))
        .timeout_read(Duration::from_secs(timeout_secs))
        .build();

    let mut req = agent
        .post(&url)
        .set("Content-Type", "application/json");
    if let Some(tok) = unimount_core::security::read_api_token() {
        req = req.set("X-UniMount-Token", &tok);
    }

    match req.send_string(&payload.to_string()) {
        Ok(resp) => {
            if let Ok(text) = resp.into_string() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                    return parsed;
                }
            }
            json!({ "success": false, "message": "Invalid JSON response from UniMount service." })
        }
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            if let Ok(mut parsed) = serde_json::from_str::<Value>(&text) {
                if let Some(obj) = parsed.as_object_mut() {
                    obj.entry("http_status").or_insert(json!(code));
                }
                return parsed;
            }
            json!({
                "success": false,
                "http_status": code,
                "message": format!("UniMount daemon rejected request (HTTP {}): {}", code, text.trim())
            })
        }
        Err(ureq::Error::Transport(_)) => {
            // Daemon is offline/unreachable -> safe fallback to in-process core dispatcher
            handle_action(action, &payload)
        }
    }
}

#[tauri::command]
fn take_initial_file_arg(state: State<'_, InitialFileArg>) -> Option<String> {
    state.0.lock().ok().and_then(|mut guard| guard.take())
}

#[tauri::command]
async fn api_call(app: AppHandle<Wry>, action: String, payload: Value) -> Result<Value, String> {
    let act_clone = action.clone();
    let res = if cfg!(windows) && (action == "install_system" || action == "install_drivers") {
        tauri::async_runtime::spawn_blocking(move || {
            let script = unimount_core::engines::project_root()
                .join("scripts")
                .join("install-drivers.ps1");
            if !script.exists() {
                return call_daemon_api(&act_clone, payload, 180);
            }
            let include_opt = payload
                .get("include_optional")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut ps_args = format!(
                "-NoProfile -ExecutionPolicy Bypass -File \"{}\"",
                script.display()
            );
            if include_opt {
                ps_args.push_str(" -IncludeOptionalTools");
            }
            match unimount_core::dispatcher::run_elevated_powershell_wait(&ps_args) {
                Ok(code) => {
                    unimount_core::engines::invalidate_engine_caches();
                    let refreshed = call_daemon_api("refresh_engines", json!({}), 15);
                    let winfsp_ok = refreshed
                        .pointer("/engines/winfsp/installed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or_else(|| {
                            unimount_core::engines::detect_engines(true)
                                .pointer("/winfsp/installed")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                        });
                    if code == 0 && winfsp_ok {
                        json!({
                            "success": true,
                            "engines": refreshed.get("engines").cloned().unwrap_or(Value::Null),
                            "message": "WinFsp & Drivers berhasil dipasang dan aktif!"
                        })
                    } else {
                        json!({
                            "success": false,
                            "message": format!("Instalasi driver belum lengkap (exit {}). Pastikan internet aktif atau jalankan `winget install WinFsp.WinFsp` sebagai Administrator.", code)
                        })
                    }
                }
                Err(e) => json!({ "success": false, "message": e }),
            }
        })
        .await
        .map_err(|e| e.to_string())?
    } else {
        tauri::async_runtime::spawn_blocking(move || call_daemon_api(&act_clone, payload, 90))
            .await
            .map_err(|e| e.to_string())?
    };

    if (action == "open_explorer" || action == "open_finder")
        && res.get("delegated_to_client").and_then(|v| v.as_bool()) == Some(true)
    {
        if let Some(mp) = res.get("mount_point").and_then(|v| v.as_str()) {
            let _ = open_in_explorer(mp.to_string());
        }
    }

    if matches!(
        action.as_str(),
        "set_mount_profile"
            | "mount_image"
            | "mount_image_overlay"
            | "pin_recent_image"
            | "remove_recent_image"
            | "clear_recent_images"
    ) {
        let app_clone = app.clone();
        std::thread::spawn(move || tray::refresh_tray(&app_clone));
    }

    Ok(res)
}

#[tauri::command]
async fn pick_image_file(app: AppHandle<Wry>) -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .set_title("Select Disk Image or Archive — UniMount")
        .add_filter(
            "Disk Images & Archives",
            &[
                "iso", "img", "raw", "dd", "vhd", "vhdx", "qcow2", "vmdk", "vdi", "dmg",
                "sparseimage", "wim", "esd", "zip", "tar", "gz", "xz", "zst", "bz2", "7z", "rar",
                "squashfs", "erofs", "e01", "ex01", "aff", "chd", "ova", "ipsw", "hc", "tc",
            ],
        )
        .add_filter("All Files", &["*"])
        .pick_file(move |fp| {
            let path_str = fp.and_then(|p| {
                p.into_path()
                    .ok()
                    .map(|pb| pb.to_string_lossy().to_string())
            });
            let _ = tx.send(path_str);
        });

    Ok(rx.recv().ok().flatten())
}

#[tauri::command]
fn open_external_url(app: AppHandle<Wry>, url: String) -> Result<(), String> {
    if !unimount_core::security::is_safe_http_url(&url) {
        return Err("Blocked disallowed URL scheme (only http/https permitted).".to_string());
    }
    app.opener().open_url(url, None::<&str>).map_err(|e| e.to_string())
}

#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> {
    if path.starts_with("\\\\") || !Path::new(&path).is_dir() {
        return Err("Target path is not a safe existing local directory or drive.".to_string());
    }
    #[cfg(windows)]
    {
        Command::new("explorer.exe")
            .arg(&path)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    let _ = path;
    Ok(())
}

#[tauri::command]
fn get_platform_info() -> Value {
    json!({
        "platform": "windows",
        "version": VERSION,
        "strict_non_wsl": true,
        "arch": std::env::consts::ARCH
    })
}

fn build_app_menu(app: &AppHandle<Wry>) -> tauri::Result<Menu<Wry>> {
    // 1. File Menu (100% parity with macOS File menu)
    let m_refresh = MenuItemBuilder::with_id("menu_refresh", "Refresh Disks & Mount Status")
        .accelerator("CmdOrCtrl+R")
        .build(app)?;
    let m_mount_all = MenuItemBuilder::with_id("menu_mount_all", "Mount All Partitions (Read-Write)")
        .accelerator("CmdOrCtrl+M")
        .build(app)?;
    let m_unmount_all = MenuItemBuilder::with_id("menu_unmount_all", "Safe Unmount All (Sync & Flush)")
        .accelerator("CmdOrCtrl+U")
        .build(app)?;
    let m_open_pc = MenuItemBuilder::with_id("menu_open_explorer", "Open This PC in Explorer")
        .accelerator("CmdOrCtrl+O")
        .build(app)?;
    let m_hide = MenuItemBuilder::with_id("menu_hide", "Hide to System Tray")
        .accelerator("CmdOrCtrl+W")
        .build(app)?;
    let m_quit = MenuItemBuilder::with_id("menu_quit", "Quit UniMount UI")
        .accelerator("CmdOrCtrl+Q")
        .build(app)?;

    let file_menu = SubmenuBuilder::new(app, "File")
        .item(&m_refresh)
        .item(&PredefinedMenuItem::separator(app)?)
        .item(&m_mount_all)
        .item(&m_unmount_all)
        .item(&PredefinedMenuItem::separator(app)?)
        .item(&m_open_pc)
        .item(&PredefinedMenuItem::separator(app)?)
        .item(&m_hide)
        .item(&m_quit)
        .build()?;

    // 2. View Menu (Quick Jump to Tabs 1-5)
    let v_disks = MenuItemBuilder::with_id("view_disks", "Disks & Partitions")
        .accelerator("CmdOrCtrl+1")
        .build(app)?;
    let v_images = MenuItemBuilder::with_id("view_images", "Images & Archives")
        .accelerator("CmdOrCtrl+2")
        .build(app)?;
    let v_rules = MenuItemBuilder::with_id("view_rules", "Auto-Mount & Naming")
        .accelerator("CmdOrCtrl+3")
        .build(app)?;
    let v_engines = MenuItemBuilder::with_id("view_engines", "Engines & Drivers")
        .accelerator("CmdOrCtrl+4")
        .build(app)?;
    let v_guard = MenuItemBuilder::with_id("view_guard", "Safety Guard & Logs")
        .accelerator("CmdOrCtrl+5")
        .build(app)?;

    let view_menu = SubmenuBuilder::new(app, "View")
        .item(&v_disks)
        .item(&v_images)
        .item(&v_rules)
        .item(&v_engines)
        .item(&v_guard)
        .build()?;

    // 3. Help Menu
    let h_debug = MenuItemBuilder::with_id("menu_debug_bundle", "Export Debug Bundle (.zip)").build(app)?;
    let h_about = MenuItemBuilder::with_id("menu_about", "About UniMount").build(app)?;

    let help_menu = SubmenuBuilder::new(app, "Help")
        .item(&h_debug)
        .item(&PredefinedMenuItem::separator(app)?)
        .item(&h_about)
        .build()?;

    Menu::with_items(app, &[&file_menu, &view_menu, &help_menu])
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let initial_file_arg = std::env::args().nth(1).filter(|a| !a.starts_with('-'));

    tauri::Builder::default()
        .manage(InitialFileArg(Mutex::new(initial_file_arg)))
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
        .setup(move |app| {
            let handle = app.handle();

            // Setup Native Application Menu Bar
            if let Ok(menu) = build_app_menu(handle) {
                let _ = app.set_menu(menu);
            }

            // Setup Native Windows System Tray synchronously with instant menu, then hydrate async
            let _ = tray::setup_tray(handle);
            let tray_handle = handle.clone();
            std::thread::spawn(move || {
                tray::refresh_tray(&tray_handle);
            });

            Ok(())
        })
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            match id {
                "menu_refresh" => {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.eval("if (typeof refreshStatus === 'function') refreshStatus();");
                    }
                }
                "menu_mount_all" => tray::handle_tray_menu_event(app, "tray_mount_all"),
                "menu_unmount_all" => tray::handle_tray_menu_event(app, "tray_unmount_all"),
                "menu_open_explorer" => tray::handle_tray_menu_event(app, "tray_open_explorer"),
                "menu_debug_bundle" => tray::handle_tray_menu_event(app, "tray_debug_bundle"),
                "menu_about" => tray::handle_tray_menu_event(app, "tray_about"),
                "menu_hide" => {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.hide();
                    }
                }
                "menu_quit" => app.exit(0),
                "view_disks" | "view_images" | "view_rules" | "view_engines" | "view_guard" => {
                    let tab = id.trim_start_matches("view_");
                    tray::show_main_window(app);
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.eval(&format!("if (typeof switchTab === 'function') switchTab('{}');", tab));
                    }
                }
                _ => {}
            }
        })
        .on_window_event(|window, event| {
            // Closing window hides to System Tray (matching macOS windowShouldClose behavior)
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running UniMount Windows Native application");
}
