//! Dynamic macOS Menu Bar (`NSStatusBar`) Tray for UniMount macOS Native Edition
//!
//! Features anti-TOCTOU recent-image path mapping, Mount Profiles radio checkmarks,
//! safe unmount/mount actions, and thread-safe `run_on_main_thread` UI updates.

use crate::{call_daemon_api, focus_main_window, open_volumes_in_finder};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};
use unimount_core::config::load_config;

pub const TRAY_ID: &str = "unimount-macos-tray";

static RECENT_PATH_MAP: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

pub fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let cfg = load_config();
    let prof = cfg.global_settings.mount_profile.as_str();

    let title_suffix = match prof {
        "forensic" => " [Forensic 0-Bit]",
        "minimalist" => " [Minimalist]",
        _ => "",
    };

    let open_cc = MenuItem::with_id(
        app,
        "tray_open",
        format!("Open Control Center{}", title_suffix),
        true,
        None::<&str>,
    )?;

    let prof_normal = CheckMenuItem::with_id(
        app,
        "tray_prof_normal",
        "Normal Mode",
        true,
        prof == "normal",
        None::<&str>,
    )?;
    let prof_forensic = CheckMenuItem::with_id(
        app,
        "tray_prof_forensic",
        "Forensic / Safe Mode (0-Bit R/O)",
        true,
        prof == "forensic",
        None::<&str>,
    )?;
    let prof_minimalist = CheckMenuItem::with_id(
        app,
        "tray_prof_minimalist",
        "Minimalist Mode (Hide System)",
        true,
        prof == "minimalist",
        None::<&str>,
    )?;
    let prof_submenu = Submenu::with_items(
        app,
        "Mount Profiles",
        true,
        &[&prof_normal, &prof_forensic, &prof_minimalist],
    )?;

    let recent_count = cfg.recent_images.len();
    let mut recent_items: Vec<MenuItem<tauri::Wry>> = Vec::new();
    let mut path_map: HashMap<String, String> = HashMap::new();
    for (idx, item) in cfg.recent_images.iter().take(10).enumerate() {
        let prefix = if item.pinned { "[Pinned] " } else { "" };
        let item_id = format!("tray_recent_{}", idx);
        path_map.insert(item_id.clone(), item.file_path.clone());
        recent_items.push(MenuItem::with_id(
            app,
            item_id,
            format!("{}{} ({})", prefix, item.file_name, item.format),
            true,
            None::<&str>,
        )?);
    }
    if let Ok(mut guard) = RECENT_PATH_MAP.lock() {
        *guard = Some(path_map);
    }

    let clear_recent = MenuItem::with_id(
        app,
        "tray_clear_recent",
        "Clear Unpinned",
        recent_count > 0,
        None::<&str>,
    )?;
    let mut recent_refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = Vec::new();
    for it in &recent_items {
        recent_refs.push(it);
    }
    let sep_recent = PredefinedMenuItem::separator(app)?;
    if !recent_items.is_empty() {
        recent_refs.push(&sep_recent);
    }
    recent_refs.push(&clear_recent);
    let recent_submenu = Submenu::with_items(
        app,
        format!("Recent & Pinned Images ({})", recent_count),
        true,
        &recent_refs,
    )?;

    let mount_all = MenuItem::with_id(app, "tray_mount_all", "Mount All (R/W)", true, None::<&str>)?;
    let unmount_all = MenuItem::with_id(app, "tray_unmount_all", "Safe Unmount All", true, None::<&str>)?;
    let open_vols = MenuItem::with_id(app, "tray_open_volumes", "Open /Volumes in Finder", true, None::<&str>)?;
    let debug_bundle = MenuItem::with_id(app, "tray_debug_bundle", "Export Debug Bundle (.zip)", true, None::<&str>)?;
    let about = MenuItem::with_id(app, "tray_about", "About UniMount", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray_quit", "Quit UI (Daemon stays active)", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;

    Menu::with_items(
        app,
        &[
            &open_cc,
            &sep1,
            &prof_submenu,
            &recent_submenu,
            &sep2,
            &mount_all,
            &unmount_all,
            &open_vols,
            &debug_bundle,
            &sep3,
            &about,
            &quit,
        ],
    )
}

pub fn refresh_tray_menu(app: &AppHandle) {
    let app_c = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(tray) = app_c.tray_by_id(TRAY_ID) {
            if let Ok(menu) = build_tray_menu(&app_c) {
                let _ = tray.set_menu(Some(menu));
            }
        }
    });
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let handle = app.handle();
    let menu = build_tray_menu(handle)?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("UniMount by Mosyans (macOS Native Rust)")
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                focus_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            handle_tray_menu_event(app, id);
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let _ = builder.build(app)?;
    Ok(())
}

fn handle_tray_menu_event(app: &AppHandle, id: &str) {
    match id {
        "tray_open" => focus_main_window(app),
        "tray_prof_normal" => switch_profile(app, "normal"),
        "tray_prof_forensic" => switch_profile(app, "forensic"),
        "tray_prof_minimalist" => switch_profile(app, "minimalist"),
        "tray_clear_recent" => {
            let app_c = app.clone();
            std::thread::spawn(move || {
                let res = call_daemon_api("clear_recent_images", json!({}));
                refresh_tray_menu(&app_c);
                notify_ui_result(&app_c, &res);
            });
        }
        "tray_mount_all" => {
            let app_c = app.clone();
            std::thread::spawn(move || {
                let res = call_daemon_api("mount_all", json!({}));
                notify_ui_result(&app_c, &res);
            });
        }
        "tray_unmount_all" => {
            let app_c = app.clone();
            std::thread::spawn(move || {
                let res = call_daemon_api("unmount_all", json!({ "shutdown": false }));
                notify_ui_result(&app_c, &res);
            });
        }
        "tray_open_volumes" => open_volumes_in_finder(),
        "tray_debug_bundle" => {
            let app_c = app.clone();
            std::thread::spawn(move || {
                let res = call_daemon_api("export_debug_bundle", json!({}));
                notify_ui_result(&app_c, &res);
            });
        }
        "tray_about" => {
            focus_main_window(app);
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.eval("if (typeof openAboutModal === 'function') openAboutModal();");
            }
        }
        "tray_quit" => app.exit(0),
        other if other.starts_with("tray_recent_") => {
            let mapped = RECENT_PATH_MAP
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|m| m.get(other).cloned()));
            if let Some(path) = mapped {
                let app_c = app.clone();
                std::thread::spawn(move || {
                    let res = call_daemon_api("mount_image", json!({ "file_path": path, "mode": "ro" }));
                    notify_ui_result(&app_c, &res);
                });
            }
        }
        _ => {}
    }
}

fn switch_profile(app: &AppHandle, prof: &str) {
    let p = prof.to_string();
    let app_c = app.clone();
    std::thread::spawn(move || {
        let res = call_daemon_api("set_mount_profile", json!({ "profile": p }));
        refresh_tray_menu(&app_c);
        notify_ui_result(&app_c, &res);
    });
}

fn notify_ui_result(app: &AppHandle, res: &serde_json::Value) {
    let msg = res["message"].as_str().unwrap_or("").to_string();
    let app_c = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = app_c.get_webview_window("main") {
            if !msg.is_empty() {
                if let Ok(js_msg) = serde_json::to_string(&msg) {
                    let _ = win.eval(format!(
                        "if (typeof showToast === 'function') showToast({}, 4500);",
                        js_msg
                    ));
                }
            }
            let _ = win.eval("if (typeof refreshStatus === 'function') refreshStatus();");
        }
    });
}

