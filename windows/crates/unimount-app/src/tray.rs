//! Dynamic Windows System Tray Menu — 100% Parity with macOS `rebuildStatusMenu()`

use serde_json::{json, Value};
use std::process::Command;
use tauri::menu::{CheckMenuItemBuilder, Menu, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Wry};

use crate::call_daemon_api;

pub const TRAY_ID: &str = "unimount-tray";

pub fn build_tray_menu_from_state(app: &AppHandle<Wry>, st: Option<&Value>) -> tauri::Result<Menu<Wry>> {
    let active_profile = st
        .and_then(|v| v.get("mount_profile"))
        .and_then(|v| v.as_str())
        .unwrap_or("normal");
    let recents = st
        .and_then(|v| v.get("recent_images"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let open_cc = MenuItemBuilder::with_id("tray_show_dashboard", "Open Control Center (UniMount)")
        .build(app)?;

    // Submenu 1: Mount Profiles
    let prof_normal = CheckMenuItemBuilder::with_id("tray_profile_normal", "Normal Mode (Auto-Mount R/W)")
        .checked(active_profile == "normal")
        .build(app)?;
    let prof_forensic = CheckMenuItemBuilder::with_id("tray_profile_forensic", "Forensic / Safe Mode (Strict R/O)")
        .checked(active_profile == "forensic")
        .build(app)?;
    let prof_minimalist = CheckMenuItemBuilder::with_id("tray_profile_minimalist", "Minimalist Mode (Hide EFI/MSR/Recovery)")
        .checked(active_profile == "minimalist")
        .build(app)?;

    let prof_sub = SubmenuBuilder::new(app, "Mount Profiles")
        .item(&prof_normal)
        .item(&prof_forensic)
        .item(&prof_minimalist)
        .build()?;

    // Submenu 2: Recent & Pinned Images
    let mut rec_builder = SubmenuBuilder::new(
        app,
        format!("Recent & Pinned Images ({})", recents.len()),
    );
    if recents.is_empty() {
        let empty = MenuItemBuilder::with_id("tray_recent_empty", "No recent images mounted")
            .enabled(false)
            .build(app)?;
        rec_builder = rec_builder.item(&empty);
    } else {
        for (idx, item) in recents.iter().take(10).enumerate() {
            let pinned = item.get("pinned").and_then(|v| v.as_bool()) == Some(true);
            let name = item.get("file_name").and_then(|v| v.as_str()).unwrap_or("image");
            let fmt = item.get("format").and_then(|v| v.as_str()).unwrap_or("IMG");
            let label = format!("{} {} [{}]", if pinned { "[PIN]" } else { "•" }, name, fmt);
            let mi = MenuItemBuilder::with_id(format!("tray_recent_{}", idx), label).build(app)?;
            rec_builder = rec_builder.item(&mi);
        }
        let sep = PredefinedMenuItem::separator(app)?;
        let clear_item = MenuItemBuilder::with_id("tray_clear_recent", "Clear Unpinned Recent").build(app)?;
        rec_builder = rec_builder.item(&sep).item(&clear_item);
    }
    let rec_sub = rec_builder.build()?;

    let mount_all = MenuItemBuilder::with_id("tray_mount_all", "Mount All Partitions (Read-Write)").build(app)?;
    let unmount_all = MenuItemBuilder::with_id("tray_unmount_all", "Safe Unmount All (Sync & Flush)").build(app)?;
    let open_explorer = MenuItemBuilder::with_id("tray_open_explorer", "Open This PC in File Explorer").build(app)?;
    let debug_bundle = MenuItemBuilder::with_id("tray_debug_bundle", "Export Debug Bundle (.zip)").build(app)?;
    let about_item = MenuItemBuilder::with_id("tray_about", "About UniMount by Mosyans").build(app)?;
    let quit_item = MenuItemBuilder::with_id("tray_quit", "Quit UI (Service Keeps Guarding Disks)").build(app)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;

    Menu::with_items(
        app,
        &[
            &open_cc,
            &sep1,
            &prof_sub,
            &rec_sub,
            &sep2,
            &mount_all,
            &unmount_all,
            &open_explorer,
            &sep3,
            &debug_bundle,
            &about_item,
            &quit_item,
        ],
    )
}

pub fn build_tray_menu(app: &AppHandle<Wry>) -> tauri::Result<Menu<Wry>> {
    let st = call_daemon_api("status", json!({}), 5);
    build_tray_menu_from_state(app, Some(&st))
}

pub fn refresh_tray(app: &AppHandle<Wry>) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

pub fn setup_tray(app: &AppHandle<Wry>) -> tauri::Result<()> {
    let menu = build_tray_menu_from_state(app, None)?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("UniMount by Mosyans — Windows Native")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app_handle = tray.app_handle();
                show_main_window(app_handle);
            }
        })
        .on_menu_event(|app_handle, event| {
            handle_tray_menu_event(app_handle, event.id().as_ref());
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

pub fn show_main_window(app: &AppHandle<Wry>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        let _ = win.eval("if (typeof refreshStatus === 'function') refreshStatus();");
    }
}

pub fn handle_tray_menu_event(app: &AppHandle<Wry>, id: &str) {
    match id {
        "tray_show_dashboard" => show_main_window(app),
        "tray_profile_normal" => switch_profile_async(app, "normal"),
        "tray_profile_forensic" => switch_profile_async(app, "forensic"),
        "tray_profile_minimalist" => switch_profile_async(app, "minimalist"),
        "tray_mount_all" => {
            show_main_window(app);
            run_bg_action(app, "mount_all", json!({}));
        }
        "tray_unmount_all" => {
            run_bg_action(app, "unmount_all", json!({ "shutdown": false }));
        }
        "tray_open_explorer" => {
            #[cfg(windows)]
            {
                let _ = Command::new("explorer.exe").arg("::{20D04FE0-3AEA-1069-A2D8-08002B30309D}").spawn();
            }
        }
        "tray_clear_recent" => {
            run_bg_action(app, "clear_recent_images", json!({}));
        }
        "tray_debug_bundle" => {
            let app_clone = app.clone();
            std::thread::spawn(move || {
                let res = call_daemon_api("export_debug_bundle", json!({}), 60);
                if let Some(zip_path) = res.get("zip_path").and_then(|v| v.as_str()) {
                    #[cfg(windows)]
                    {
                        if std::path::Path::new(zip_path).is_file() {
                            use std::os::windows::process::CommandExt;
                            let safe_zip = zip_path.replace('"', "");
                            let _ = Command::new("explorer.exe")
                                .raw_arg(format!("/select,\"{}\"", safe_zip))
                                .spawn();
                        }
                    }
                }
                if let Some(win) = app_clone.get_webview_window("main") {
                    let _ = win.eval("if (typeof refreshStatus === 'function') refreshStatus();");
                }
            });
        }
        "tray_about" => {
            show_main_window(app);
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.eval("if (typeof openAboutModal === 'function') openAboutModal();");
            }
        }
        "tray_quit" => {
            app.exit(0);
        }
        other if other.starts_with("tray_recent_") => {
            if let Ok(idx) = other.trim_start_matches("tray_recent_").parse::<usize>() {
                let app_clone = app.clone();
                std::thread::spawn(move || {
                    let st = call_daemon_api("status", json!({}), 10);
                    if let Some(fp) = st
                        .pointer(&format!("/recent_images/{}/file_path", idx))
                        .and_then(|v| v.as_str())
                    {
                        let _ = call_daemon_api(
                            "mount_image",
                            json!({ "file_path": fp, "mode": "ro" }),
                            60,
                        );
                        refresh_tray(&app_clone);
                        if let Some(win) = app_clone.get_webview_window("main") {
                            let _ = win.eval("if (typeof refreshStatus === 'function') refreshStatus();");
                        }
                    }
                });
            }
        }
        _ => {}
    }
}

fn switch_profile_async(app: &AppHandle<Wry>, profile: &str) {
    run_bg_action(app, "set_mount_profile", json!({ "profile": profile }));
}

fn run_bg_action(app: &AppHandle<Wry>, action: &str, payload: Value) {
    let app_clone = app.clone();
    let act = action.to_string();
    std::thread::spawn(move || {
        let _ = call_daemon_api(&act, payload, 60);
        refresh_tray(&app_clone);
        if let Some(win) = app_clone.get_webview_window("main") {
            let _ = win.eval("if (typeof refreshStatus === 'function') refreshStatus();");
        }
    });
}

