//! UniMount BSD Family Privileged Daemon (`unimountd`)

mod http_api;
mod web_ui;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use unimount_core::config::{atomic_write_mode, daemon_pid_path, load_config};
use unimount_core::logging::log;
use unimount_core::mount::{mount_all_enabled, unmount_all_managed};
use unimount_core::security::{clear_api_token, generate_and_store_api_token};
use unimount_core::{detect_bsd_flavor, is_root, VERSION};

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_signal as *const () as libc::sighandler_t);
    }
}

fn main() {
    for arg in std::env::args().skip(1) {
        if arg == "--version" || arg == "-V" {
            println!("unimountd {} (BSD Family: {})", VERSION, detect_bsd_flavor().as_str());
            return;
        }
    }

    install_signal_handlers();

    let pid_path = daemon_pid_path();
    let role = if is_root() { "root" } else { "user" };
    let _ = atomic_write_mode(
        &pid_path,
        &format!("{}\n{}\n", std::process::id(), role),
        0o644,
    );

    let api_token = generate_and_store_api_token();

    // Optional boot auto-mount when running as root daemon
    let cfg = load_config();
    if is_root() && cfg.global_settings.auto_mount_on_boot {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let res = mount_all_enabled();
            unimount_core::mount::sync_desktop_bookmarks();
            log("INFO", &format!("Boot auto-mount result: {}", res["message"].as_str().unwrap_or("")));
        });
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_watcher = shutdown.clone();
    std::thread::spawn(move || {
        while !SHUTDOWN_FLAG.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        shutdown_watcher.store(true, Ordering::SeqCst);
    });

    if let Err(e) = http_api::run_http_server(shutdown, api_token) {
        log("ERROR", &format!("unimountd HTTP server error: {}", e));
    }

    let cfg_exit = load_config();
    if is_root() && cfg_exit.global_settings.safe_unmount_on_shutdown {
        log("INFO", "Shutdown guard: syncing and unmounting managed BSD volumes...");
        let _ = unmount_all_managed();
    }

    clear_api_token();
    let _ = std::fs::remove_file(&pid_path);
    log("INFO", "unimountd exited cleanly.");
}
