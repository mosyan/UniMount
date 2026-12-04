//! `unimountd.exe` — UniMount Privileged Windows Service & Local API Daemon

mod http_api;
mod win_service;

use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use unimount_core::dispatcher::handle_action;

#[cfg(windows)]
static CONSOLE_SHUTDOWN_FLAG: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    if matches!(ctrl_type, 0 | 2 | 5 | 6) {
        if let Some(flag) = CONSOLE_SHUTDOWN_FLAG.get() {
            flag.store(true, Ordering::SeqCst);
        }
        return 1;
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("--daemon");

    match cmd {
        "--service" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_service::scm::dispatch_service() {
                    eprintln!("Service error: {}", e);
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("--service is only supported on Windows; starting foreground daemon.");
                let flag = Arc::new(AtomicBool::new(false));
                let _ = http_api::run_http_server(flag, false);
            }
        }
        "--install-service" => {
            #[cfg(windows)]
            {
                match win_service::scm::install_windows_service() {
                    Ok(_) => println!("UniMountService installed and started successfully."),
                    Err(e) => {
                        eprintln!("{}", e);
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("--install-service is only supported on Windows.");
                std::process::exit(1);
            }
        }
        "--uninstall-service" => {
            #[cfg(windows)]
            {
                match win_service::scm::uninstall_windows_service() {
                    Ok(_) => println!("UniMountService uninstalled cleanly."),
                    Err(e) => {
                        eprintln!("{}", e);
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("--uninstall-service is only supported on Windows.");
                std::process::exit(1);
            }
        }
        "--daemon" | "daemon" => {
            let flag = Arc::new(AtomicBool::new(false));
            #[cfg(windows)]
            {
                let _ = CONSOLE_SHUTDOWN_FLAG.set(Arc::clone(&flag));
                unsafe {
                    let _ = windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                        Some(console_ctrl_handler),
                        1,
                    );
                }
            }
            let res = http_api::run_http_server(Arc::clone(&flag), false);
            if flag.load(Ordering::SeqCst) {
                let cfg = unimount_core::config::load_config();
                if cfg.global_settings.safe_unmount_on_shutdown {
                    let _ = unimount_core::mount::unmount_all_managed(true);
                }
            }
            if let Err(e) = res {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
        "status" => {
            let st = handle_action("status", &json!({}));
            println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
        }
        "mount-all" => {
            let res = handle_action("mount_all", &json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        "unmount-all" => {
            let shutdown = args.iter().any(|a| a == "--shutdown");
            let res = handle_action("unmount_all", &json!({ "shutdown": shutdown }));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        "--version" | "-v" => {
            println!("unimountd v{} (Windows Native)", unimount_core::VERSION);
        }
        _ => {
            eprintln!("Usage: unimountd [--service | --daemon | --install-service | --uninstall-service | status | mount-all | unmount-all]");
            std::process::exit(2);
        }
    }
}

