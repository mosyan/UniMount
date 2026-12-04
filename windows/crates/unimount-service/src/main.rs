//! `unimountd.exe` — UniMount Privileged Windows Service & Local API Daemon

mod http_api;
mod win_service;

use serde_json::json;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use unimount_core::dispatcher::handle_action;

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
            if let Err(e) = http_api::run_http_server(flag, false) {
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

