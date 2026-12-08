//! UniMount macOS Privileged LaunchDaemon (`unimountd`)

mod http_api;
mod power_guard;
mod watchdog;
mod web_ui;

use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use unimount_core::config::{atomic_write, daemon_pid_path};
use unimount_core::dispatcher::handle_action;
use unimount_core::logging::log;
use unimount_core::platform_probe::get_platform_capabilities;
use unimount_core::security::{clear_api_token, generate_and_store_api_token};

fn run_daemon() {
    power_guard::install_signal_handlers();
    let caps = get_platform_capabilities(true);
    log(
        "INFO",
        &format!(
            "[BOOT] UniMount macOS Rust Daemon v{} starting on macOS {} ({}) [{} / {} / hv={}]",
            unimount_core::VERSION,
            caps.os_version,
            caps.os_codename,
            caps.hardware_class,
            caps.arch,
            caps.hv_support
        ),
    );

    let pid_path = daemon_pid_path();
    let _ = atomic_write(&pid_path, &std::process::id().to_string());
    let api_token = generate_and_store_api_token();

    let shutdown = Arc::new(AtomicBool::new(false));
    power_guard::spawn_signal_monitor(shutdown.clone());
    watchdog::spawn_watchdog(shutdown.clone());

    if let Err(e) = http_api::run_http_server(shutdown.clone(), api_token) {
        log("ERROR", &format!("[DAEMON] Fatal server error: {}", e));
        eprintln!("unimountd fatal error: {}", e);
        clear_api_token();
        let _ = fs::remove_file(&pid_path);
        std::process::exit(1);
    }

    power_guard::execute_shutdown_unmount_once("daemon exit");
    clear_api_token();
    let _ = fs::remove_file(&pid_path);
    log("INFO", "[DAEMON] unimountd exited cleanly.");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("--daemon");

    match cmd {
        "--daemon" | "daemon" => run_daemon(),
        "--version" | "-v" | "version" => {
            println!("unimountd {} (macOS Native Rust Edition)", unimount_core::VERSION);
        }
        "status" => {
            let res = handle_action("status", &json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        "doctor" => {
            let res = handle_action("doctor", &json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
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
        "exec-file" => {
            let Some(fp) = args.get(1) else {
                eprintln!("Usage: unimountd exec-file <json_file>");
                std::process::exit(2);
            };
            let raw = fs::read_to_string(fp).unwrap_or_default();
            let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
            let act = val["action"].as_str().unwrap_or("status");
            let res = handle_action(act, &val);
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        other => {
            let res = handle_action(other, &json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
    }
}
