//! UniMount Linux Native Privileged Daemon (`unimountd`)
//!
//! Init-system agnostic (systemd, OpenRC, runit, foreground):
//! - Hardened HTTP API (`127.0.0.1:19845`) + Unix Socket (`/run/unimount/unimountd.sock`)
//! - Startup Write-Ahead Crash Sentinel recovery + 2s-delayed Boot Auto-Mount
//! - 15s periodic `syncfs()` RW buffer flush watchdog & zombie FUSE cleaner
//! - 60s Shutdown & Sleep Guard (POSIX signals + `systemd-logind`/`elogind` D-Bus monitor)

mod http_api;
mod kmsg_watcher;
mod netlink_hotplug;
mod power_guard;
mod watchdog;
mod web_ui;

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use unimount_core::config::{atomic_write, daemon_pid_path, load_config};
use unimount_core::dispatcher::build_status_snapshot;
use unimount_core::logging::{log, runtime_dir};
use unimount_core::mount::{
    mount_all_managed, recover_from_unclean_shutdown, unmount_all_managed,
};
use unimount_core::security::{clear_api_token, generate_and_store_api_token, is_root};

fn daemon_meta_path() -> std::path::PathBuf {
    runtime_dir().join("daemon.meta")
}

/// Write strict single-line `<pid>\n` to `unimountd.pid` (required by OpenRC/SysVinit `start-stop-daemon`),
/// and store extended metadata (`mode`, `started_epoch`) in separate `daemon.meta`.
fn write_pid_file() {
    let pid = std::process::id();
    let _ = atomic_write(&daemon_pid_path(), &format!("{}\n", pid));
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mode = if is_root() { "root" } else { "user" };
    let meta = format!("pid={}\nmode={}\nstarted_epoch={}\n", pid, mode, epoch);
    let _ = atomic_write(&daemon_meta_path(), &meta);
}

fn remove_pid_file() {
    let p = daemon_pid_path();
    if p.exists() {
        let _ = fs::remove_file(p);
    }
    let m = daemon_meta_path();
    if m.exists() {
        let _ = fs::remove_file(m);
    }
}

fn run_daemon() {
    std::env::set_var("UNIMOUNT_DAEMON_ACTIVE", "1");
    write_pid_file();

    let api_token = generate_and_store_api_token();
    let shutdown = Arc::new(AtomicBool::new(false));

    power_guard::install_signal_handlers(shutdown.clone());
    power_guard::spawn_logind_power_monitor(shutdown.clone());

    // 1. Run Write-Ahead Crash Sentinel recovery & synchronize dynamic udev/udisks2 guard BEFORE boot auto-mount
    recover_from_unclean_shutdown();
    if is_root() {
        let _ = unimount_core::udev_guard::sync_udev_guard_from_config();
    }

    // 2. Start 15s RW flush & zombie FUSE watchdog + /dev/kmsg panic watcher + Netlink hotplug + fanotify audit
    watchdog::spawn_watchdog(shutdown.clone());
    kmsg_watcher::spawn_kmsg_watcher(shutdown.clone());
    netlink_hotplug::spawn_netlink_hotplug_listener(shutdown.clone());
    unimount_core::mutation_audit::spawn_fanotify_auditor(shutdown.clone());

    // 3. Boot auto-mount (2s delay after daemon start, only when root)
    if is_root() {
        let shutdown_boot = shutdown.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(2));
            if shutdown_boot.load(Ordering::Relaxed) {
                return;
            }
            let cfg = load_config();
            if cfg.global_settings.auto_mount_on_boot {
                log("INFO", "[BOOT] Running configured boot auto-mount...");
                let res = mount_all_managed();
                log(
                    "INFO",
                    &format!("[BOOT] {}", res["message"].as_str().unwrap_or("Done.")),
                );
            }
            unimount_core::prompt_state::refresh_prompt_state();
            unimount_core::desktop_integration::sync_all_desktop_presentations();
        });
    } else {
        thread::spawn(|| {
            unimount_core::prompt_state::refresh_prompt_state();
            unimount_core::desktop_integration::sync_all_desktop_presentations();
        });
    }

    // 4. Blocking HTTP + Unix Socket server loop
    if let Err(e) = http_api::run_http_server(shutdown.clone(), api_token) {
        log("ERROR", &format!("[DAEMON] Server fatal error: {}", e));
        eprintln!("unimountd error: {}", e);
    }

    // 5. Graceful teardown on shutdown (idempotent via AtomicBool guard)
    power_guard::execute_shutdown_unmount_once();
    power_guard::cleanup_power_guard_children();
    unimount_core::udev_guard::clear_udev_guard();
    unimount_core::desktop_integration::clear_udisks_icon_hints();

    clear_api_token();
    remove_pid_file();
    log("INFO", "[DAEMON] unimountd exited cleanly.");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("--daemon");

    match cmd {
        "--daemon" | "daemon" | "--foreground" | "--service" => run_daemon(),
        "status" => {
            let snap = build_status_snapshot(false);
            println!("{}", serde_json::to_string_pretty(&snap).unwrap_or_default());
        }
        "mount-all" => {
            let res = mount_all_managed();
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        "unmount-all" => {
            let shutdown = args.iter().any(|a| a == "--shutdown");
            let res = unmount_all_managed(shutdown);
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        "--version" | "-v" | "version" => {
            println!("unimountd {} (Linux Native)", unimount_core::VERSION);
        }
        "--help" | "-h" | "help" => {
            println!("unimountd {} — UniMount Linux Privileged Daemon", unimount_core::VERSION);
            println!("Usage: unimountd [--daemon | status | mount-all | unmount-all [--shutdown] | --version]");
        }
        other => {
            eprintln!("Unknown unimountd option: {}", other);
            std::process::exit(2);
        }
    }
}
