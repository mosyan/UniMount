//! Background Watchdog:
//! - Startup Write-Ahead Crash Sentinel recovery
//! - 2-second delayed boot auto-mount (when `auto_mount_on_boot` is enabled)
//! - 15-second periodic RW buffer flush & zombie FUSE mount sweeper

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use unimount_core::config::load_config;
use unimount_core::logging::log;
use unimount_core::mount::{flush_active_rw_and_sweep_zombies, mount_all_enabled, recover_from_unclean_shutdown};
use unimount_core::prompt_state::refresh_prompt_state;
use unimount_core::security::is_root;

pub fn spawn_watchdog(shutdown: Arc<AtomicBool>) {
    thread::Builder::new()
        .name("unimountd-watchdog".to_string())
        .spawn(move || {
            recover_from_unclean_shutdown();
            refresh_prompt_state();

            // 2-second delayed boot auto-mount (only when running as root LaunchDaemon)
            for _ in 0..10 {
                if shutdown.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(200));
            }

            let cfg = load_config();
            if is_root() && cfg.global_settings.auto_mount_on_boot {
                log("INFO", "[WATCHDOG] Triggering boot auto-mount for enabled partitions...");
                let res = mount_all_enabled();
                log(
                    "INFO",
                    &format!("[WATCHDOG] Boot auto-mount: {}", res["message"].as_str().unwrap_or("done")),
                );
                refresh_prompt_state();
            }

            let mut ticks: u32 = 0;
            while !shutdown.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
                ticks += 1;
                if ticks >= 15 {
                    ticks = 0;
                    flush_active_rw_and_sweep_zombies();
                }
            }
        })
        .ok();
}

