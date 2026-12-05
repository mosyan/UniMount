//! Linux Shutdown & Sleep Guard (POSIX Signals + `systemd-logind`/`elogind` D-Bus Monitor)

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use unimount_core::config::load_config;
use unimount_core::engines::find_binary;
use unimount_core::logging::log;
use unimount_core::mount::{flush_active_rw_volumes, unmount_all_managed};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_unix_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Register POSIX `SIGTERM`, `SIGINT`, and `SIGHUP` handlers for graceful daemon shutdown.
pub fn install_signal_handlers(shutdown_flag: Arc<AtomicBool>) {
    unsafe {
        libc::signal(libc::SIGTERM, handle_unix_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_unix_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_unix_signal as *const () as libc::sighandler_t);
    }

    thread::spawn(move || {
        while !shutdown_flag.load(Ordering::Relaxed) {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                log(
                    "INFO",
                    "[POWER-GUARD] Received termination signal — initiating 60s safe flush & unmount...",
                );
                shutdown_flag.store(true, Ordering::SeqCst);
                break;
            }
            thread::sleep(std::time::Duration::from_millis(150));
        }
    });
}

/// Monitor `org.freedesktop.login1.Manager` (`PrepareForSleep` & `PrepareForShutdown`)
/// via `dbus-monitor --system` (zero heavy D-Bus dependencies) to trigger immediate RW buffer
/// flush / safe unmount before suspend or shutdown.
pub fn spawn_logind_power_monitor(shutdown_flag: Arc<AtomicBool>) {
    let Some(dbus_monitor) = find_binary("dbus-monitor") else {
        return;
    };

    thread::spawn(move || {
        let child = Command::new(dbus_monitor)
            .args([
                "--system",
                "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
                "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForShutdown'",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();

        let Ok(mut proc_child) = child else {
            return;
        };
        let Some(stdout) = proc_child.stdout.take() else {
            return;
        };

        log(
            "INFO",
            "[POWER-GUARD] Subscribed to systemd-logind PrepareForSleep / PrepareForShutdown events.",
        );

        let reader = BufReader::new(stdout);
        let mut pending_event: Option<&'static str> = None;

        for line in reader.lines().map_while(Result::ok) {
            if shutdown_flag.load(Ordering::Relaxed) {
                let _ = proc_child.kill();
                break;
            }
            if line.contains("member=PrepareForSleep") {
                pending_event = Some("sleep");
            } else if line.contains("member=PrepareForShutdown") {
                pending_event = Some("shutdown");
            } else if let Some(ev) = pending_event {
                if line.contains("boolean true") {
                    let cfg = load_config();
                    if ev == "sleep" {
                        log(
                            "INFO",
                            "[POWER-GUARD] System entering Sleep/Suspend — flushing active RW volumes...",
                        );
                        let _ = flush_active_rw_volumes();
                        if cfg.global_settings.unmount_on_sleep {
                            let _ = unmount_all_managed(true);
                        }
                    } else if ev == "shutdown" {
                        log(
                            "INFO",
                            "[POWER-GUARD] PrepareForShutdown received — flushing & safely unmounting...",
                        );
                        if cfg.global_settings.safe_unmount_on_shutdown {
                            let _ = unmount_all_managed(true);
                        }
                        shutdown_flag.store(true, Ordering::SeqCst);
                    }
                    pending_event = None;
                } else if line.contains("boolean false") {
                    pending_event = None;
                }
            }
        }
    });
}
