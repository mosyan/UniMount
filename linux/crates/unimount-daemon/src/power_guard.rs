//! Linux Shutdown & Sleep Guard (POSIX Signals + `systemd-logind`/`elogind` D-Bus Monitor + Inhibitor Lock)

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use unimount_core::config::load_config;
use unimount_core::engines::find_binary;
use unimount_core::logging::log;
use unimount_core::mount::{
    flush_active_rw_volumes, unmount_all_managed, unmount_managed_partitions_for_sleep,
};
use unimount_core::security::is_root;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_UNMOUNT_DONE: AtomicBool = AtomicBool::new(false);
static DBUS_MONITOR_CHILD: Mutex<Option<Child>> = Mutex::new(None);
static INHIBIT_CHILD: Mutex<Option<Child>> = Mutex::new(None);

extern "C" fn handle_unix_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Register POSIX `SIGTERM` and `SIGINT` handlers for graceful daemon shutdown.
/// Explicitly ignores `SIGHUP` so terminal disconnects or init reloads do not kill the daemon.
pub fn install_signal_handlers(shutdown_flag: Arc<AtomicBool>) {
    unsafe {
        libc::signal(libc::SIGTERM, handle_unix_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_unix_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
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

/// Execute safe shutdown unmount at most once (prevents double-unmount race between
/// `PrepareForShutdown` D-Bus signal and main teardown).
pub fn execute_shutdown_unmount_once() {
    if SHUTDOWN_UNMOUNT_DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    let cfg = load_config();
    if is_root() && cfg.global_settings.safe_unmount_on_shutdown {
        log("INFO", "[POWER-GUARD] Executing Safe Shutdown Unmount Guard...");
        let res = unmount_all_managed(true);
        log(
            "INFO",
            &format!("[POWER-GUARD] {}", res["message"].as_str().unwrap_or("Done.")),
        );
    }
    release_inhibit_lock();
}

/// Hold a `systemd-inhibit --mode=delay` lock (when available) so logind delays shutdown/sleep
/// while UniMount flushes and safely unmounts cross-OS RW volumes.
fn acquire_inhibit_lock() {
    let Some(inhibit) = find_binary("systemd-inhibit") else {
        return;
    };
    if let Ok(child) = Command::new(inhibit)
        .args([
            "--what=shutdown:sleep",
            "--mode=delay",
            "--who=UniMount",
            "--why=Flushing cross-OS filesystem buffers before power transition",
            "cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Ok(mut slot) = INHIBIT_CHILD.lock() {
            *slot = Some(child);
        }
        log(
            "INFO",
            "[POWER-GUARD] Acquired systemd-inhibit delay lock for shutdown/sleep.",
        );
    }
}

/// Release the delay inhibitor lock so the kernel/logind can proceed with sleep or shutdown.
pub fn release_inhibit_lock() {
    if let Ok(mut slot) = INHIBIT_CHILD.lock() {
        if let Some(mut child) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Terminate background `dbus-monitor` and `systemd-inhibit` helpers cleanly on daemon exit.
pub fn cleanup_power_guard_children() {
    release_inhibit_lock();
    if let Ok(mut slot) = DBUS_MONITOR_CHILD.lock() {
        if let Some(mut child) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Monitor `org.freedesktop.login1.Manager` (`PrepareForSleep` & `PrepareForShutdown`)
/// via `dbus-monitor --system` (zero heavy D-Bus dependencies) to trigger immediate RW buffer
/// flush / safe unmount before suspend or shutdown.
pub fn spawn_logind_power_monitor(shutdown_flag: Arc<AtomicBool>) {
    let Some(dbus_monitor) = find_binary("dbus-monitor") else {
        return;
    };

    acquire_inhibit_lock();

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
            let _ = proc_child.kill();
            return;
        };
        if let Ok(mut slot) = DBUS_MONITOR_CHILD.lock() {
            *slot = Some(proc_child);
        }

        log(
            "INFO",
            "[POWER-GUARD] Subscribed to systemd-logind PrepareForSleep / PrepareForShutdown events.",
        );

        let reader = BufReader::new(stdout);
        let mut pending_event: Option<&'static str> = None;

        for line in reader.lines().map_while(Result::ok) {
            if shutdown_flag.load(Ordering::Relaxed) {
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
                            "[POWER-GUARD] System entering Sleep/Suspend — flushing active RW & CoW volumes...",
                        );
                        let _ = flush_active_rw_volumes();
                        if cfg.global_settings.unmount_on_sleep {
                            // Unmount managed physical partitions cleanly without discarding uncommitted CoW overlays!
                            let n = unmount_managed_partitions_for_sleep();
                            log(
                                "INFO",
                                &format!("[POWER-GUARD] Sleep Guard cleanly unmounted {} managed partition(s) (preserving active CoW overlays).", n),
                            );
                        } else {
                            unsafe { libc::sync() };
                        }
                        release_inhibit_lock();
                    } else if ev == "shutdown" {
                        log(
                            "INFO",
                            "[POWER-GUARD] PrepareForShutdown received — flushing & safely unmounting...",
                        );
                        execute_shutdown_unmount_once();
                        shutdown_flag.store(true, Ordering::SeqCst);
                    }
                    pending_event = None;
                } else if line.contains("boolean false") {
                    // System resumed from sleep — re-acquire delay inhibitor lock
                    if ev == "sleep" {
                        acquire_inhibit_lock();
                    }
                    pending_event = None;
                }
            }
        }
        cleanup_power_guard_children();
    });
}
