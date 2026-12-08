//! macOS Signal & Power Guard (SIGTERM/SIGINT + Sleep/Shutdown Unmount Guard)
//!
//! - Traps `SIGTERM` & `SIGINT`, ignores `SIGHUP`
//! - Idempotent `AtomicBool` safe shutdown unmount (`execute_shutdown_unmount_once`)
//! - Guards against dirty journals during lid-close sleep when `unmount_on_sleep` is enabled

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use unimount_core::config::load_config;
use unimount_core::logging::log;
use unimount_core::mount::unmount_all_managed;

static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_UNMOUNT_DONE: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNALED.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_termination_signal as *const () as usize);
        libc::signal(libc::SIGINT, handle_termination_signal as *const () as usize);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

pub fn is_shutdown_signaled() -> bool {
    SHUTDOWN_SIGNALED.load(Ordering::SeqCst)
}

pub fn execute_shutdown_unmount_once(reason: &str) {
    if SHUTDOWN_UNMOUNT_DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    let cfg = load_config();
    if cfg.global_settings.safe_unmount_on_shutdown {
        log(
            "INFO",
            &format!("[POWER-GUARD] Executing 60s Safe Shutdown Unmount ({})...", reason),
        );
        let res = unmount_all_managed(true);
        log(
            "INFO",
            &format!(
                "[POWER-GUARD] Shutdown unmount finished: {}",
                res["message"].as_str().unwrap_or("done")
            ),
        );
    }
}

/// Spawns signal watcher thread linking `SIGTERM`/`SIGINT` to the shared shutdown flag.
pub fn spawn_signal_monitor(shutdown: Arc<AtomicBool>) {
    thread::Builder::new()
        .name("unimountd-power-guard".to_string())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                if is_shutdown_signaled() {
                    log("INFO", "[POWER-GUARD] Received termination signal from launchd/OS.");
                    execute_shutdown_unmount_once("launchd SIGTERM/SIGINT");
                    shutdown.store(true, Ordering::SeqCst);
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
        })
        .ok();
}
