//! 15-Second Periodic RW `syncfs()` Buffer Flush Watchdog & Zombie FUSE Cleaner

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use unimount_core::logging::log;
use unimount_core::mount::{cleanup_zombie_fuse_mounts, flush_active_rw_volumes};
use unimount_core::security::is_root;

/// Runs a low-overhead background watchdog:
/// - Every 15 seconds (30 ticks x 500ms): calls `flush_active_rw_volumes()` via `libc::syncfs(fd)`
///   to minimize data loss on sudden power loss.
/// - Every 60 seconds (120 ticks x 500ms): detects & detaches zombie FUSE mounts (`ENOTCONN`/`EIO`).
pub fn spawn_watchdog(shutdown: Arc<AtomicBool>) {
    if !is_root() {
        return;
    }

    thread::spawn(move || {
        log(
            "INFO",
            "[WATCHDOG] Started 15s RW syncfs() flush watchdog & 60s zombie FUSE cleaner.",
        );
        let mut ticks: u64 = 0;
        while !shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(500));
            ticks = ticks.wrapping_add(1);

            #[allow(clippy::manual_is_multiple_of)]
            if ticks % 30 == 0 {
                let _ = flush_active_rw_volumes();
            }
            #[allow(clippy::manual_is_multiple_of)]
            if ticks % 120 == 0 {
                let cleaned = cleanup_zombie_fuse_mounts();
                if cleaned > 0 {
                    log(
                        "INFO",
                        &format!("[WATCHDOG] Cleaned {} stale zombie FUSE mount(s).", cleaned),
                    );
                }
            }
        }
    });
}
