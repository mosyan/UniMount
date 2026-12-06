//! Real-Time Linux Kernel `/dev/kmsg` Storage Panic Watcher
//!
//! Reads `/dev/kmsg` in non-blocking mode (zero subprocesses, zero CPU spin) to catch
//! hidden storage errors (USB UAS controller resets, EXT4/Btrfs/XFS corruption, I/O
//! bad-sector errors, NVMe resets) and translate them into human-readable alerts.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use unimount_core::forensics::{parse_kmsg_storage_line, record_storage_alert};
use unimount_core::logging::log;
use unimount_core::security::is_root;

pub fn spawn_kmsg_watcher(shutdown: Arc<AtomicBool>) {
    if !is_root() {
        return;
    }

    thread::spawn(move || {
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/kmsg")
        {
            Ok(file) => file,
            Err(e) => {
                log(
                    "WARN",
                    &format!("[KMSG] Cannot open /dev/kmsg ({}); kernel storage panic watcher disabled.", e),
                );
                return;
            }
        };
        // Jump to current kernel ring-buffer tail so we monitor live runtime anomalies
        let _ = f.seek(SeekFrom::End(0));
        log("INFO", "[KMSG] Started real-time kernel /dev/kmsg storage panic watcher.");

        let mut buf = [0u8; 4096];
        while !shutdown.load(Ordering::Relaxed) {
            match f.read(&mut buf) {
                Ok(n) if n > 0 => {
                    let line = String::from_utf8_lossy(&buf[..n]);
                    if let Some(alert) = parse_kmsg_storage_line(&line) {
                        log(
                            "WARN",
                            &format!("[KMSG-ALERT] [{}] {}: {}", alert.category, alert.summary, alert.raw_line),
                        );
                        record_storage_alert(alert);
                    }
                }
                Ok(_) => thread::sleep(Duration::from_millis(500)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(500));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted || e.raw_os_error() == Some(libc::EPIPE) => {
                    // EPIPE happens if kernel ring buffer wrapped; keep reading cleanly
                    thread::sleep(Duration::from_millis(500));
                }
                Err(e) => {
                    log("WARN", &format!("[KMSG] Stopping watcher after permanent read error: {}", e));
                    break;
                }
            }
        }
    });
}
