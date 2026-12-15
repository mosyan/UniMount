//! Real-Time Foreign-OS Mutation Audit Ring Buffer (`fanotify` `FAN_MARK_MOUNT`)
//!
//! Linux kernel-grade equivalent of macOS `FSEvents` Foreign-OS Mutation Audit:
//! tracks live writes (`FAN_CLOSE_WRITE` / `FAN_MODIFY`) made by host processes to
//! UniMount-mounted foreign OS partitions (Windows NTFS, macOS APFS/HFS+, FreeBSD UFS2)
//! in a bounded 500-event ring buffer recording timestamp, PID, process name, and file path.

use crate::logging::log;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::mem;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_MUTATION_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignMutationEvent {
    pub timestamp: String,
    pub pid: i32,
    pub process: String,
    pub path: String,
    pub mask: String,
}

static FANOTIFY_FD: AtomicI32 = AtomicI32::new(-1);
static WATCHED_MOUNTS: Mutex<Option<HashSet<String>>> = Mutex::new(None);
static MUTATION_RING: Mutex<Option<VecDeque<ForeignMutationEvent>>> = Mutex::new(None);

/// Record a mutation event into the bounded 500-entry ring buffer.
pub fn record_mutation_event(pid: i32, process: String, path: String, mask: String) {
    let ev = ForeignMutationEvent {
        timestamp: Utc::now().to_rfc3339(),
        pid,
        process,
        path,
        mask,
    };
    if let Ok(mut guard) = MUTATION_RING.lock() {
        let q = guard.get_or_insert_with(|| VecDeque::with_capacity(MAX_MUTATION_EVENTS));
        if q.len() >= MAX_MUTATION_EVENTS {
            q.pop_front();
        }
        q.push_back(ev);
    }
}

pub fn list_mutation_events(limit: usize) -> Value {
    let lim = limit.clamp(1, MAX_MUTATION_EVENTS);
    let events: Vec<ForeignMutationEvent> = MUTATION_RING
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|q| {
                q.iter()
                    .rev()
                    .take(lim)
                    .cloned()
                    .collect::<Vec<_>>()
            })
        })
        .unwrap_or_default();
    let watched: Vec<String> = WATCHED_MOUNTS
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.iter().cloned().collect()))
        .unwrap_or_default();
    let active = FANOTIFY_FD.load(Ordering::Relaxed) >= 0;
    json!({
        "success": true,
        "active": active,
        "watched_mounts": watched,
        "count": events.len(),
        "events": events,
    })
}

pub fn mutation_event_count() -> usize {
    MUTATION_RING
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|q| q.len()))
        .unwrap_or(0)
}

pub fn clear_mutation_events() -> Value {
    if let Ok(mut guard) = MUTATION_RING.lock() {
        if let Some(q) = guard.as_mut() {
            q.clear();
        }
    }
    json!({ "success": true, "message": "Cleared Foreign-OS mutation audit ring buffer." })
}

/// Start monitoring a mounted foreign OS partition mount point with `fanotify_mark(FAN_MARK_MOUNT)`.
pub fn watch_mount_point(mount_point: &str) -> bool {
    let fd = FANOTIFY_FD.load(Ordering::Relaxed);
    if fd < 0 || mount_point.is_empty() {
        return false;
    }
    let Ok(cpath) = CString::new(mount_point) else {
        return false;
    };
    let rc = unsafe {
        libc::fanotify_mark(
            fd,
            libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
            libc::FAN_CLOSE_WRITE,
            libc::AT_FDCWD,
            cpath.as_ptr(),
        )
    };
    if rc == 0 {
        if let Ok(mut g) = WATCHED_MOUNTS.lock() {
            g.get_or_insert_with(HashSet::new)
                .insert(mount_point.to_string());
        }
        true
    } else {
        false
    }
}

/// Stop monitoring a mount point prior to unmount.
pub fn unwatch_mount_point(mount_point: &str) {
    let fd = FANOTIFY_FD.load(Ordering::Relaxed);
    if fd >= 0 && !mount_point.is_empty() {
        if let Ok(cpath) = CString::new(mount_point) {
            unsafe {
                libc::fanotify_mark(
                    fd,
                    libc::FAN_MARK_REMOVE | libc::FAN_MARK_MOUNT,
                    libc::FAN_CLOSE_WRITE,
                    libc::AT_FDCWD,
                    cpath.as_ptr(),
                );
            }
        }
    }
    if let Ok(mut g) = WATCHED_MOUNTS.lock() {
        if let Some(set) = g.as_mut() {
            set.remove(mount_point);
        }
    }
}

/// Spawn the background `fanotify` reader inside `unimountd` (requires CAP_SYS_ADMIN / root).
pub fn spawn_fanotify_auditor(shutdown: Arc<AtomicBool>) {
    if !crate::security::is_root() {
        return;
    }
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLOEXEC | libc::FAN_CLASS_NOTIF | libc::FAN_NONBLOCK,
            (libc::O_RDONLY | libc::O_LARGEFILE) as u32,
        )
    };
    if fd < 0 {
        log("WARN", "[FANOTIFY] fanotify_init unavailable on this kernel/container; foreign-OS mutation audit disabled.");
        return;
    }
    FANOTIFY_FD.store(fd, Ordering::Relaxed);
    log("INFO", "[FANOTIFY] Real-time Foreign-OS Mutation Audit ring buffer active (500 events).");

    thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        let meta_size = mem::size_of::<libc::fanotify_event_metadata>();

        while !shutdown.load(Ordering::Relaxed) {
            let n = unsafe {
                libc::read(
                    fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n <= 0 {
                thread::sleep(Duration::from_millis(250));
                continue;
            }
            let total = n as usize;
            let mut off = 0usize;
            while off + meta_size <= total {
                let meta: libc::fanotify_event_metadata = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(off).cast::<libc::fanotify_event_metadata>(),
                    )
                };
                if meta.event_len as usize == 0 || off + (meta.event_len as usize) > total {
                    break;
                }
                if meta.fd >= 0 {
                    let path = fs::read_link(format!("/proc/self/fd/{}", meta.fd))
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| "<unknown>".to_string());
                    unsafe { libc::close(meta.fd) };

                    let proc_name = fs::read_to_string(format!("/proc/{}/comm", meta.pid))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| format!("pid:{}", meta.pid));
                    let mask_str = if (meta.mask & libc::FAN_CLOSE_WRITE) != 0 {
                        "CLOSE_WRITE"
                    } else {
                        "MODIFY"
                    };
                    record_mutation_event(meta.pid, proc_name, path, mask_str.to_string());
                }
                off += meta.event_len as usize;
            }
        }

        FANOTIFY_FD.store(-1, Ordering::Relaxed);
        unsafe { libc::close(fd) };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mutation_ring_buffer_bounded() {
        let _ = clear_mutation_events();
        for i in 0..10 {
            record_mutation_event(
                1000 + i,
                "testproc".to_string(),
                format!("/run/media/user/Win/file{}.txt", i),
                "CLOSE_WRITE".to_string(),
            );
        }
        let res = list_mutation_events(5);
        assert_eq!(res["count"].as_u64(), Some(5));
        assert_eq!(res["events"][0]["pid"].as_i64(), Some(1009));
        let _ = clear_mutation_events();
    }
}
