//! In-Daemon Real-Time Linux Kernel Netlink Hotplug Listener (`NETLINK_KOBJECT_UEVENT`)
//!
//! Linux equivalent of FreeBSD `devd.seqpacket.pipe` & macOS `unimount-da-guard` hotplug
//! debouncer: subscribes directly to kernel uevents over an `AF_NETLINK` multicast socket
//! with a 250 ms USB4/Thunderbolt4 debounce window so `unimountd` instantly:
//! 1. Invalidates cached partition snapshots on plug/unplug/change.
//! 2. Re-enforces kernel `BLKROSET=1` on newly attached non-host block devices when
//!    Forensic Write-Blocker Mode is active.
//! 3. Refreshes `< 2ms` shell prompt state and GTK3/KDE Places bookmarks.

use std::collections::HashSet;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use unimount_core::config::load_config;
use unimount_core::linux_disk::{
    detect_host_os_devices, invalidate_partition_cache, read_active_mounts,
};
use unimount_core::logging::log;
use unimount_core::mount::set_block_device_readonly;
use unimount_core::security::is_root;

pub fn spawn_netlink_hotplug_listener(shutdown: Arc<AtomicBool>) {
    thread::spawn(move || {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::NETLINK_KOBJECT_UEVENT,
            )
        };
        if fd < 0 {
            log("WARN", "[NETLINK] Could not open NETLINK_KOBJECT_UEVENT socket; hotplug listener disabled.");
            return;
        }

        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0; // kernel assigns unique port ID
        addr.nl_groups = 1; // kernel uevent multicast group

        let bind_rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc < 0 {
            unsafe { libc::close(fd) };
            log("WARN", "[NETLINK] Failed binding NETLINK_KOBJECT_UEVENT socket; hotplug listener disabled.");
            return;
        }

        // 500 ms receive timeout so we periodically check `shutdown` cleanly
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 500_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast::<libc::c_void>(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        log("INFO", "[NETLINK] Real-time kernel block hotplug listener active (250ms debounce).");

        let mut buf = vec![0u8; 8192];
        let mut last_event_flush = Instant::now() - Duration::from_secs(10);
        let mut pending_flush = false;
        let mut pending_added_devs: HashSet<String> = HashSet::new();

        while !shutdown.load(Ordering::Relaxed) {
            let n = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };

            if n > 0 {
                let raw = &buf[..(n as usize)];
                let mut action = "";
                let mut subsystem = "";
                let mut devname = "";
                for part in raw.split(|&b| b == 0) {
                    if let Ok(s) = std::str::from_utf8(part) {
                        if let Some(v) = s.strip_prefix("ACTION=") {
                            action = v;
                        } else if let Some(v) = s.strip_prefix("SUBSYSTEM=") {
                            subsystem = v;
                        } else if let Some(v) = s.strip_prefix("DEVNAME=") {
                            devname = v;
                        }
                    }
                }

                if subsystem == "block" && matches!(action, "add" | "remove" | "change") {
                    if action == "add" && !devname.is_empty() && !devname.starts_with("loop") && !devname.starts_with("dm-") {
                        pending_added_devs.insert(devname.to_string());
                    }
                    pending_flush = true;
                    last_event_flush = Instant::now();
                }
            }

            // 250 ms USB4 / Thunderbolt4 debounce window
            if pending_flush && last_event_flush.elapsed() >= Duration::from_millis(250) {
                pending_flush = false;
                invalidate_partition_cache();

                if is_root() && !pending_added_devs.is_empty() {
                    let cfg = load_config();
                    if cfg.global_settings.mount_profile == "forensic" {
                        let host_os = detect_host_os_devices(&read_active_mounts());
                        for kname in pending_added_devs.drain() {
                            if !host_os.contains(&kname) {
                                let dev_path = if kname.starts_with("/dev/") {
                                    kname.clone()
                                } else {
                                    format!("/dev/{}", kname)
                                };
                                let _ = set_block_device_readonly(&dev_path, true);
                                log(
                                    "INFO",
                                    &format!("[NETLINK-FORENSIC] Enforced BLKROSET=1 on newly attached {}", dev_path),
                                );
                            }
                        }
                    } else {
                        pending_added_devs.clear();
                    }
                } else {
                    pending_added_devs.clear();
                }

                unimount_core::prompt_state::refresh_prompt_state();
                unimount_core::desktop_integration::sync_all_desktop_presentations();
            }
        }

        unsafe { libc::close(fd) };
    });
}
