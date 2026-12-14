//! UniMount BSD Family Privileged Daemon (`unimountd`)

mod http_api;
mod web_ui;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use unimount_core::config::{atomic_write_mode, daemon_pid_path, load_config};
use unimount_core::logging::log;
use unimount_core::mount::{mount_all_enabled, unmount_all_managed};
use unimount_core::security::{clear_api_token, generate_and_store_api_token};
use unimount_core::{detect_bsd_flavor, is_root, VERSION};

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_signal as *const () as libc::sighandler_t);
    }
}

fn main() {
    for arg in std::env::args().skip(1) {
        if arg == "--version" || arg == "-V" {
            println!("unimountd {} (BSD Family: {})", VERSION, detect_bsd_flavor().as_str());
            return;
        }
    }

    install_signal_handlers();

    let pid_path = daemon_pid_path();
    let role = if is_root() { "root" } else { "user" };
    let _ = atomic_write_mode(
        &pid_path,
        &format!("{}\n{}\n", std::process::id(), role),
        0o644,
    );

    let api_token = generate_and_store_api_token();

    // Optional boot auto-mount when running as root daemon
    let cfg = load_config();
    if is_root() && cfg.global_settings.auto_mount_on_boot {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let res = mount_all_enabled();
            unimount_core::mount::sync_desktop_bookmarks();
            log("INFO", &format!("Boot auto-mount result: {}", res["message"].as_str().unwrap_or("")));
        });
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_watcher = shutdown.clone();
    std::thread::spawn(move || {
        while !SHUTDOWN_FLAG.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        shutdown_watcher.store(true, Ordering::SeqCst);
    });

    // FreeBSD real-time zero-polling hotplug watcher via /var/run/devd.seqpacket.pipe
    #[cfg(target_os = "freebsd")]
    {
        let devd_stop = shutdown.clone();
        std::thread::spawn(move || {
            run_devd_seqpacket_listener(devd_stop);
        });
    }

    if let Err(e) = http_api::run_http_server(shutdown, api_token) {
        log("ERROR", &format!("unimountd HTTP server error: {}", e));
    }

    let cfg_exit = load_config();
    if is_root() && cfg_exit.global_settings.safe_unmount_on_shutdown {
        log("INFO", "Shutdown guard: syncing and unmounting managed BSD volumes...");
        let _ = unmount_all_managed();
    }

    clear_api_token();
    let _ = std::fs::remove_file(&pid_path);
    log("INFO", "unimountd exited cleanly.");
}

#[cfg(target_os = "freebsd")]
fn run_devd_seqpacket_listener(stop: Arc<AtomicBool>) {
    use std::ffi::CString;
    let sock_path = "/var/run/devd.seqpacket.pipe";
    if !std::path::Path::new(sock_path).exists() {
        return;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0) };
    if fd < 0 {
        return;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if let Ok(cpath) = CString::new(sock_path) {
        let bytes = cpath.as_bytes_with_nul();
        for (i, &b) in bytes.iter().enumerate() {
            if i < addr.sun_path.len() {
                addr.sun_path[i] = b as libc::c_char;
            }
        }
    }
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        unsafe { libc::close(fd) };
        return;
    }
    log("INFO", "Connected to FreeBSD real-time devd socket (/var/run/devd.seqpacket.pipe).");
    let mut tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &mut tv as *mut libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut buf = [0u8; 2048];
    while !stop.load(Ordering::Relaxed) {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n > 0 {
            let msg = String::from_utf8_lossy(&buf[..n as usize]);
            if msg.contains("system=DEVFS") || msg.contains("system=GEOM") {
                if msg.contains("type=CREATE") || msg.contains("type=DESTROY") || msg.contains("type=MEDIACHANGE") {
                    log("INFO", &format!("devd hotplug event: {}", msg.trim()));
                    unimount_core::mount::sync_desktop_bookmarks();
                }
            }
        }
    }
    unsafe { libc::close(fd) };
}
