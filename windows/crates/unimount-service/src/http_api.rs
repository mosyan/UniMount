//! Hardened Local HTTP JSON API Server on `http://127.0.0.1:19845/api`
//!
//! Security & Concurrency Controls:
//! - Loopback-only bind (`127.0.0.1:19845`) with strict `Host` & `Origin` validation
//! - Mandatory 256-bit `X-UniMount-Token` bearer header (constant-time verified)
//! - Bounded 4-worker thread pool so slow disk/WHPX operations never block `/api/status`
//! - Strict 1 MB maximum request body limit (`413 Payload Too Large` on overflow)
//! - Cleans up ephemeral `api.token` & `unimountd.pid` on clean shutdown

use serde_json::{json, Value};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};
use unimount_core::config::daemon_pid_path;
use unimount_core::dispatcher::handle_action;
use unimount_core::engines::is_elevated;
use unimount_core::logging::log;
use unimount_core::mount::{
    flush_active_rw_volumes, mount_all_configured, recover_from_unclean_shutdown,
};
use unimount_core::security::{
    clear_api_token, constant_time_eq, generate_and_store_api_token, is_allowed_origin,
};
use unimount_core::win32_disk::invalidate_status_cache;
use unimount_core::{API_HOST, API_PORT};

const MAX_BODY_BYTES: u64 = 1_048_576; // 1 MB hard cap
const WORKER_COUNT: usize = 4;
const QUEUE_CAPACITY: usize = 32;

fn mk_header(name: &[u8], val: &[u8]) -> Option<Header> {
    Header::from_bytes(name, val).ok()
}

fn is_allowed_host(host: Option<&str>) -> bool {
    match host.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(h) => {
            let low = h.to_ascii_lowercase();
            low == format!("127.0.0.1:{}", API_PORT)
                || low == format!("localhost:{}", API_PORT)
                || low == "127.0.0.1"
                || low == "localhost"
        }
    }
}

fn send_json(
    req: tiny_http::Request,
    status: u16,
    origin_hdr: Option<&str>,
    body: String,
) {
    let mut resp = Response::from_string(body).with_status_code(status);
    if let Some(h) = mk_header(b"Content-Type", b"application/json; charset=utf-8") {
        resp = resp.with_header(h);
    }
    if let Some(orig) = origin_hdr {
        if is_allowed_origin(Some(orig)) {
            if let Some(h) = mk_header(b"Access-Control-Allow-Origin", orig.as_bytes()) {
                resp = resp.with_header(h);
            }
        }
    }
    if let Some(h) = mk_header(b"Access-Control-Allow-Methods", b"GET, POST, OPTIONS") {
        resp = resp.with_header(h);
    }
    if let Some(h) = mk_header(b"Access-Control-Allow-Headers", b"Content-Type, X-UniMount-Token") {
        resp = resp.with_header(h);
    }
    let _ = req.respond(resp);
}

fn process_request(mut req: tiny_http::Request, api_token: &str) {
    let url = req.url().to_string();
    let method = req.method().clone();
    let path = url.split('?').next().unwrap_or(&url);

    let host_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .map(|h| h.value.as_str().to_string());
    let origin_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Origin"))
        .map(|h| h.value.as_str().to_string());
    let token_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("X-UniMount-Token"))
        .map(|h| h.value.as_str().to_string());

    if !is_allowed_host(host_hdr.as_deref()) {
        log("WARN", &format!("[SECURITY] Blocked invalid Host header: {:?}", host_hdr));
        send_json(
            req,
            403,
            origin_hdr.as_deref(),
            r#"{"success":false,"message":"Forbidden Host"}"#.to_string(),
        );
        return;
    }

    // Block cross-origin requests from external websites (CSRF protection)
    if !is_allowed_origin(origin_hdr.as_deref()) {
        log(
            "WARN",
            &format!(
                "[SECURITY] Blocked unauthorized cross-origin request from {:?}",
                origin_hdr
            ),
        );
        send_json(
            req,
            403,
            origin_hdr.as_deref(),
            r#"{"success":false,"message":"Forbidden Origin"}"#.to_string(),
        );
        return;
    }

    if method == Method::Options {
        send_json(req, 200, origin_hdr.as_deref(), "{}".to_string());
        return;
    }

    if path == "/" || path == "/health" {
        send_json(
            req,
            200,
            origin_hdr.as_deref(),
            r#"{"service":"unimountd","status":"ok"}"#.to_string(),
        );
        return;
    }

    if path == "/api" || path == "/api/" {
        // Enforce 256-bit local bearer token authentication
        let authorized = token_hdr
            .as_deref()
            .map(|t| constant_time_eq(t.trim(), api_token))
            .unwrap_or(false);
        if !authorized {
            log("WARN", "[SECURITY] Rejected /api call with missing or invalid X-UniMount-Token");
            send_json(
                req,
                401,
                origin_hdr.as_deref(),
                r#"{"success":false,"message":"Unauthorized: valid X-UniMount-Token required"}"#.to_string(),
            );
            return;
        }

        // Enforce 1 MB body cap (`413 Payload Too Large` on overflow)
        let mut raw_bytes = Vec::new();
        if let Err(e) = req
            .as_reader()
            .take(MAX_BODY_BYTES + 1)
            .read_to_end(&mut raw_bytes)
        {
            send_json(
                req,
                400,
                origin_hdr.as_deref(),
                serde_json::to_string(&json!({ "success": false, "message": format!("Invalid request stream: {}", e) }))
                    .unwrap_or_else(|_| "{}".to_string()),
            );
            return;
        }
        if raw_bytes.len() as u64 > MAX_BODY_BYTES {
            send_json(
                req,
                413,
                origin_hdr.as_deref(),
                r#"{"success":false,"message":"Payload Too Large (max 1 MB)"}"#.to_string(),
            );
            return;
        }

        let body_str = String::from_utf8_lossy(&raw_bytes);
        let payload: Value = if body_str.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str(&body_str) {
                Ok(v) => v,
                Err(e) => {
                    send_json(
                        req,
                        400,
                        origin_hdr.as_deref(),
                        serde_json::to_string(&json!({ "success": false, "message": format!("Invalid JSON body: {}", e) }))
                            .unwrap_or_else(|_| "{}".to_string()),
                    );
                    return;
                }
            }
        };

        let action = query_param(&url, "action")
            .or_else(|| {
                payload
                    .get("action")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "status".to_string());

        let is_read_only = matches!(
            action.as_str(),
            "status"
                | "health"
                | "lsof"
                | "locks"
                | "logs"
                | "install_job_status"
                | "install_jobs_list"
                | "check_mount_prereqs"
        );
        if method == Method::Get && !is_read_only {
            send_json(
                req,
                405,
                origin_hdr.as_deref(),
                r#"{"success":false,"message":"Method Not Allowed: POST required for mutating actions"}"#.to_string(),
            );
            return;
        }

        let response_data = handle_action(&action, &payload);
        if !is_read_only {
            invalidate_status_cache();
        }

        let body = serde_json::to_string(&response_data).unwrap_or_else(|_| "{}".to_string());
        send_json(req, 200, origin_hdr.as_deref(), body);
    } else {
        send_json(
            req,
            404,
            origin_hdr.as_deref(),
            r#"{"success":false,"message":"Not Found"}"#.to_string(),
        );
    }
}

#[cfg(windows)]
fn bind_exclusive_loopback(port: u16) -> Result<std::net::TcpListener, String> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, htons, listen, setsockopt, socket, socklen_t, WSAStartup, AF_INET,
        INADDR_LOOPBACK, INVALID_SOCKET, SOCKADDR_IN, SOCKET_ERROR, SOCK_STREAM, SOL_SOCKET,
        SO_EXCLUSIVEADDRUSE, WSADATA,
    };

    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        let rc = WSAStartup(0x0202, &mut wsa);
        if rc != 0 {
            return Err(format!("WSAStartup failed with code {}", rc));
        }

        let sock = socket(AF_INET as i32, SOCK_STREAM, 0);
        if sock == INVALID_SOCKET {
            return Err("WinSock socket() failed".to_string());
        }

        let excl: i32 = 1;
        if setsockopt(
            sock,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&excl as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        ) == SOCKET_ERROR
        {
            closesocket(sock);
            return Err("setsockopt(SO_EXCLUSIVEADDRUSE) failed".to_string());
        }

        let mut sa: SOCKADDR_IN = std::mem::zeroed();
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.S_un.S_addr = u32::to_be(INADDR_LOOPBACK);

        if bind(
            sock,
            (&sa as *const SOCKADDR_IN).cast(),
            std::mem::size_of::<SOCKADDR_IN>() as socklen_t,
        ) == SOCKET_ERROR
        {
            closesocket(sock);
            return Err(format!("WinSock bind(127.0.0.1:{}) failed", port));
        }

        if listen(sock, 128) == SOCKET_ERROR {
            closesocket(sock);
            return Err(format!("WinSock listen(127.0.0.1:{}) failed", port));
        }

        Ok(std::net::TcpListener::from_raw_socket(sock as _))
    }
}

pub fn run_http_server(shutdown_flag: Arc<AtomicBool>, run_boot_mount: bool) -> Result<(), String> {
    let addr = format!("{}:{}", API_HOST, API_PORT);
    #[cfg(windows)]
    let server = {
        let listener = bind_exclusive_loopback(API_PORT)
            .map_err(|e| format!("Gagal bind HTTP API (SO_EXCLUSIVEADDRUSE) di {}: {}", addr, e))?;
        Server::from_listener(listener, None)
            .map_err(|e| format!("Gagal inisialisasi HTTP server di {}: {}", addr, e))?
    };
    #[cfg(not(windows))]
    let server = Server::http(&addr)
        .map_err(|e| format!("Gagal bind HTTP API di {}: {}", addr, e))?;

    let api_token = Arc::new(generate_and_store_api_token());

    log("INFO", "=================================================================");
    log(
        "INFO",
        &format!(
            "UniMount Windows Daemon (unimountd) dimulai (PID: {}, Elevated/SYSTEM: {}, TokenAuth: ON)",
            std::process::id(),
            is_elevated()
        ),
    );
    log("INFO", "=================================================================");

    let role = if is_elevated() { "system" } else { "user" };
    let pid_content = format!(
        "{}\n{}\n{}",
        std::process::id(),
        role,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    );
    let _ = unimount_core::config::atomic_write(&daemon_pid_path(), &pid_content);

    if is_elevated() {
        recover_from_unclean_shutdown();
    }

    if run_boot_mount && is_elevated() {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(2));
            let res = mount_all_configured(true);
            log(
                "INFO",
                &format!(
                    "[BOOT-MOUNT] {}",
                    res["message"].as_str().unwrap_or("Completed.")
                ),
            );
        });
    }

    // Periodic R/W buffer flush watchdog (every 15s) to minimize dirty cache loss on sudden power cut
    let flush_flag = Arc::clone(&shutdown_flag);
    let flush_handle = is_elevated().then(|| {
        std::thread::spawn(move || {
            let mut ticks = 0u32;
            while !flush_flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
                if flush_flag.load(Ordering::SeqCst) {
                    break;
                }
                ticks += 1;
                if ticks >= 30 {
                    ticks = 0;
                    flush_active_rw_volumes();
                }
            }
        })
    });

    let (tx, rx) = mpsc::sync_channel::<tiny_http::Request>(QUEUE_CAPACITY);
    let shared_rx = Arc::new(Mutex::new(rx));
    let mut workers = Vec::with_capacity(WORKER_COUNT);
    for _ in 0..WORKER_COUNT {
        let rx_clone = Arc::clone(&shared_rx);
        let tok_clone = Arc::clone(&api_token);
        workers.push(std::thread::spawn(move || loop {
            let next_req = {
                let Ok(guard) = rx_clone.lock() else {
                    break;
                };
                guard.recv()
            };
            match next_req {
                Ok(req) => process_request(req, &tok_clone),
                Err(_) => break,
            }
        }));
    }

    log(
        "INFO",
        &format!(
            "unimountd API aktif di http://{}/api (Token-Protected, {} workers)",
            addr, WORKER_COUNT
        ),
    );

    while !shutdown_flag.load(Ordering::SeqCst) {
        match server.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(req)) => {
                if let Err(mpsc::TrySendError::Full(rejected)) = tx.try_send(req) {
                    send_json(
                        rejected,
                        503,
                        None,
                        r#"{"success":false,"message":"Daemon busy — retry shortly"}"#.to_string(),
                    );
                }
            }
            Ok(None) => continue,
            Err(e) => {
                log("WARN", &format!("HTTP recv error: {}", e));
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    drop(tx);
    if let Some(fh) = flush_handle {
        let _ = fh.join();
    }
    for w in workers {
        let _ = w.join();
    }
    clear_api_token();
    let _ = std::fs::remove_file(daemon_pid_path());
    log("INFO", "unimountd berhenti dengan bersih (Exit 0).");
    Ok(())
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let (_, q) = url.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{is_allowed_host, query_param};

    #[test]
    fn allowed_host_accepts_loopback_and_rejects_rebinding() {
        assert!(is_allowed_host(None));
        assert!(is_allowed_host(Some("127.0.0.1:19845")));
        assert!(is_allowed_host(Some("localhost:19845")));
        assert!(is_allowed_host(Some("127.0.0.1")));
        assert!(is_allowed_host(Some("LOCALHOST")));
        assert!(!is_allowed_host(Some("evil.example.com:19845")));
        assert!(!is_allowed_host(Some("192.168.1.50:19845")));
    }

    #[test]
    fn query_param_parses_values() {
        assert_eq!(query_param("/state.js?callback=cb1&foo=bar", "callback"), Some("cb1".to_string()));
        assert_eq!(query_param("/api", "callback"), None);
    }
}
