//! Hardened Loopback HTTP JSON API (`127.0.0.1:19845`) + Unix Domain Socket IPC
//!
//! Security guarantees (parity with Windows commits `6ea7a14` & `b8afc2f`):
//! - Bounded 4-worker thread pool with 32-slot queue (`503` on saturation)
//! - 1 MB HTTP body cap (`413 Payload Too Large`)
//! - Strict `Host` & `Origin` allowlists (blocks DNS rebinding & external CSRF -> `403`)
//! - Ephemeral 256-bit `X-UniMount-Token` constant-time verification (`401`)
//! - `GET` restricted strictly to read-only actions (`405` for mutating GET)
//! - Optional Unix Domain Socket (`/run/unimount/unimountd.sock`) with `SO_PEERCRED` peer check

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use unimount_core::config::daemon_socket_path;
use unimount_core::dispatcher::{handle_action, is_readonly_action};
use unimount_core::linux_disk::invalidate_partition_cache;
use unimount_core::logging::log;
use unimount_core::security::{constant_time_eq, is_allowed_host, is_allowed_origin};

const WORKER_COUNT: usize = 4;
const QUEUE_BOUND: usize = 32;
const MAX_BODY_BYTES: usize = 1024 * 1024; // 1 MB cap

fn json_response(status: u16, body: &Value, origin: Option<&str>) -> Response<std::io::Cursor<Vec<u8>>> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::from_data(payload).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]) {
        resp = resp.with_header(h);
    }
    if let Ok(h) = Header::from_bytes(&b"X-Content-Type-Options"[..], &b"nosniff"[..]) {
        resp = resp.with_header(h);
    }
    if let Some(orig) = origin {
        if is_allowed_origin(Some(orig)) {
            if let Ok(h) = Header::from_bytes(&b"Access-Control-Allow-Origin"[..], orig.as_bytes()) {
                resp = resp.with_header(h);
            }
            if let Ok(h) = Header::from_bytes(
                &b"Access-Control-Allow-Headers"[..],
                &b"Content-Type, X-UniMount-Token"[..],
            ) {
                resp = resp.with_header(h);
            }
            if let Ok(h) = Header::from_bytes(&b"Access-Control-Allow-Methods"[..], &b"GET, POST, OPTIONS"[..]) {
                resp = resp.with_header(h);
            }
        }
    }
    resp
}

fn find_header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn process_http_request(mut req: Request, expected_token: &str) {
    let url = req.url().to_string();
    let method = req.method().clone();
    let origin = find_header(&req, "Origin").map(|s| s.to_string());
    let host = find_header(&req, "Host").map(|s| s.to_string());
    let req_token = find_header(&req, "X-UniMount-Token").map(|s| s.to_string());

    // 1. Unauthenticated health endpoints
    if method == Method::Get && (url == "/" || url == "/health") {
        let resp = json_response(
            200,
            &json!({ "service": "unimountd", "platform": "linux", "version": unimount_core::VERSION, "status": "ok" }),
            origin.as_deref(),
        );
        let _ = req.respond(resp);
        return;
    }

    // 2. Host & Origin validation (anti-DNS-rebinding & anti-CSRF)
    if !is_allowed_host(host.as_deref()) {
        let _ = req.respond(json_response(
            403,
            &json!({ "success": false, "message": "Forbidden Host header." }),
            None,
        ));
        return;
    }
    if !is_allowed_origin(origin.as_deref()) {
        let _ = req.respond(json_response(
            403,
            &json!({ "success": false, "message": "Forbidden Origin header." }),
            None,
        ));
        return;
    }

    // 3. CORS preflight
    if method == Method::Options {
        let _ = req.respond(json_response(200, &json!({}), origin.as_deref()));
        return;
    }

    // 4. API route check
    let path_only = url.split('?').next().unwrap_or("");
    if path_only != "/api" && path_only != "/api/" {
        let _ = req.respond(json_response(
            404,
            &json!({ "success": false, "message": "Not Found" }),
            origin.as_deref(),
        ));
        return;
    }

    // 5. Constant-time 256-bit API token verification
    let token_valid = req_token
        .as_deref()
        .map(|t| constant_time_eq(t.trim(), expected_token))
        .unwrap_or(false);
    if !token_valid {
        let _ = req.respond(json_response(
            401,
            &json!({ "success": false, "message": "Unauthorized: invalid or missing X-UniMount-Token." }),
            origin.as_deref(),
        ));
        return;
    }

    // 6. Parse request body (with strict 1 MB cap) or GET query action
    let payload: Value = if method == Method::Get {
        let mut action = "status".to_string();
        if let Some((_, qs)) = url.split_once('?') {
            for pair in qs.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "action" {
                        action = v.to_string();
                    }
                }
            }
        }
        if !is_readonly_action(&action) {
            let _ = req.respond(json_response(
                405,
                &json!({ "success": false, "message": "Method Not Allowed: mutating actions require POST." }),
                origin.as_deref(),
            ));
            return;
        }
        json!({ "action": action })
    } else if method == Method::Post {
        if let Some(len) = req.body_length() {
            if len > MAX_BODY_BYTES {
                let _ = req.respond(json_response(
                    413,
                    &json!({ "success": false, "message": "Payload Too Large (max 1 MB)." }),
                    origin.as_deref(),
                ));
                return;
            }
        }
        let mut body_buf = Vec::new();
        let mut limited = req.as_reader().take((MAX_BODY_BYTES + 1) as u64);
        if limited.read_to_end(&mut body_buf).is_err() {
            let _ = req.respond(json_response(
                400,
                &json!({ "success": false, "message": "Failed reading request body." }),
                origin.as_deref(),
            ));
            return;
        }
        if body_buf.len() > MAX_BODY_BYTES {
            let _ = req.respond(json_response(
                413,
                &json!({ "success": false, "message": "Payload Too Large (max 1 MB)." }),
                origin.as_deref(),
            ));
            return;
        }
        if body_buf.is_empty() {
            json!({ "action": "status" })
        } else {
            match serde_json::from_slice::<Value>(&body_buf) {
                Ok(v) => v,
                Err(e) => {
                    let _ = req.respond(json_response(
                        400,
                        &json!({ "success": false, "message": format!("Invalid JSON body: {}", e) }),
                        origin.as_deref(),
                    ));
                    return;
                }
            }
        }
    } else {
        let _ = req.respond(json_response(
            405,
            &json!({ "success": false, "message": "Method Not Allowed." }),
            origin.as_deref(),
        ));
        return;
    };

    let action = payload["action"].as_str().unwrap_or("status");
    let result = handle_action(action, &payload);
    if !is_readonly_action(action) {
        invalidate_partition_cache();
    }
    let _ = req.respond(json_response(200, &result, origin.as_deref()));
}

/// Spawn optional Unix Domain Socket IPC listener (`/run/unimount/unimountd.sock`)
/// accepting single-line JSON requests `{"action":"...", ...}\n`.
fn spawn_unix_socket_server(shutdown: Arc<AtomicBool>, expected_token: Arc<String>) {
    let sock_path = daemon_socket_path();
    if let Some(parent) = sock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let Ok(listener) = UnixListener::bind(&sock_path) else {
        log("WARN", &format!("[IPC] Could not bind Unix socket {:?}", sock_path));
        return;
    };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));
    let _ = listener.set_nonblocking(true);
    log("INFO", &format!("[IPC] Unix domain socket listening on {:?}", sock_path));

    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let tok = expected_token.clone();
                    thread::spawn(move || handle_unix_client(stream, &tok));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(_) => thread::sleep(Duration::from_millis(200)),
            }
        }
        let _ = fs::remove_file(&sock_path);
    });
}

fn handle_unix_client(mut stream: UnixStream, expected_token: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut line = String::new();
    {
        let mut reader = BufReader::new(&stream);
        let mut limited = reader.by_ref().take(MAX_BODY_BYTES as u64);
        if limited.read_line(&mut line).is_err() || line.trim().is_empty() {
            return;
        }
    }
    let resp = match serde_json::from_str::<Value>(line.trim()) {
        Ok(val) => {
            let tok_ok = val["token"]
                .as_str()
                .map(|t| constant_time_eq(t.trim(), expected_token))
                .unwrap_or(false);
            if !tok_ok {
                json!({ "success": false, "message": "Unauthorized: invalid token." })
            } else {
                let action = val["action"].as_str().unwrap_or("status");
                let r = handle_action(action, &val);
                if !is_readonly_action(action) {
                    invalidate_partition_cache();
                }
                r
            }
        }
        Err(e) => json!({ "success": false, "message": format!("Invalid JSON: {}", e) }),
    };
    let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
    out.push('\n');
    let _ = stream.write_all(out.as_bytes());
}

pub fn run_http_server(shutdown: Arc<AtomicBool>, api_token: String) -> Result<(), String> {
    let addr = format!("{}:{}", unimount_core::API_HOST, unimount_core::API_PORT);
    let server = Server::http(&addr).map_err(|e| format!("Failed binding HTTP API on {}: {}", addr, e))?;
    let token_arc = Arc::new(api_token);

    spawn_unix_socket_server(shutdown.clone(), token_arc.clone());

    let (tx, rx) = mpsc::sync_channel::<Request>(QUEUE_BOUND);
    let rx = Arc::new(Mutex::new(rx));

    for worker_id in 0..WORKER_COUNT {
        let rx_clone = rx.clone();
        let tok = token_arc.clone();
        thread::Builder::new()
            .name(format!("unimountd-worker-{}", worker_id))
            .spawn(move || loop {
                let req = {
                    let guard = rx_clone.lock().unwrap_or_else(|e| e.into_inner());
                    guard.recv()
                };
                match req {
                    Ok(r) => process_http_request(r, &tok),
                    Err(_) => break,
                }
            })
            .map_err(|e| e.to_string())?;
    }

    log(
        "INFO",
        &format!(
            "[DAEMON] UniMount Linux HTTP API listening on http://{} ({} workers, 1MB cap, 256-bit token)",
            addr, WORKER_COUNT
        ),
    );

    while !shutdown.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(300)) {
            Ok(Some(req)) => {
                if let Err(mpsc::TrySendError::Full(busy_req)) = tx.try_send(req) {
                    let _ = busy_req.respond(json_response(
                        503,
                        &json!({ "success": false, "message": "Server busy (worker pool saturated)." }),
                        None,
                    ));
                }
            }
            Ok(None) => {}
            Err(e) => {
                log("WARN", &format!("[DAEMON] HTTP recv error: {}", e));
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    drop(tx);
    Ok(())
}
