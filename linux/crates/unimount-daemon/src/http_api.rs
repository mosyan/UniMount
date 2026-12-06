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
use std::os::unix::io::AsRawFd;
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
use unimount_core::security::{
    constant_time_eq, is_allowed_host, is_allowed_origin, is_root, resolve_authorized_gid,
    resolve_desktop_user,
};

const WORKER_COUNT: usize = 4;
const QUEUE_BOUND: usize = 32;
const MAX_BODY_BYTES: usize = 1024 * 1024; // 1 MB cap

static PROMPT_REFRESH_RUNNING: AtomicBool = AtomicBool::new(false);
static PROMPT_REFRESH_PENDING: AtomicBool = AtomicBool::new(false);

/// Coalesce prompt.state refreshes into at most one background worker thread (prevents thread bursts).
fn schedule_prompt_refresh() {
    PROMPT_REFRESH_PENDING.store(true, Ordering::SeqCst);
    if PROMPT_REFRESH_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    thread::spawn(|| {
        loop {
            PROMPT_REFRESH_PENDING.store(false, Ordering::SeqCst);
            unimount_core::prompt_state::refresh_prompt_state();
            if !PROMPT_REFRESH_PENDING.load(Ordering::SeqCst) {
                PROMPT_REFRESH_RUNNING.store(false, Ordering::SeqCst);
                if PROMPT_REFRESH_PENDING.load(Ordering::SeqCst)
                    && !PROMPT_REFRESH_RUNNING.swap(true, Ordering::SeqCst)
                {
                    continue;
                }
                break;
            }
        }
    });
}

fn percent_decode_query(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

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

fn process_http_request(mut req: Request, expected_token: &str, web_session_secret: &str) {
    let url = req.url().to_string();
    let method = req.method().clone();
    let origin = find_header(&req, "Origin").map(|s| s.to_string());
    let host = find_header(&req, "Host").map(|s| s.to_string());
    let req_token = find_header(&req, "X-UniMount-Token").map(|s| s.to_string());
    let cookie = find_header(&req, "Cookie").map(|s| s.to_string());

    // 1. Unauthenticated health endpoints
    if method == Method::Get && (url == "/" || url == "/health") {
        let resp = json_response(
            200,
            &json!({ "service": "unimountd", "platform": "linux", "version": unimount_core::VERSION, "status": "ok", "web_ui": true }),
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

    // 3. Embedded Modern Web Control Center (`GET /ui`, `GET /ui/*`, and `POST /ui/auth`)
    let (path_only, query_opt) = match url.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (url.as_str(), None),
    };
    if (method == Method::Get && (path_only == "/ui" || path_only.starts_with("/ui/")))
        || (method == Method::Post && path_only == "/ui/auth")
    {
        crate::web_ui::handle_web_ui_request(
            req,
            path_only,
            query_opt,
            cookie.as_deref(),
            expected_token,
            web_session_secret,
        );
        return;
    }

    // 4. CORS preflight
    if method == Method::Options {
        let _ = req.respond(json_response(200, &json!({}), origin.as_deref()));
        return;
    }

    // 5. API route check
    if path_only != "/api" && path_only != "/api/" {
        let _ = req.respond(json_response(
            404,
            &json!({ "success": false, "message": "Not Found" }),
            origin.as_deref(),
        ));
        return;
    }

    // 6. Constant-time authentication via `X-UniMount-Token` OR `HttpOnly` Web UI session cookie
    let token_valid = req_token
        .as_deref()
        .map(|t| constant_time_eq(t.trim(), expected_token))
        .unwrap_or(false)
        || crate::web_ui::has_valid_session_cookie(cookie.as_deref(), web_session_secret);
    if !token_valid {
        let _ = req.respond(json_response(
            401,
            &json!({ "success": false, "message": "Unauthorized: invalid or missing X-UniMount-Token." }),
            origin.as_deref(),
        ));
        return;
    }

    // 6. Parse request body (with strict 1 MB cap) or GET query params (URL-decoded)
    let payload: Value = if method == Method::Get {
        let mut map = serde_json::Map::new();
        map.insert("action".to_string(), Value::String("status".to_string()));
        if let Some((_, qs)) = url.split_once('?') {
            for pair in qs.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let dk = percent_decode_query(k);
                    let dv = percent_decode_query(v);
                    if dk == "refresh_engines" || dk == "dry_run" || dk == "lazy" {
                        map.insert(dk, Value::Bool(dv == "true" || dv == "1"));
                    } else if dk == "limit" {
                        if let Ok(n) = dv.parse::<u64>() {
                            map.insert(dk, Value::Number(n.into()));
                        }
                    } else if !dk.is_empty() {
                        map.insert(dk, Value::String(dv));
                    }
                }
            }
        }
        let action = map
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("status")
            .to_string();
        if !is_readonly_action(&action) {
            let _ = req.respond(json_response(
                405,
                &json!({ "success": false, "message": "Method Not Allowed: mutating actions require POST." }),
                origin.as_deref(),
            ));
            return;
        }
        Value::Object(map)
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
    // Mint a single-use 30s Web UI launch ticket ONLY for X-UniMount-Token authenticated callers
    if action == "issue_web_ticket" {
        let header_tok_ok = req_token
            .as_deref()
            .map(|t| constant_time_eq(t.trim(), expected_token))
            .unwrap_or(false);
        if !header_tok_ok {
            let _ = req.respond(json_response(
                401,
                &json!({ "success": false, "message": "X-UniMount-Token header required to issue Web UI ticket." }),
                origin.as_deref(),
            ));
            return;
        }
        let ticket = crate::web_ui::issue_web_ticket();
        let _ = req.respond(json_response(
            200,
            &json!({ "success": true, "ticket": ticket, "ttl_seconds": 30 }),
            origin.as_deref(),
        ));
        return;
    }
    let result = handle_action(action, &payload);
    if !is_readonly_action(action) {
        invalidate_partition_cache();
        schedule_prompt_refresh();
    }
    let _ = req.respond(json_response(200, &result, origin.as_deref()));
}

fn peer_has_supplementary_gid(pid: i32, target_gid: u32) -> bool {
    if pid <= 0 {
        return false;
    }
    let Ok(status) = fs::read_to_string(format!("/proc/{}/status", pid)) else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            return rest
                .split_whitespace()
                .filter_map(|s| s.parse::<u32>().ok())
                .any(|g| g == target_gid);
        }
    }
    false
}

/// Verify Unix domain socket peer credentials using Linux `SO_PEERCRED`.
/// Permits root (`uid == 0`), the active desktop user, or members of the authorized `unimount`/desktop GID
/// (checking both primary GID and supplementary `Groups:` from `/proc/<pid>/status`).
fn verify_unix_peer_cred(stream: &UnixStream, desktop_uid: u32, auth_gid: Option<u32>) -> Result<(u32, u32), String> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len as *mut libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err("SO_PEERCRED failed".to_string());
    }
    let my_uid = unsafe { libc::geteuid() };
    let allowed = cred.uid == 0
        || cred.uid == my_uid
        || (desktop_uid >= 1000 && cred.uid == desktop_uid)
        || auth_gid
            .map(|g| cred.gid == g || peer_has_supplementary_gid(cred.pid, g))
            .unwrap_or(false);
    if allowed {
        Ok((cred.uid, cred.gid))
    } else {
        Err(format!("Forbidden Unix peer uid={} gid={}", cred.uid, cred.gid))
    }
}

/// Spawn optional Unix Domain Socket IPC listener (`/run/unimount/unimountd.sock`)
/// accepting single-line JSON requests `{"action":"...", ...}\n` with strict `0o660` permissions,
/// `SO_PEERCRED` verification, and a bounded 4-worker pool (no unbounded thread spawning).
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

    let (desktop_uid, _, _, _) = resolve_desktop_user();
    let auth_gid = resolve_authorized_gid();
    let mode = if auth_gid.is_some() { 0o660 } else { 0o600 };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(mode));
    if is_root() {
        if let Some(gid) = auth_gid {
            if let Ok(cpath) = std::ffi::CString::new(sock_path.to_string_lossy().as_bytes()) {
                unsafe {
                    libc::chown(cpath.as_ptr(), 0, gid);
                }
            }
        }
    }

    let _ = listener.set_nonblocking(true);
    log(
        "INFO",
        &format!(
            "[IPC] Hardened Unix domain socket listening on {:?} (mode {:o}, SO_PEERCRED + {} workers)",
            sock_path, mode, WORKER_COUNT
        ),
    );

    let (tx, rx) = mpsc::sync_channel::<UnixStream>(16);
    let rx = Arc::new(Mutex::new(rx));
    for wid in 0..WORKER_COUNT {
        let rx_c = rx.clone();
        let tok_c = expected_token.clone();
        let _ = thread::Builder::new()
            .name(format!("unimountd-ipc-{}", wid))
            .spawn(move || loop {
                let conn = {
                    let g = rx_c.lock().unwrap_or_else(|e| e.into_inner());
                    g.recv()
                };
                match conn {
                    Ok(stream) => handle_unix_client(stream, &tok_c, desktop_uid, auth_gid),
                    Err(_) => break,
                }
            });
    }

    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Err(mpsc::TrySendError::Full(mut busy_stream)) = tx.try_send(stream) {
                        let _ = busy_stream.write_all(
                            b"{\"success\":false,\"message\":\"IPC worker pool busy.\"}\n",
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(_) => thread::sleep(Duration::from_millis(200)),
            }
        }
        drop(tx);
        let _ = fs::remove_file(&sock_path);
    });
}

fn handle_unix_client(mut stream: UnixStream, expected_token: &str, desktop_uid: u32, auth_gid: Option<u32>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    if let Err(reason) = verify_unix_peer_cred(&stream, desktop_uid, auth_gid) {
        let resp = json!({ "success": false, "message": format!("Unauthorized: {}", reason) });
        let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
        out.push('\n');
        let _ = stream.write_all(out.as_bytes());
        return;
    }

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
                    schedule_prompt_refresh();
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
    let web_secret_arc = Arc::new(crate::web_ui::generate_web_session_secret());

    spawn_unix_socket_server(shutdown.clone(), token_arc.clone());

    let (tx, rx) = mpsc::sync_channel::<Request>(QUEUE_BOUND);
    let rx = Arc::new(Mutex::new(rx));

    for worker_id in 0..WORKER_COUNT {
        let rx_clone = rx.clone();
        let tok = token_arc.clone();
        let wsec = web_secret_arc.clone();
        thread::Builder::new()
            .name(format!("unimountd-worker-{}", worker_id))
            .spawn(move || loop {
                let req = {
                    let guard = rx_clone.lock().unwrap_or_else(|e| e.into_inner());
                    guard.recv()
                };
                match req {
                    Ok(r) => process_http_request(r, &tok, &wsec),
                    Err(_) => break,
                }
            })
            .map_err(|e| e.to_string())?;
    }

    log(
        "INFO",
        &format!(
            "[DAEMON] UniMount Linux HTTP API + Embedded Web UI listening on http://{}/ui/ ({} workers, 1MB cap, 256-bit token)",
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
