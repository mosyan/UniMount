//! Hardened Loopback HTTP JSON API (`127.0.0.1:19845`) + BSD Unix Domain Socket (`getpeereid`)

use crate::web_ui::{handle_web_ui, has_valid_session_cookie, mint_login_ticket};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server};
use unimount_core::config::daemon_socket_path;
use unimount_core::dispatcher::dispatch_action;
use unimount_core::logging::log;
use unimount_core::security::{
    constant_time_eq, is_allowed_host, is_allowed_origin, resolve_authorized_gid,
};
use unimount_core::{API_HOST, API_PORT};

const MAX_BODY_BYTES: usize = 1024 * 1024;

fn send_json(req: Request, status: u16, origin: Option<&str>, body: String) {
    let mut resp = Response::from_string(body).with_status_code(status);
    if let Ok(h) = Header::from_bytes("Content-Type", "application/json; charset=utf-8") {
        resp.add_header(h);
    }
    if let Ok(h) = Header::from_bytes("X-Content-Type-Options", "nosniff") {
        resp.add_header(h);
    }
    if let Some(orig) = origin {
        if is_allowed_origin(Some(orig)) {
            if let Ok(h) = Header::from_bytes("Access-Control-Allow-Origin", orig) {
                resp.add_header(h);
            }
        }
    }
    if let Ok(h) = Header::from_bytes("Access-Control-Allow-Methods", "GET, POST, OPTIONS") {
        resp.add_header(h);
    }
    if let Ok(h) = Header::from_bytes(
        "Access-Control-Allow-Headers",
        "Content-Type, X-UniMount-Token",
    ) {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
}

fn handle_http_request(mut req: Request, api_token: &str) {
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
        .map(|h| h.value.as_str().trim().to_string());
    let cookie_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Cookie"))
        .map(|h| h.value.as_str().to_string());

    if !is_allowed_host(host_hdr.as_deref()) {
        send_json(
            req,
            403,
            None,
            r#"{"success":false,"message":"Forbidden Host header."}"#.to_string(),
        );
        return;
    }
    if !is_allowed_origin(origin_hdr.as_deref()) {
        send_json(
            req,
            403,
            None,
            r#"{"success":false,"message":"Forbidden Origin header."}"#.to_string(),
        );
        return;
    }

    if *req.method() == Method::Options {
        send_json(req, 200, origin_hdr.as_deref(), "{}".to_string());
        return;
    }

    let raw_url = req.url().to_string();
    let (url_path, query) = raw_url.split_once('?').unwrap_or((raw_url.as_str(), ""));

    if url_path == "/" || url_path.starts_with("/ui") {
        let path = if url_path == "/" { "/ui/" } else { url_path };
        handle_web_ui(req, path, query, api_token);
        return;
    }

    if url_path == "/api/web-ticket" {
        let tok_ok = token_hdr
            .as_deref()
            .map(|t| constant_time_eq(t, api_token))
            .unwrap_or(false);
        if !tok_ok {
            send_json(
                req,
                401,
                origin_hdr.as_deref(),
                r#"{"success":false,"message":"Unauthorized."}"#.to_string(),
            );
            return;
        }
        let ticket = mint_login_ticket();
        let body = json!({
            "success": true,
            "ticket": ticket,
            "url": format!("http://{}:{}/ui/auth?ticket={}", API_HOST, API_PORT, ticket)
        })
        .to_string();
        send_json(req, 200, origin_hdr.as_deref(), body);
        return;
    }

    if url_path == "/api" {
        let authed = token_hdr
            .as_deref()
            .map(|t| constant_time_eq(t, api_token))
            .unwrap_or(false)
            || has_valid_session_cookie(cookie_hdr.as_deref());
        if !authed {
            send_json(
                req,
                401,
                origin_hdr.as_deref(),
                r#"{"success":false,"message":"Unauthorized: missing or invalid X-UniMount-Token."}"#
                    .to_string(),
            );
            return;
        }

        let mut buf = Vec::new();
        let mut limited = req.as_reader().take((MAX_BODY_BYTES + 1) as u64);
        if limited.read_to_end(&mut buf).is_err() || buf.len() > MAX_BODY_BYTES {
            send_json(
                req,
                413,
                origin_hdr.as_deref(),
                r#"{"success":false,"message":"Request body exceeds 1 MiB limit."}"#.to_string(),
            );
            return;
        }

        let payload: Value = if buf.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&buf).unwrap_or_else(|_| json!({}))
        };
        let action = payload["action"].as_str().unwrap_or("status");

        if *req.method() == Method::Get
            && !matches!(
                action,
                "status"
                    | "health"
                    | "lsof"
                    | "locks"
                    | "logs"
                    | "doctor"
                    | "inspect_image"
                    | "install_job_status"
                    | "install_jobs_list"
                    | "check_mount_prereqs"
            )
        {
            send_json(
                req,
                405,
                origin_hdr.as_deref(),
                format!(
                    r#"{{"success":false,"message":"Action '{}' requires HTTP POST."}}"#,
                    action
                ),
            );
            return;
        }

        let result = dispatch_action(action, &payload);
        send_json(req, 200, origin_hdr.as_deref(), result.to_string());
        return;
    }

    send_json(
        req,
        404,
        origin_hdr.as_deref(),
        r#"{"success":false,"message":"Not Found"}"#.to_string(),
    );
}

/// Verify BSD Unix Domain Socket peer UID/GID using portable `getpeereid(3)`
/// (available natively on FreeBSD, NetBSD, OpenBSD, and DragonFly BSD).
fn authorize_uds_peer(stream: &UnixStream, allowed_gid: Option<u32>) -> bool {
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return false;
    }
    if euid == 0 || euid == unsafe { libc::geteuid() } {
        return true;
    }
    if let Some(g) = allowed_gid {
        if egid == g {
            return true;
        }
    }
    false
}

fn spawn_uds_listener(shutdown: Arc<AtomicBool>) {
    let sock_path = daemon_socket_path();
    if let Some(parent) = sock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(&sock_path);

    let Ok(listener) = UnixListener::bind(&sock_path) else {
        log("WARN", &format!("Could not bind BSD UDS at {:?}", sock_path));
        return;
    };
    let auth_gid = resolve_authorized_gid();
    let mode = if auth_gid.is_some() { 0o660 } else { 0o600 };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(mode));
    if unimount_core::is_root() {
        if let Some(gid) = auth_gid {
            if let Ok(cp) = std::ffi::CString::new(sock_path.to_string_lossy().as_bytes()) {
                unsafe {
                    libc::chown(cp.as_ptr(), 0, gid as libc::gid_t);
                }
            }
        }
    }
    let _ = listener.set_nonblocking(true);

    std::thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if !authorize_uds_peer(&stream, auth_gid) {
                        let _ = stream.write_all(b"{\"success\":false,\"message\":\"UDS peer unauthorized\"}\n");
                        continue;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                        let payload: Value =
                            serde_json::from_str(&line).unwrap_or_else(|_| json!({}));
                        let action = payload["action"].as_str().unwrap_or("status");
                        let res = dispatch_action(action, &payload);
                        let _ = writeln!(stream, "{}", res);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let _ = fs::remove_file(&sock_path);
    });
}

pub fn run_http_server(shutdown: Arc<AtomicBool>, api_token: String) -> Result<(), String> {
    let addr = format!("{}:{}", API_HOST, API_PORT);
    let server = Server::http(&addr).map_err(|e| format!("Failed binding {}: {}", addr, e))?;

    spawn_uds_listener(shutdown.clone());
    log(
        "INFO",
        &format!(
            "UniMount BSD Daemon (unimountd) active at http://{}/api & /ui/ (PID: {})",
            addr,
            std::process::id()
        ),
    );

    let tok_arc = Arc::new(api_token);
    while !shutdown.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(req)) => {
                let tok = tok_arc.clone();
                std::thread::spawn(move || handle_http_request(req, &tok));
            }
            Ok(None) => {}
            Err(_) => break,
        }
    }
    Ok(())
}
