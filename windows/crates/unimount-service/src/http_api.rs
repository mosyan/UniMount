//! Hardened Local HTTP JSON API Server on `http://127.0.0.1:19845/api`
//!
//! Security Controls:
//! - Loopback-only bind (`127.0.0.1:19845`)
//! - Strict `Origin` validation (blocks all external websites / CSRF)
//! - Mandatory 256-bit `X-UniMount-Token` bearer header (constant-time verified)
//! - 1 MB maximum request body limit (prevents local memory exhaustion DoS)

use serde_json::{json, Value};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};
use unimount_core::config::daemon_pid_path;
use unimount_core::dispatcher::handle_action;
use unimount_core::engines::is_elevated;
use unimount_core::logging::log;
use unimount_core::mount::mount_all_configured;
use unimount_core::security::{constant_time_eq, generate_and_store_api_token, is_allowed_origin};
use unimount_core::win32_disk::invalidate_status_cache;
use unimount_core::{API_HOST, API_PORT};

const MAX_BODY_BYTES: u64 = 1_048_576; // 1 MB hard cap

fn mk_header(name: &[u8], val: &[u8]) -> Option<Header> {
    Header::from_bytes(name, val).ok()
}

pub fn run_http_server(shutdown_flag: Arc<AtomicBool>, run_boot_mount: bool) -> Result<(), String> {
    let addr = format!("{}:{}", API_HOST, API_PORT);
    let server = Server::http(&addr)
        .map_err(|e| format!("Gagal bind HTTP API di {}: {}", addr, e))?;

    let api_token = generate_and_store_api_token();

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

    log("INFO", &format!("unimountd API aktif di http://{}/api (Token-Protected)", addr));

    while !shutdown_flag.load(Ordering::SeqCst) {
        match server.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(mut req)) => {
                let url = req.url().to_string();
                let method = req.method().clone();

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

                let mut resp_headers = Vec::new();
                if let Some(h) = mk_header(b"Content-Type", b"application/json; charset=utf-8") {
                    resp_headers.push(h);
                }
                if let Some(ref orig) = origin_hdr {
                    if is_allowed_origin(Some(orig)) {
                        if let Some(h) = mk_header(b"Access-Control-Allow-Origin", orig.as_bytes()) {
                            resp_headers.push(h);
                        }
                    }
                }
                if let Some(h) = mk_header(b"Access-Control-Allow-Methods", b"GET, POST, OPTIONS") {
                    resp_headers.push(h);
                }
                if let Some(h) = mk_header(b"Access-Control-Allow-Headers", b"Content-Type, X-UniMount-Token") {
                    resp_headers.push(h);
                }

                let send_json = |req: tiny_http::Request, status: u16, body: String| {
                    let mut resp = Response::from_string(body).with_status_code(status);
                    for h in &resp_headers {
                        resp = resp.with_header(h.clone());
                    }
                    let _ = req.respond(resp);
                };

                // 1. Block cross-origin requests from external websites (CSRF protection)
                if !is_allowed_origin(origin_hdr.as_deref()) {
                    log(
                        "WARN",
                        &format!(
                            "[SECURITY] Blocked unauthorized cross-origin request from {:?}",
                            origin_hdr
                        ),
                    );
                    send_json(req, 403, r#"{"success":false,"message":"Forbidden Origin"}"#.to_string());
                    continue;
                }

                if method == Method::Options {
                    send_json(req, 200, "{}".to_string());
                    continue;
                }

                if url == "/" || url == "/health" {
                    send_json(req, 200, r#"{"service":"unimountd","status":"ok"}"#.to_string());
                    continue;
                }

                if url.starts_with("/api") {
                    // 2. Enforce 256-bit local bearer token authentication
                    let authorized = token_hdr
                        .as_deref()
                        .map(|t| constant_time_eq(t.trim(), &api_token))
                        .unwrap_or(false);
                    if !authorized {
                        log("WARN", "[SECURITY] Rejected /api call with missing or invalid X-UniMount-Token");
                        send_json(
                            req,
                            401,
                            r#"{"success":false,"message":"Unauthorized: valid X-UniMount-Token required"}"#.to_string(),
                        );
                        continue;
                    }

                    // 3. Enforce 1 MB body cap to prevent OOM DoS
                    let mut body_str = String::new();
                    let _ = req
                        .as_reader()
                        .take(MAX_BODY_BYTES)
                        .read_to_string(&mut body_str);

                    let payload: Value = if body_str.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&body_str).unwrap_or_else(|_| json!({}))
                    };

                    let action = query_param(&url, "action")
                        .or_else(|| {
                            payload
                                .get("action")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string())
                        })
                        .unwrap_or_else(|| "status".to_string());

                    let response_data = handle_action(&action, &payload);
                    if action != "status" {
                        invalidate_status_cache();
                    }

                    let body = serde_json::to_string(&response_data).unwrap_or_else(|_| "{}".to_string());
                    send_json(req, 200, body);
                } else {
                    send_json(req, 404, r#"{"success":false,"message":"Not Found"}"#.to_string());
                }
            }
            Ok(None) => continue,
            Err(e) => {
                log("WARN", &format!("HTTP recv error: {}", e));
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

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
