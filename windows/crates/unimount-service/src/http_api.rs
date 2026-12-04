//! Local HTTP JSON API Server on `http://127.0.0.1:19845/api`

use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};
use unimount_core::config::daemon_pid_path;
use unimount_core::dispatcher::handle_action;
use unimount_core::engines::is_elevated;
use unimount_core::logging::log;
use unimount_core::mount::mount_all_configured;
use unimount_core::win32_disk::invalidate_status_cache;
use unimount_core::{API_HOST, API_PORT};

pub fn run_http_server(shutdown_flag: Arc<AtomicBool>, run_boot_mount: bool) -> Result<(), String> {
    let addr = format!("{}:{}", API_HOST, API_PORT);
    let server = Server::http(&addr)
        .map_err(|e| format!("Gagal bind HTTP API di {}: {}", addr, e))?;

    log("INFO", "=================================================================");
    log(
        "INFO",
        &format!(
            "UniMount Windows Daemon (unimountd) dimulai (PID: {}, Elevated/SYSTEM: {})",
            std::process::id(),
            is_elevated()
        ),
    );
    log("INFO", "=================================================================");

    // Write daemon PID file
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

    // Boot Auto-Mount in background thread (only when elevated / Windows Service)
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

    log("INFO", &format!("unimountd API aktif di http://{}/api", addr));

    while !shutdown_flag.load(Ordering::SeqCst) {
        match server.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(mut req)) => {
                let url = req.url().to_string();
                let method = req.method().clone();

                let cors_origin = Header::from_bytes(&b"Access-Control-Allow-Origin"[..], &b"*"[..]).unwrap();
                let cors_methods = Header::from_bytes(&b"Access-Control-Allow-Methods"[..], &b"GET, POST, OPTIONS"[..]).unwrap();
                let cors_headers = Header::from_bytes(&b"Access-Control-Allow-Headers"[..], &b"Content-Type"[..]).unwrap();
                let content_json = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]).unwrap();

                if method == Method::Options {
                    let resp = Response::from_string("{}")
                        .with_header(content_json)
                        .with_header(cors_origin)
                        .with_header(cors_methods)
                        .with_header(cors_headers);
                    let _ = req.respond(resp);
                    continue;
                }

                if url.starts_with("/api") {
                    let mut body_str = String::new();
                    let _ = req.as_reader().read_to_string(&mut body_str);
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
                    let resp = Response::from_string(body)
                        .with_header(content_json)
                        .with_header(cors_origin)
                        .with_header(cors_methods)
                        .with_header(cors_headers);
                    let _ = req.respond(resp);
                } else if url == "/" || url == "/health" {
                    let resp = Response::from_string(r#"{"service":"unimountd","status":"ok"}"#)
                        .with_header(content_json)
                        .with_header(cors_origin);
                    let _ = req.respond(resp);
                } else {
                    let resp = Response::from_string(r#"{"success":false,"message":"Not Found"}"#)
                        .with_status_code(404)
                        .with_header(content_json);
                    let _ = req.respond(resp);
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

