//! Embedded Modern Web Control Center (Tier 2 Universal / 32-Bit / Legacy Linux GUI)
//!
//! Serves the exact shared `app/ui/` Obsidian Dark / Frosted Light interface directly
//! from `unimountd` over loopback `http://127.0.0.1:19845/ui/` with ZERO WebKit2GTK,
//! GTK3, or heavy browser-engine dependencies — ideal for:
//! - 32-bit Linux (`i686` / `armv7`)
//! - Legacy Linux distributions (Kernel 3.10 / 4.x+, Debian 9–11, Ubuntu 16.04–20.04, CentOS 7)
//! - Headless servers accessed over SSH port forwarding (`ssh -L 19845:127.0.0.1:19845`)
//!
//! Security model:
//! - Loopback-only (`127.0.0.1:19845`) with strict `Host` header validation
//! - `unimount web` calls authenticated `POST /api { "action": "issue_web_ticket" }`
//!   to mint a single-use, 30-second TTL nonce (`?ticket=...`), preventing the persistent
//!   256-bit `api.token` from ever appearing in browser `argv` (`/proc/<pid>/cmdline`).
//! - First `GET /ui/?ticket=<nonce>` atomically consumes & deletes the ticket, sets a
//!   separate per-boot `HttpOnly; SameSite=Strict; Path=/` session cookie, and issues a
//!   `302` redirect to `/ui/`.
//! - Manual Auth Gate submits via `POST /ui/auth` (application/x-www-form-urlencoded),
//!   never via GET query string.

use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, StatusCode};
use unimount_core::security::{constant_time_eq, csprng_fill};

const INDEX_HTML: &[u8] = include_bytes!("../../../../app/ui/index.html");
const STYLES_CSS: &[u8] = include_bytes!("../../../../app/ui/styles.css");
const I18N_JS: &[u8] = include_bytes!("../../../../app/ui/i18n.js");
const APP_JS: &[u8] = include_bytes!("../../../../app/ui/app.js");
const LOGO_DARK_PNG: &[u8] = include_bytes!("../../../../app/ui/logo_dark.png");
const LOGO_LIGHT_PNG: &[u8] = include_bytes!("../../../../app/ui/logo_light.png");

const SESSION_COOKIE_NAME: &str = "unimount_session";
const TICKET_TTL: Duration = Duration::from_secs(30);
const MAX_ACTIVE_TICKETS: usize = 16;

static WEB_TICKETS: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);

const AUTH_GATE_HTML: &str = r#"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>UniMount Web Control Center — Authentication Required</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0d0f14;color:#e6edf3;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  .card{width:min(440px,92vw);background:#161b22;border:1px solid #2b3240;border-radius:14px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
  h1{margin:0 0 8px;font-size:19px;font-weight:700;letter-spacing:-.01em}
  p{margin:0 0 16px;font-size:13.5px;line-height:1.5;color:#9aa4b2}
  code{background:#0d1117;border:1px solid #2b3240;padding:2px 6px;border-radius:6px;color:#58a6ff;font-size:12.5px}
  form{display:flex;flex-direction:column;gap:10px;margin-top:14px}
  input{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 12px;color:#e6edf3;font-family:monospace;font-size:12.5px}
  button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:10px 14px;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .hint{margin-top:14px;font-size:12px;color:#7d8590}
</style>
</head>
<body>
  <div class="card">
    <h1>UniMount Web Control Center</h1>
    <p>Local authentication is required. Launch directly from your terminal with <code>unimount web</code> or paste your 64-character session token from <code>/run/unimount/api.token</code>.</p>
    <form method="POST" action="/ui/auth">
      <input type="password" name="token" placeholder="Paste 64-char API token..." autocomplete="off" required>
      <button type="submit">Unlock Control Center</button>
    </form>
    <div class="hint">Bound strictly to <code>127.0.0.1:19845</code> &bull; Single-use ticket &bull; HttpOnly SameSite=Strict</div>
  </div>
</body>
</html>"#;

fn random_hex_256() -> String {
    let mut bytes = [0u8; 32];
    csprng_fill(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

fn web_session_file_path() -> std::path::PathBuf {
    unimount_core::logging::runtime_dir().join("web.session")
}

/// Load or generate a persistent 256-bit random hex secret stored at `/run/unimount/web.session` (`0600`)
/// so open browser / WebView tabs survive `unimountd` restarts without false `401 Session Expired` errors.
pub fn generate_web_session_secret() -> String {
    let path = web_session_file_path();
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            return trimmed.to_string();
        }
    }
    let fresh = random_hex_256();
    let _ = unimount_core::config::atomic_write_mode(&path, &fresh, 0o600);
    fresh
}

/// Issue a single-use, 30-second TTL ticket for browser launch (`unimount web`).
pub fn issue_web_ticket() -> String {
    let ticket = random_hex_256();
    let now = Instant::now();
    if let Ok(mut guard) = WEB_TICKETS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, exp| *exp > now);
        if map.len() >= MAX_ACTIVE_TICKETS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(ticket.clone(), now + TICKET_TTL);
    }
    ticket
}

/// Atomically verify and burn a single-use Web UI ticket (constant-time scan).
pub fn consume_web_ticket(candidate: &str) -> bool {
    let cand = candidate.trim();
    if cand.len() != 64 || !cand.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let now = Instant::now();
    if let Ok(mut guard) = WEB_TICKETS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, exp| *exp > now);
        let mut matched_key: Option<String> = None;
        for key in map.keys() {
            if constant_time_eq(key, cand) {
                matched_key = Some(key.clone());
            }
        }
        if let Some(k) = matched_key {
            map.remove(&k);
            return true;
        }
    }
    false
}

/// Extract `unimount_session=<value>` from an HTTP `Cookie` header.
pub fn extract_session_cookie(cookie_header: Option<&str>) -> Option<&str> {
    let raw = cookie_header?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == SESSION_COOKIE_NAME {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Constant-time check of the browser session cookie against the daemon's per-boot session secret.
pub fn has_valid_session_cookie(cookie_header: Option<&str>, session_secret: &str) -> bool {
    extract_session_cookie(cookie_header)
        .map(|val| constant_time_eq(val, session_secret))
        .unwrap_or(false)
}

fn form_url_decode(raw: &str) -> String {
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

fn extract_query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let qs = query?;
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn add_security_headers(
    mut resp: Response<std::io::Cursor<Vec<u8>>>,
    content_type: &str,
    cache_control: &str,
) -> Response<std::io::Cursor<Vec<u8>>> {
    for (k, v) in [
        ("Content-Type", content_type),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", cache_control),
        (
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        ),
    ] {
        if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            resp = resp.with_header(h);
        }
    }
    resp
}

fn respond_with_session_redirect(req: Request, session_secret: &str) {
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/",
        SESSION_COOKIE_NAME, session_secret
    );
    let mut resp = Response::from_data(Vec::new()).with_status_code(StatusCode(302));
    if let Ok(h) = Header::from_bytes(&b"Location"[..], &b"/ui/"[..]) {
        resp = resp.with_header(h);
    }
    if let Ok(h) = Header::from_bytes(&b"Set-Cookie"[..], cookie.as_bytes()) {
        resp = resp.with_header(h);
    }
    if let Ok(h) = Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]) {
        resp = resp.with_header(h);
    }
    let _ = req.respond(resp);
}

/// Handle `GET /ui`, `GET /ui/*`, and `POST /ui/auth` for the Embedded Modern Web Control Center.
pub fn handle_web_ui_request(
    mut req: Request,
    path_only: &str,
    query: Option<&str>,
    cookie_header: Option<&str>,
    api_token: &str,
    session_secret: &str,
) {
    // 1. Handle POST /ui/auth (form submission from Auth Gate — never leaks token in URL!)
    if req.method() == &Method::Post && path_only == "/ui/auth" {
        let mut buf = Vec::new();
        let _ = req.as_reader().take(4096).read_to_end(&mut buf);
        let body = String::from_utf8_lossy(&buf);
        if let Some(tok_raw) = extract_query_param(Some(body.trim()), "token") {
            let tok = form_url_decode(tok_raw);
            if constant_time_eq(tok.trim(), api_token) {
                respond_with_session_redirect(req, session_secret);
                return;
            }
        }
        let resp = add_security_headers(
            Response::from_data(AUTH_GATE_HTML.as_bytes().to_vec()).with_status_code(StatusCode(401)),
            "text/html; charset=utf-8",
            "no-store",
        );
        let _ = req.respond(resp);
        return;
    }

    // 2. Single-use 30-second ticket exchange -> HttpOnly cookie + clean 302 redirect to /ui/
    if let Some(ticket) = extract_query_param(query, "ticket") {
        if consume_web_ticket(ticket) {
            respond_with_session_redirect(req, session_secret);
            return;
        }
    }

    // 3. Verify authenticated HttpOnly session cookie
    if !has_valid_session_cookie(cookie_header, session_secret) {
        let resp = add_security_headers(
            Response::from_data(AUTH_GATE_HTML.as_bytes().to_vec()).with_status_code(StatusCode(401)),
            "text/html; charset=utf-8",
            "no-store",
        );
        let _ = req.respond(resp);
        return;
    }

    // 4. Canonicalize `/ui` -> `/ui/` so relative asset URLs in `index.html` resolve cleanly
    if path_only == "/ui" {
        let mut resp = Response::from_data(Vec::new()).with_status_code(StatusCode(302));
        if let Ok(h) = Header::from_bytes(&b"Location"[..], &b"/ui/"[..]) {
            resp = resp.with_header(h);
        }
        let _ = req.respond(resp);
        return;
    }

    // 5. Serve embedded static assets
    let sub = path_only.strip_prefix("/ui/").unwrap_or("");
    let asset: Option<(&[u8], &str, &str)> = match sub {
        "" | "index.html" => Some((INDEX_HTML, "text/html; charset=utf-8", "no-store")),
        "styles.css" => Some((STYLES_CSS, "text/css; charset=utf-8", "no-store")),
        "i18n.js" => Some((I18N_JS, "application/javascript; charset=utf-8", "no-store")),
        "app.js" => Some((APP_JS, "application/javascript; charset=utf-8", "no-store")),
        "logo_dark.png" => Some((LOGO_DARK_PNG, "image/png", "private, max-age=300")),
        "logo_light.png" | "logo.png" => Some((LOGO_LIGHT_PNG, "image/png", "private, max-age=300")),
        _ => None,
    };

    match asset {
        Some((bytes, mime, cache)) => {
            let resp = add_security_headers(
                Response::from_data(bytes.to_vec()).with_status_code(StatusCode(200)),
                mime,
                cache,
            );
            let _ = req.respond(resp);
        }
        None => {
            let resp = add_security_headers(
                Response::from_data(b"Not Found".to_vec()).with_status_code(StatusCode(404)),
                "text/plain; charset=utf-8",
                "no-store",
            );
            let _ = req.respond(resp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_web_session_cookie_and_single_use_ticket() {
        let sec = generate_web_session_secret();
        assert_eq!(sec.len(), 64);
        let hdr = format!("theme=dark; unimount_session={}; foo=bar", sec);
        assert_eq!(extract_session_cookie(Some(&hdr)), Some(sec.as_str()));
        assert!(has_valid_session_cookie(Some(&hdr), &sec));
        assert!(!has_valid_session_cookie(Some("unimount_session=wrong"), &sec));
        assert!(!has_valid_session_cookie(None, &sec));

        // Ticket must be single-use: first consume succeeds, replay fails immediately
        let ticket = issue_web_ticket();
        assert_eq!(ticket.len(), 64);
        assert!(consume_web_ticket(&ticket));
        assert!(!consume_web_ticket(&ticket));
    }
}
