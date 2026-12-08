//! Embedded Modern Web Control Center for UniMount macOS (SSH / Headless / Browser Fallback)
//!
//! Embeds `app/ui/` directly into `unimountd` via `include_bytes!` over `http://127.0.0.1:19845/ui/`:
//! - Single-use 30-second TTL launch ticket (`unimount web`) — persistent `api.token` never enters `argv`
//! - Exchanged atomically for a separate per-boot `HttpOnly; SameSite=Strict; Path=/` session cookie
//! - Manual Auth Gate submits via `POST /ui/auth` only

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
<title>UniMount macOS Web Control Center — Authentication Required</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0d0f14;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif}
  .card{width:min(440px,92vw);background:#161b22;border:1px solid #2b3240;border-radius:14px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
  h1{margin:0 0 8px;font-size:19px;font-weight:700}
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
    <h1>UniMount macOS Web Control Center</h1>
    <p>Local authentication is required. Launch directly from Terminal with <code>unimount web</code> or paste your 64-character token from <code>/var/run/unimount/api.token</code>.</p>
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

pub fn generate_web_session_secret() -> String {
    random_hex_256()
}

pub fn issue_web_ticket() -> String {
    let ticket = random_hex_256();
    let now = Instant::now();
    if let Ok(mut guard) = WEB_TICKETS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, exp| *exp > now);
        if map.len() >= MAX_ACTIVE_TICKETS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(ticket.clone(), now + TICKET_TTL);
    }
    ticket
}

pub fn consume_web_ticket(candidate: &str) -> bool {
    let cand = candidate.trim();
    if cand.len() != 64 || !cand.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let now = Instant::now();
    if let Ok(mut guard) = WEB_TICKETS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, exp| *exp > now);
        let mut matched: Option<String> = None;
        for key in map.keys() {
            if constant_time_eq(key, cand) {
                matched = Some(key.clone());
            }
        }
        if let Some(k) = matched {
            map.remove(&k);
            return true;
        }
    }
    false
}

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

pub fn handle_web_ui_request(
    mut req: Request,
    path_only: &str,
    query: Option<&str>,
    cookie_header: Option<&str>,
    api_token: &str,
    session_secret: &str,
) {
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

    if let Some(ticket) = extract_query_param(query, "ticket") {
        if consume_web_ticket(ticket) {
            respond_with_session_redirect(req, session_secret);
            return;
        }
    }

    if !has_valid_session_cookie(cookie_header, session_secret) {
        let resp = add_security_headers(
            Response::from_data(AUTH_GATE_HTML.as_bytes().to_vec()).with_status_code(StatusCode(401)),
            "text/html; charset=utf-8",
            "no-store",
        );
        let _ = req.respond(resp);
        return;
    }

    if path_only == "/ui" {
        let mut resp = Response::from_data(Vec::new()).with_status_code(StatusCode(302));
        if let Ok(h) = Header::from_bytes(&b"Location"[..], &b"/ui/"[..]) {
            resp = resp.with_header(h);
        }
        let _ = req.respond(resp);
        return;
    }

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
    fn test_web_cookie_and_single_use_ticket() {
        let sec = generate_web_session_secret();
        assert_eq!(sec.len(), 64);
        let hdr = format!("theme=dark; unimount_session={}", sec);
        assert!(has_valid_session_cookie(Some(&hdr), &sec));
        assert!(!has_valid_session_cookie(Some("unimount_session=bad"), &sec));

        let ticket = issue_web_ticket();
        assert!(consume_web_ticket(&ticket));
        assert!(!consume_web_ticket(&ticket));
    }
}

