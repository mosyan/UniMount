//! Embedded Web Control Center (`/ui/`) for UniMount BSD Family
//!
//! Embeds the shared `app/ui/` Control Center via `include_bytes!` so users on
//! legacy BSDs, OpenBSD, NetBSD, DragonFly, or headless servers get the full
//! UniMount GUI in any browser without WebKitGTK/Tauri dependencies.

use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tiny_http::{Header, Request, Response};
use unimount_core::security::{constant_time_eq, csprng_fill};

const INDEX_HTML: &[u8] = include_bytes!("../../../../app/ui/index.html");
const APP_JS: &[u8] = include_bytes!("../../../../app/ui/app.js");
const STYLES_CSS: &[u8] = include_bytes!("../../../../app/ui/styles.css");
const I18N_JS: &[u8] = include_bytes!("../../../../app/ui/i18n.js");
const LOGO_PNG: &[u8] = include_bytes!("../../../../app/ui/logo.png");
const LOGO_LIGHT_PNG: &[u8] = include_bytes!("../../../../app/ui/logo_light.png");
const LOGO_DARK_PNG: &[u8] = include_bytes!("../../../../app/ui/logo_dark.png");

const SESSION_COOKIE_NAME: &str = "unimount_bsd_session";
const TICKET_TTL: Duration = Duration::from_secs(30);
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

static TICKETS: Lazy<Mutex<HashMap<String, Instant>>> = Lazy::new(|| Mutex::new(HashMap::new()));
static SESSIONS: Lazy<Mutex<HashMap<String, Instant>>> = Lazy::new(|| {
    let mut map = HashMap::new();
    let sess_file = unimount_core::logging::runtime_dir().join("web.session");
    if let Ok(raw) = std::fs::read_to_string(&sess_file) {
        let s = raw.trim().to_string();
        if s.len() == 64 {
            map.insert(s, Instant::now() + SESSION_TTL);
        }
    }
    Mutex::new(map)
});

fn random_hex_32() -> String {
    let mut bytes = [0u8; 32];
    csprng_fill(&mut bytes);
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn mint_login_ticket() -> String {
    let ticket = random_hex_32();
    let now = Instant::now();
    let mut guard = TICKETS.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, exp| *exp > now);
    guard.insert(ticket.clone(), now + TICKET_TTL);
    ticket
}

pub fn has_valid_session_cookie(cookie_header: Option<&str>) -> bool {
    let Some(raw) = cookie_header else {
        return false;
    };
    let now = Instant::now();
    let mut guard = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, exp| *exp > now);
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            if k.trim() == SESSION_COOKIE_NAME {
                let val = v.trim();
                if guard.keys().any(|valid| constant_time_eq(valid, val)) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn handle_web_ui(req: Request, url_path: &str, query: &str, api_token: &str) {
    if url_path == "/ui/auth" {
        let mut supplied_ticket = None;
        let mut supplied_token = None;
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "ticket" {
                    supplied_ticket = Some(v);
                } else if k == "token" {
                    supplied_token = Some(v);
                }
            }
        }

        let mut authorized = false;
        if let Some(t) = supplied_ticket {
            let now = Instant::now();
            let mut guard = TICKETS.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, exp| *exp > now);
            if let Some(matched) = guard.keys().find(|k| constant_time_eq(k, t)).cloned() {
                guard.remove(&matched);
                authorized = true;
            }
        } else if let Some(tok) = supplied_token {
            if constant_time_eq(tok, api_token) {
                authorized = true;
            }
        }

        if !authorized {
            let resp = Response::from_string("Unauthorized: invalid or expired ticket.")
                .with_status_code(401);
            let _ = req.respond(resp);
            return;
        }

        let sess = random_hex_32();
        {
            let mut guard = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(sess.clone(), Instant::now() + SESSION_TTL);
        }
        let sess_file = unimount_core::logging::runtime_dir().join("web.session");
        let _ = unimount_core::config::atomic_write_mode(&sess_file, &sess, 0o600);
        let cookie = format!(
            "{}={}; HttpOnly; SameSite=Strict; Path=/",
            SESSION_COOKIE_NAME, sess
        );
        let mut resp = Response::from_string("").with_status_code(302);
        if let Ok(h) = Header::from_bytes("Location", "/ui/") {
            resp.add_header(h);
        }
        if let Ok(h) = Header::from_bytes("Set-Cookie", cookie) {
            resp.add_header(h);
        }
        let _ = req.respond(resp);
        return;
    }

    let (bytes, mime): (&[u8], &str) = match url_path {
        "/ui" | "/ui/" | "/ui/index.html" => (INDEX_HTML, "text/html; charset=utf-8"),
        "/ui/app.js" => (APP_JS, "application/javascript; charset=utf-8"),
        "/ui/styles.css" => (STYLES_CSS, "text/css; charset=utf-8"),
        "/ui/i18n.js" => (I18N_JS, "application/javascript; charset=utf-8"),
        "/ui/logo.png" => (LOGO_PNG, "image/png"),
        "/ui/logo_light.png" => (LOGO_LIGHT_PNG, "image/png"),
        "/ui/logo_dark.png" => (LOGO_DARK_PNG, "image/png"),
        _ => {
            let _ = req.respond(Response::from_string("Not Found").with_status_code(404));
            return;
        }
    };

    let mut resp = Response::from_data(bytes).with_status_code(200);
    if let Ok(h) = Header::from_bytes("Content-Type", mime) {
        resp.add_header(h);
    }
    if let Ok(h) = Header::from_bytes("X-Content-Type-Options", "nosniff") {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ticket_mint_and_cookie_validation() {
        let t = mint_login_ticket();
        assert_eq!(t.len(), 64);
        assert!(!has_valid_session_cookie(None));
        assert!(!has_valid_session_cookie(Some("unimount_bsd_session=invalid")));
    }
}
