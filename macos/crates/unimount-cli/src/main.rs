//! Official UniMount macOS Native Rust CLI (`unimount`)
//!
//! 100% parity with Ruby v1.0 CLI + POSIX exit codes 0..5 + Linux/macOS v2.0 commands:
//! `tui`, `web`, `prompt` (<2ms), `status --sketchybar`, `hash` (SHA-256+BLAKE3 F_NOCACHE),
//! `snapshot`, `sparsebundle`, `usb-reset`, `boot`, `ddrescue`, `mutations`, `capabilities`.

mod completions;
mod tui;

use serde_json::{json, Value};
use std::io::{self, Read};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;
use unimount_core::dispatcher::handle_action;
use unimount_core::prompt_state::{
    format_prompt_segment, format_sketchybar_json, read_prompt_state, PromptState,
};
use unimount_core::security::{read_api_token, zeroize_string};

const EXIT_OK: i32 = 0;
const EXIT_ERR: i32 = 1;
const EXIT_INVALID_ARGS: i32 = 2;
const EXIT_LOCKED: i32 = 3;
const EXIT_WRITE_BLOCKED: i32 = 4;
const EXIT_MISSING_ENGINE: i32 = 5;

static HTTP_AGENT: OnceLock<ureq::Agent> = OnceLock::new();
static LONG_HTTP_AGENT: OnceLock<ureq::Agent> = OnceLock::new();

fn http_agent(long_op: bool) -> &'static ureq::Agent {
    if long_op {
        LONG_HTTP_AGENT.get_or_init(|| {
            ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(2))
                .timeout_read(Duration::from_secs(3600))
                .timeout_write(Duration::from_secs(15))
                .build()
        })
    } else {
        HTTP_AGENT.get_or_init(|| {
            ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(2))
                .timeout_read(Duration::from_secs(60))
                .timeout_write(Duration::from_secs(15))
                .build()
        })
    }
}

fn call_daemon_api(action: &str, mut payload: Value) -> Value {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_string(), json!(action));
    } else {
        payload = json!({ "action": action });
    }

    let long_op = matches!(
        action,
        "hash_device"
            | "convert_image"
            | "repair"
            | "benchmark_partition"
            | "ddrescue_clone"
            | "install_system"
            | "compile_fuse2fs"
            | "install_openzfs"
    );

    let port = std::env::var("UNIMOUNT_API_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(unimount_core::API_PORT);
    let url = format!("http://{}:{}/api", unimount_core::API_HOST, port);
    let mut req = http_agent(long_op)
        .post(&url)
        .set("Content-Type", "application/json");
    if let Some(tok) = read_api_token() {
        req = req.set("X-UniMount-Token", &tok);
    }

    match req.send_json(payload.clone()) {
        Ok(resp) => resp
            .into_json::<Value>()
            .unwrap_or_else(|e| json!({ "success": false, "message": format!("Invalid JSON: {}", e) })),
        Err(ureq::Error::Status(code, resp)) => resp.into_json::<Value>().unwrap_or_else(|_| {
            json!({
                "success": false,
                "http_status": code,
                "message": format!("Daemon rejected request (HTTP {}).", code)
            })
        }),
        Err(ureq::Error::Transport(t)) => {
            // Fall back to in-process core ONLY when daemon is offline (ConnectionFailed/Dns),
            // NEVER on read timeout to avoid double-executing mutating actions!
            if matches!(
                t.kind(),
                ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns
            ) {
                handle_action(action, &payload)
            } else {
                json!({
                    "success": false,
                    "message": format!("Daemon transport error ({:?}): {}", t.kind(), t)
                })
            }
        }
    }
}

fn exit_code_for_response(res: &Value) -> i32 {
    if res["success"].as_bool() == Some(true) {
        return EXIT_OK;
    }
    if res["locked"].as_bool() == Some(true) {
        return EXIT_LOCKED;
    }
    if res["write_blocked"].as_bool() == Some(true)
        || res["blkroset_required"].as_bool() == Some(true)
    {
        return EXIT_WRITE_BLOCKED;
    }
    if res["missing_engine"].as_bool() == Some(true) {
        return EXIT_MISSING_ENGINE;
    }
    EXIT_ERR
}

fn print_result(res: &Value, json_mode: bool, quiet: bool) -> i32 {
    let code = exit_code_for_response(res);
    if json_mode {
        println!("{}", serde_json::to_string_pretty(res).unwrap_or_default());
    } else if quiet {
        // Scripting parity: `MP=$(unimount -q mount disk0s5)` prints bare mount_point on success
        if code == 0 {
            if let Some(mp) = res["mount_point"].as_str().filter(|s| !s.is_empty()) {
                println!("{}", mp);
            }
        }
    } else {
        let msg = res["message"]
            .as_str()
            .unwrap_or(if code == 0 { "OK" } else { "Operation failed." });
        if code == 0 {
            println!("{}", msg);
        } else {
            eprintln!("Error: {}", msg);
        }
    }
    code
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Extract positional (non-flag) arguments cleanly so flags like `--ro` or `--cow` can appear
/// BEFORE or AFTER the target argument (`unimount mount --ro disk0s5` / `unimount image mount --cow foo.dmg`).
fn positional_args<'a>(args: &'a [String], value_flags: &[&str]) -> Vec<&'a String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if value_flags.contains(&a.as_str()) {
            skip_next = true;
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        out.push(a);
    }
    out
}

/// Expand relative file paths against the CLI's current working directory before sending
/// to the root LaunchDaemon (whose `cwd` is `/`).
fn expand_cli_path(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.starts_with('/') {
        return t.to_string();
    }
    if t == "~" || t.starts_with("~/") {
        return unimount_core::security::expand_user_path(t)
            .to_string_lossy()
            .to_string();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(t).to_string_lossy().to_string())
        .unwrap_or_else(|_| t.to_string())
}

fn print_help() {
    println!(
        "UniMount macOS Native Rust CLI v{}\n\
         Universal Partition Mounter, Forensic 0-Bit Write-Blocker & Multi-Boot Guard\n\n\
         USAGE:\n\
           unimount [--json] [-q|--quiet] [--no-color] <command> [args]\n\n\
         CORE COMMANDS:\n\
           ls | list [--all]                     List partitions & filesystems\n\
           status [--sketchybar]                 Full daemon snapshot or SketchyBar JSON\n\
           info <id>                             Detailed metadata for partition\n\
           mount <id> [--rw|--ro]                Mount partition\n\
           unmount | eject <id> [--force]        Safely unmount partition\n\
           mount-all / unmount-all [--shutdown]  Bulk mount / safe unmount\n\
           open <id>                             Reveal mount point in Finder\n\n\
         FORENSICS, DOCTOR & LOCKS:\n\
           write-blocker <id> <on|off|status>    0-Bit Write-Blocker control\n\
           doctor | health [id]                  12-point System Doctor or partition check\n\
           repair <id>                           Safe repair (ntfsfix -d / e2fsck -p)\n\
           locks <id>                            Native Darwin libproc (<5ms) lock detector\n\
           kill-eject <id>                       Safely terminate lockers and force eject\n\
           hash <target> [--allow-unlocked] [--report <file>] [--max-bytes N]\n\
                                                 Chain-of-Custody SHA-256 + BLAKE3 (F_NOCACHE)\n\
           ddrescue <src> <dst> [--mapfile F]    Bad-sector resilient cloning\n\
           mutations [--clear]                   Show FSEvents R/W foreign-OS mutation audit\n\n\
         CRYPTO & IMAGES:\n\
           unlock <target> [--rw|--ro] [--type T] [--password P] [--key K] [--stdin] [--keychain] [--save-keychain]\n\
           image mount <file> [--rw|--ro|--overlay|--cow|--ram]\n\
           image unmount <id|mp> [--discard|--commit]\n\
           image inspect <file> | convert <file> --to <fmt> [-o out] | ls | engines\n\n\
         MACOS NEXT-GEN & POWER USER:\n\
           snapshot ls [vol] | mount <name> [vol] APFS Local Snapshots (RO recovery)\n\
           sparsebundle inspect|repair <path>     Time Machine .sparsebundle doctor (macOS 27 SMB)\n\
           usb-reset <disk>                       Software USB/Thunderbolt port reset\n\
           boot info | next <mount_point>         Intel bless --nextonly & Apple Silicon SSV map\n\
           capabilities                           Hardware/OS 11-27/OCLP/AMD capability probe\n\
           web                                    Launch Embedded Web Control Center (30s ticket)\n\
           tui                                    Interactive Terminal UI (ratatui)\n\
           prompt [--format starship|tmux|json]   <2ms shell prompt status\n\
           bench <id> | profile [normal|forensic|minimalist] | debug-bundle\n\
           rule ls | logs [--tail N] | engines | install-engine <name> | setup | completions <zsh|bash|fish> | about | version",
        unimount_core::VERSION
    );
}

fn main() {
    std::process::exit(run_cli());
}

fn run_cli() -> i32 {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut json_mode = false;
    let mut quiet = false;
    let mut args = Vec::new();

    for a in raw_args {
        match a.as_str() {
            "--json" => json_mode = true,
            "-q" | "--quiet" => quiet = true,
            "--no-color" => {}
            _ => args.push(a),
        }
    }

    if args.is_empty() {
        print_help();
        std::process::exit(EXIT_OK);
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let exit_code = match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            EXIT_OK
        }
        "-v" | "--version" | "version" => {
            if json_mode {
                println!(
                    "{}",
                    json!({ "version": unimount_core::VERSION, "platform": "macos", "edition": "rust-v2" })
                );
            } else {
                println!("unimount {} (macOS Native Rust Edition)", unimount_core::VERSION);
            }
            EXIT_OK
        }
        "about" => {
            let info = json!({
                "name": "UniMount by Mosyans",
                "version": unimount_core::VERSION,
                "platform": "macOS (Universal2 arm64 + x86_64, macOS 11 Big Sur → macOS 27)",
                "author": "Mochamad Syaiful Anwar",
                "repository": "https://github.com/mosyan/UniMount",
                "license": "MIT"
            });
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&info).unwrap_or_default());
            } else {
                println!("UniMount by Mosyans v{} — macOS Native Rust Edition", unimount_core::VERSION);
                println!("Created & Engineered by Mochamad Syaiful Anwar");
                println!("Universal2 (Apple Silicon + Intel/OCLP + AMD Hackintosh | macOS 11–27)");
            }
            EXIT_OK
        }
        "prompt" => {
            let fmt = flag_val(rest, "--format").unwrap_or_else(|| {
                if json_mode {
                    "json".to_string()
                } else {
                    "starship".to_string()
                }
            });
            let st = read_prompt_state().unwrap_or_default();
            let seg = format_prompt_segment(&st, &fmt);
            if !seg.is_empty() {
                println!("{}", seg);
            }
            EXIT_OK
        }
        "status" => {
            if has_flag(rest, "--sketchybar") {
                let st = read_prompt_state().unwrap_or_else(|| PromptState {
                    profile: "normal".to_string(),
                    ..Default::default()
                });
                println!("{}", serde_json::to_string(&format_sketchybar_json(&st)).unwrap_or_default());
                EXIT_OK
            } else {
                let res = call_daemon_api("status", json!({ "force": has_flag(rest, "--force") }));
                if json_mode {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                } else if !quiet {
                    let caps = &res["capabilities"];
                    println!(
                        "UniMount macOS Rust v{} | macOS {} ({}) | {} ({})",
                        unimount_core::VERSION,
                        caps["os_version"].as_str().unwrap_or("?"),
                        caps["os_codename"].as_str().unwrap_or("?"),
                        caps["hardware_class"].as_str().unwrap_or("?"),
                        caps["arch"].as_str().unwrap_or("?")
                    );
                    println!(
                        "Profile: {} | Partitions: {} | Mounted Images: {}",
                        res["mount_profile"].as_str().unwrap_or("normal"),
                        res["partitions"].as_array().map(|a| a.len()).unwrap_or(0),
                        res["mounted_images"].as_array().map(|a| a.len()).unwrap_or(0)
                    );
                }
                exit_code_for_response(&res)
            }
        }
        "ls" | "list" => {
            let show_all = has_flag(rest, "--all");
            let res = call_daemon_api("status", json!({}));
            if res["success"] != true {
                return print_result(&res, json_mode, quiet);
            }
            let mut parts = res["partitions"].as_array().cloned().unwrap_or_default();
            if !show_all {
                parts.retain(|p| p["rule"]["ignored"].as_bool() != Some(true));
            }
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&parts).unwrap_or_default());
            } else if !quiet {
                if parts.is_empty() {
                    println!("No foreign/mountable partitions detected.");
                } else {
                    println!("{:<10} {:<20} {:<10} {:<10} {:<12} MOUNT POINT", "BSD", "VOLUME", "FS", "SIZE", "STATE");
                    for p in parts {
                        let gb = p["size_bytes"].as_u64().unwrap_or(0) as f64 / (1024.0 * 1024.0 * 1024.0);
                        let st = if p["mounted"].as_bool().unwrap_or(false) {
                            if p["read_write"].as_bool().unwrap_or(false) { "R/W" } else { "R/O" }
                        } else {
                            "UNMOUNTED"
                        };
                        println!(
                            "{:<10} {:<20} {:<10} {:<10.1} {:<12} {}",
                            p["bsd_name"].as_str().unwrap_or("-"),
                            p["resolved_name"].as_str().unwrap_or("-"),
                            p["filesystem"].as_str().unwrap_or("-").to_uppercase(),
                            gb,
                            st,
                            p["mount_point"].as_str().unwrap_or("-")
                        );
                    }
                }
            }
            EXIT_OK
        }
        "info" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount info <id>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("status", json!({}));
            if res["success"] != true {
                return print_result(&res, json_mode, quiet);
            }
            let q_clean = id.trim_start_matches("/dev/").trim_start_matches('r').to_lowercase();
            let found = res["partitions"].as_array().and_then(|arr| {
                arr.iter().find(|p| {
                    p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                        || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(&q_clean)).unwrap_or(false)
                        || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                        || p["fs_label"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                        || p["mount_point"].as_str() == Some(id.as_str())
                })
            });
            match found {
                Some(p) => {
                    if !quiet || json_mode {
                        println!("{}", serde_json::to_string_pretty(p).unwrap_or_default());
                    }
                    EXIT_OK
                }
                None => {
                    eprintln!("Partition '{}' not found.", id);
                    EXIT_ERR
                }
            }
        }
        "mount" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount mount <id> [--rw|--ro]");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let mode = if has_flag(rest, "--ro") {
                Some("ro")
            } else if has_flag(rest, "--rw") {
                Some("rw")
            } else {
                None
            };
            let res = call_daemon_api("mount", json!({ "id": id, "mode": mode }));
            print_result(&res, json_mode, quiet)
        }
        "unmount" | "eject" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount unmount <id> [--force]");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("unmount", json!({ "id": id, "force": has_flag(rest, "--force") }));
            print_result(&res, json_mode, quiet)
        }
        "mount-all" => {
            let res = call_daemon_api("mount_all", json!({}));
            print_result(&res, json_mode, quiet)
        }
        "unmount-all" => {
            let res = call_daemon_api("unmount_all", json!({ "shutdown": has_flag(rest, "--shutdown") }));
            print_result(&res, json_mode, quiet)
        }
        "open" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount open <id|path>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let expanded = expand_cli_path(id);
            let target_mp = if std::path::Path::new(&expanded).is_dir() {
                expanded
            } else {
                // Resolve partition ID/label/UUID to its active mount_point
                let st = call_daemon_api("status", json!({}));
                let q_clean = id.trim_start_matches("/dev/").trim_start_matches('r').to_lowercase();
                st["partitions"]
                    .as_array()
                    .and_then(|arr| {
                        arr.iter().find(|p| {
                            p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                                || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(&q_clean)).unwrap_or(false)
                                || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                                || p["fs_label"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                        })
                    })
                    .and_then(|p| p["mount_point"].as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| id.to_string())
            };
            let res = call_daemon_api("open_finder", json!({ "mount_point": target_mp }));
            if res["success"] == true && res["delegated_to_client"] == true {
                if let Some(mp) = res["mount_point"].as_str() {
                    let _ = Command::new("/usr/bin/open").arg(mp).spawn();
                }
            }
            print_result(&res, json_mode, quiet)
        }
        "write-blocker" => {
            let pos = positional_args(rest, &[]);
            if pos.is_empty() {
                eprintln!("Usage: unimount write-blocker <id> [on|off|status]");
                std::process::exit(EXIT_INVALID_ARGS);
            }
            let target_id = pos[0];
            let sub = pos.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "on" | "off" => {
                    let enabled = sub == "on";
                    let res = call_daemon_api("toggle_write_blocker", json!({ "id": target_id, "enabled": enabled }));
                    print_result(&res, json_mode, quiet)
                }
                "status" => {
                    let st = call_daemon_api("status", json!({}));
                    if st["success"] != true {
                        return print_result(&st, json_mode, quiet);
                    }
                    let q_clean = target_id.trim_start_matches("/dev/").trim_start_matches('r').to_lowercase();
                    let found = st["partitions"].as_array().and_then(|arr| {
                        arr.iter().find(|p| {
                            p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(target_id)).unwrap_or(false)
                                || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(&q_clean)).unwrap_or(false)
                                || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(target_id)).unwrap_or(false)
                        })
                    });
                    if let Some(p) = found {
                        let wb = p["rule"]["write_blocker"].as_bool().unwrap_or(false);
                        let forensic = st["mount_profile"].as_str() == Some("forensic");
                        let out = json!({
                            "success": true,
                            "bsd_name": p["bsd_name"],
                            "gpt_uuid": p["gpt_uuid"],
                            "write_blocker": wb,
                            "forensic_profile": forensic,
                            "effective_strict_ro": wb || forensic
                        });
                        if json_mode {
                            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                        } else if !quiet {
                            println!(
                                "Write-Blocker ({}): {} (Forensic Profile: {})",
                                p["bsd_name"].as_str().unwrap_or(target_id),
                                if wb { "ON (0-Bit Strict R/O)" } else { "OFF" },
                                if forensic { "ACTIVE" } else { "inactive" }
                            );
                        }
                        EXIT_OK
                    } else {
                        eprintln!("Partition '{}' not found.", target_id);
                        EXIT_ERR
                    }
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "doctor" | "health" => {
            let pos = positional_args(rest, &[]);
            let id = pos.first().map(|s| s.as_str()).unwrap_or("");
            let res = if id.is_empty() {
                call_daemon_api("doctor", json!({}))
            } else {
                call_daemon_api("health", json!({ "id": id }))
            };
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if !quiet {
                println!("{}", res["message"].as_str().unwrap_or(""));
                if let Some(checks) = res["checks"].as_array() {
                    for c in checks {
                        let mark = if c["ok"] == true { "[OK]" } else { "[!!]" };
                        println!(
                            "  {} {:<36} {}",
                            mark,
                            c["check"].as_str().unwrap_or(""),
                            c["detail"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            if !id.is_empty() && res["healthy"].as_bool() == Some(false) {
                EXIT_ERR
            } else {
                exit_code_for_response(&res)
            }
        }
        "repair" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount repair <id>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("repair", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "locks" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount locks <id|mount_point>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("locks", json!({ "id": id }));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if !quiet {
                println!("{}", res["message"].as_str().unwrap_or(""));
                if let Some(arr) = res["locks"].as_array() {
                    for l in arr {
                        println!(
                            "  PID {:<7} {:<20} [{}] {}",
                            l["pid"].as_u64().unwrap_or(0),
                            l["command"].as_str().unwrap_or(""),
                            l["source"].as_str().unwrap_or(""),
                            l["path"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            if res["success"] != true {
                exit_code_for_response(&res)
            } else if res["locks"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                EXIT_LOCKED
            } else {
                EXIT_OK
            }
        }
        "kill-eject" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount kill-eject <id>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("kill_locks_and_eject", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "unlock" => {
            let pos = positional_args(rest, &["--type", "--password", "--key"]);
            let Some(raw_target) = pos.first() else {
                eprintln!("Usage: unimount unlock <target> [--rw|--ro] [--type T] [--password P] [--key K] [--stdin] [--keychain] [--save-keychain]");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let target_expanded = if std::path::Path::new(raw_target).exists() {
                expand_cli_path(raw_target)
            } else {
                (*raw_target).clone()
            };
            let target = &target_expanded;
            let use_kc = has_flag(rest, "--keychain");
            let save_kc = has_flag(rest, "--save-keychain");
            let mut pw = flag_val(rest, "--password").unwrap_or_default();
            let rk = flag_val(rest, "--key").unwrap_or_default();
            if has_flag(rest, "--stdin") {
                let mut s = String::new();
                let _ = io::stdin().read_to_string(&mut s);
                pw = s.trim_end_matches(&['\r', '\n'][..]).to_string();
            } else if !use_kc && pw.is_empty() && rk.is_empty() {
                pw = rpassword::prompt_password("Passphrase: ").unwrap_or_default();
            }
            let mode = if has_flag(rest, "--ro") { "ro" } else { "rw" };
            let et = flag_val(rest, "--type");
            let res = call_daemon_api(
                "unlock_encrypted",
                json!({
                    "target": target,
                    "password": pw,
                    "recovery_key": rk,
                    "encryption_type": et,
                    "mode": mode,
                    "use_keychain": use_kc,
                    "save_to_keychain": save_kc
                }),
            );
            zeroize_string(&mut pw);
            print_result(&res, json_mode, quiet)
        }
        "image" => {
            let Some(sub) = rest.first().map(|s| s.as_str()) else {
                eprintln!("Usage: unimount image <mount|unmount|inspect|convert|ls|engines> ...");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let sub_args = &rest[1..];
            match sub {
                "mount" => {
                    let pos = positional_args(sub_args, &[]);
                    let Some(fp_raw) = pos.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let fp = expand_cli_path(fp_raw);
                    let res = if has_flag(sub_args, "--ram") {
                        call_daemon_api("mount_image_ram_overlay", json!({ "file_path": fp }))
                    } else if has_flag(sub_args, "--overlay") || has_flag(sub_args, "--cow") {
                        call_daemon_api("mount_image_overlay", json!({ "file_path": fp }))
                    } else {
                        let mode = if has_flag(sub_args, "--rw") { "rw" } else { "ro" };
                        call_daemon_api("mount_image", json!({ "file_path": fp, "mode": mode }))
                    };
                    print_result(&res, json_mode, quiet)
                }
                "unmount" | "detach" => {
                    let pos = positional_args(sub_args, &[]);
                    let Some(id) = pos.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let oa = if has_flag(sub_args, "--commit") { "commit" } else { "discard" };
                    let res = call_daemon_api("unmount_image", json!({ "id": id, "overlay_action": oa }));
                    print_result(&res, json_mode, quiet)
                }
                "inspect" => {
                    let pos = positional_args(sub_args, &[]);
                    let Some(fp_raw) = pos.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let fp = expand_cli_path(fp_raw);
                    let res = call_daemon_api("inspect_image", json!({ "file_path": fp }));
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    } else if !quiet {
                        if let Some(rep) = res["report"].as_str() {
                            println!("{}", rep);
                        } else {
                            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                        }
                    }
                    exit_code_for_response(&res)
                }
                "convert" => {
                    let pos = positional_args(sub_args, &["--to", "-o", "--output"]);
                    let Some(fp_raw) = pos.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let fp = expand_cli_path(fp_raw);
                    let to = flag_val(sub_args, "--to").unwrap_or_else(|| "iso".to_string());
                    let out = flag_val(sub_args, "-o")
                        .or_else(|| flag_val(sub_args, "--output"))
                        .map(|s| expand_cli_path(&s));
                    let res = call_daemon_api(
                        "convert_image",
                        json!({ "file_path": fp, "target_format": to, "output_path": out }),
                    );
                    print_result(&res, json_mode, quiet)
                }
                "ls" | "list" => {
                    let res = call_daemon_api("status", json!({}));
                    if res["success"] != true {
                        return print_result(&res, json_mode, quiet);
                    }
                    if !quiet || json_mode {
                        println!("{}", serde_json::to_string_pretty(&res["mounted_images"]).unwrap_or_default());
                    }
                    EXIT_OK
                }
                "engines" => {
                    let res = call_daemon_api("status", json!({}));
                    if res["success"] != true {
                        return print_result(&res, json_mode, quiet);
                    }
                    if !quiet || json_mode {
                        println!("{}", serde_json::to_string_pretty(&res["image_engines"]).unwrap_or_default());
                    }
                    EXIT_OK
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "hash" => {
            let pos = positional_args(rest, &["--report", "--max-bytes"]);
            let Some(raw_target) = pos.first() else {
                eprintln!("Usage: unimount hash <target> [--allow-unlocked] [--report <file>] [--max-bytes N]");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let target = if std::path::Path::new(raw_target).exists() {
                expand_cli_path(raw_target)
            } else {
                (*raw_target).clone()
            };
            let req_wb = !has_flag(rest, "--allow-unlocked");
            let report = flag_val(rest, "--report").map(|s| expand_cli_path(&s));
            let max_bytes = flag_val(rest, "--max-bytes").and_then(|s| s.parse::<u64>().ok());
            let res = call_daemon_api(
                "hash_device",
                json!({
                    "target": target,
                    "require_write_blocker": req_wb,
                    "report_path": report,
                    "max_bytes": max_bytes
                }),
            );
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                exit_code_for_response(&res)
            } else if res["success"] == true && !quiet {
                println!("Target   : {}", res["target"].as_str().unwrap_or(""));
                println!("Bytes    : {} ({:.1} MB/s, F_NOCACHE={})", res["bytes_hashed"], res["throughput_mbps"].as_f64().unwrap_or(0.0), res["nocache_direct"]);
                println!("SHA-256  : {}", res["sha256"].as_str().unwrap_or(""));
                println!("BLAKE3   : {}", res["blake3"].as_str().unwrap_or(""));
                if let Some(rp) = res["report_path"].as_str() {
                    println!("Report   : {}", rp);
                }
                exit_code_for_response(&res)
            } else {
                print_result(&res, json_mode, quiet)
            }
        }
        "snapshot" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
            match sub {
                "ls" | "list" => {
                    let vol = rest.get(1).map(|s| s.as_str()).unwrap_or("/System/Volumes/Data");
                    let res = call_daemon_api("list_apfs_snapshots", json!({ "volume": vol }));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "mount" => {
                    let Some(snap) = rest.get(1) else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let vol = rest.get(2).map(|s| s.as_str()).unwrap_or("/System/Volumes/Data");
                    let res = call_daemon_api("mount_apfs_snapshot", json!({ "snapshot": snap, "volume": vol }));
                    print_result(&res, json_mode, quiet)
                }
                "unmount" => {
                    let Some(mp) = rest.get(1) else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let res = call_daemon_api("unmount_apfs_snapshot", json!({ "mount_point": mp }));
                    print_result(&res, json_mode, quiet)
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "sparsebundle" => {
            if rest.len() < 2 || !matches!(rest[0].as_str(), "inspect" | "repair") {
                eprintln!("Usage: unimount sparsebundle <inspect|repair> <path>");
                std::process::exit(EXIT_INVALID_ARGS);
            }
            let fix = rest[0] == "repair";
            let sp_path = expand_cli_path(&rest[1]);
            let res = call_daemon_api("repair_sparsebundle", json!({ "path": sp_path, "fix_locks": fix }));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                exit_code_for_response(&res)
            } else {
                print_result(&res, false, quiet)
            }
        }
        "usb-reset" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                eprintln!("Usage: unimount usb-reset <disk>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("reset_usb_port", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "boot" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("info");
            match sub {
                "info" => {
                    let res = call_daemon_api("inspect_boot_environment", json!({}));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "next" => {
                    let pos = positional_args(&rest[1..], &[]);
                    let Some(mp) = pos.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let res = call_daemon_api(
                        "set_next_boot_volume",
                        json!({ "mount_point": mp, "legacy_bootcamp": has_flag(rest, "--legacy") }),
                    );
                    print_result(&res, json_mode, quiet)
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "ddrescue" => {
            let pos = positional_args(rest, &["--mapfile"]);
            if pos.len() < 2 {
                eprintln!("Usage: unimount ddrescue <source> <dest_image> [--mapfile F]");
                std::process::exit(EXIT_INVALID_ARGS);
            }
            let src = if std::path::Path::new(pos[0]).exists() {
                expand_cli_path(pos[0])
            } else {
                pos[0].clone()
            };
            let dst = expand_cli_path(pos[1]);
            let map = flag_val(rest, "--mapfile").map(|s| expand_cli_path(&s));
            let res = call_daemon_api("ddrescue_clone", json!({ "source": src, "dest": dst, "mapfile": map }));
            print_result(&res, json_mode, quiet)
        }
        "mutations" => {
            if has_flag(rest, "--clear") {
                let res = call_daemon_api("clear_fsevents_mutations", json!({}));
                print_result(&res, json_mode, quiet)
            } else {
                let res = call_daemon_api("fsevents_mutations", json!({ "limit": 100 }));
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                EXIT_OK
            }
        }
        "capabilities" => {
            let res = call_daemon_api("get_platform_capabilities", json!({}));
            println!("{}", serde_json::to_string_pretty(&res["capabilities"]).unwrap_or_default());
            EXIT_OK
        }
        "web" => {
            let port = unimount_core::active_api_port();
            let url = format!("http://{}:{}/api", unimount_core::API_HOST, port);
            let mut req = http_agent(false)
                .post(&url)
                .set("Content-Type", "application/json");
            if let Some(tok) = read_api_token() {
                req = req.set("X-UniMount-Token", &tok);
            }
            let res = match req.send_json(json!({ "action": "issue_web_ticket" })) {
                Ok(resp) => resp.into_json::<Value>().unwrap_or_else(|_| json!({ "success": false })),
                Err(ureq::Error::Status(code, resp)) => resp.into_json::<Value>().unwrap_or_else(|_| {
                    json!({ "success": false, "message": format!("Daemon rejected ticket request (HTTP {}).", code) })
                }),
                Err(_) => json!({
                    "success": false,
                    "message": "UniMount daemon (`unimountd`) is offline. Start it via `sudo unimount setup` or `sudo unimountd --daemon` before launching `unimount web`."
                }),
            };
            if res["success"] == true {
                let ticket = res["ticket"].as_str().unwrap_or("");
                let ui_url = format!("http://127.0.0.1:{}/ui/?ticket={}", port, ticket);
                if json_mode {
                    println!("{}", json!({ "success": true, "url": ui_url, "ttl_seconds": 30 }));
                } else if !quiet {
                    println!("Opening UniMount Embedded Web Control Center (single-use 30s ticket)...");
                    let _ = Command::new("/usr/bin/open").arg(&ui_url).spawn();
                } else {
                    println!("{}", ui_url);
                }
                EXIT_OK
            } else {
                print_result(&res, json_mode, quiet)
            }
        }
        "tui" => match tui::run_tui(call_daemon_api) {
            Ok(()) => EXIT_OK,
            Err(e) => {
                eprintln!("TUI error: {}", e);
                EXIT_ERR
            }
        },
        "bench" | "benchmark" => {
            let pos = positional_args(rest, &[]);
            let Some(id) = pos.first() else {
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("benchmark_partition", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "profile" => {
            let pos = positional_args(rest, &[]);
            if let Some(p) = pos.first() {
                let res = call_daemon_api("set_mount_profile", json!({ "profile": p }));
                print_result(&res, json_mode, quiet)
            } else {
                let res = call_daemon_api("status", json!({}));
                if res["success"] != true {
                    return print_result(&res, json_mode, quiet);
                }
                println!("{}", res["mount_profile"].as_str().unwrap_or("normal"));
                EXIT_OK
            }
        }
        "debug-bundle" => {
            let res = call_daemon_api("export_debug_bundle", json!({}));
            print_result(&res, json_mode, quiet)
        }
        "rule" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
            if sub == "set" {
                let sub_args = &rest[1..];
                let pos = positional_args(
                    sub_args,
                    &[
                        "--boot", "--mode", "--policy", "--naming", "--label", "--icon",
                        "--symlink", "--ignore", "--junk", "--fsck",
                    ],
                );
                let Some(target_id) = pos.first() else {
                    eprintln!("Usage: unimount rule set <id> [--boot on|off] [--mode rw|ro] [--policy rw|ro|ignore] [--label NAME] [--icon ICON] [--symlink PATH] [--ignore on|off] [--junk on|off] [--fsck on|off]");
                    std::process::exit(EXIT_INVALID_ARGS);
                };
                let st = call_daemon_api("status", json!({}));
                if st["success"] != true {
                    return print_result(&st, json_mode, quiet);
                }
                let q_clean = target_id.trim_start_matches("/dev/").trim_start_matches('r').to_lowercase();
                let found = st["partitions"].as_array().and_then(|arr| {
                    arr.iter().find(|p| {
                        p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(target_id)).unwrap_or(false)
                            || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(&q_clean)).unwrap_or(false)
                            || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(target_id)).unwrap_or(false)
                    })
                });
                let Some(part) = found else {
                    eprintln!("Partition '{}' not found.", target_id);
                    return EXIT_ERR;
                };
                let uuid = part["gpt_uuid"].as_str().unwrap_or("").to_string();
                let mut rule = part["rule"].clone();
                if let Some(obj) = rule.as_object_mut() {
                    if let Some(v) = flag_val(sub_args, "--boot") {
                        obj.insert("auto_mount_boot".into(), json!(v == "on" || v == "true"));
                    }
                    if let Some(v) = flag_val(sub_args, "--mode").or_else(|| flag_val(sub_args, "--policy")) {
                        if v == "ignore" {
                            obj.insert("ignored".into(), json!(true));
                        } else {
                            obj.insert("mount_mode".into(), json!(v));
                        }
                    }
                    if let Some(v) = flag_val(sub_args, "--naming") {
                        obj.insert("naming_mode".into(), json!(v));
                    }
                    if let Some(v) = flag_val(sub_args, "--label") {
                        obj.insert("custom_name".into(), json!(v));
                        obj.insert("naming_mode".into(), json!("custom"));
                    }
                    if let Some(v) = flag_val(sub_args, "--icon") {
                        obj.insert("custom_icon".into(), json!(v));
                    }
                    if let Some(v) = flag_val(sub_args, "--ignore") {
                        obj.insert("ignored".into(), json!(v == "on" || v == "true"));
                    }
                    if let Some(v) = flag_val(sub_args, "--junk") {
                        let on = v == "on" || v == "true";
                        obj.insert("anti_macos_junk".into(), json!(on));
                        obj.insert("disable_spotlight".into(), json!(on));
                    }
                    if let Some(v) = flag_val(sub_args, "--fsck") {
                        obj.insert("run_fsck_premount".into(), json!(v == "on" || v == "true"));
                    }
                }
                let res = call_daemon_api("save_rule", json!({ "gpt_uuid": uuid, "rule": rule }));
                if let Some(sym) = flag_val(sub_args, "--symlink") {
                    let sres = call_daemon_api("set_symlink_pin", json!({ "gpt_uuid": uuid, "symlink_path": sym }));
                    if sres["success"] != true {
                        return print_result(&sres, json_mode, quiet);
                    }
                }
                print_result(&res, json_mode, quiet)
            } else {
                let res = call_daemon_api("status", json!({}));
                if res["success"] != true {
                    return print_result(&res, json_mode, quiet);
                }
                println!("{}", serde_json::to_string_pretty(&res["config"]["partition_rules"]).unwrap_or_default());
                EXIT_OK
            }
        }
        "guard" => {
            let mut updates = serde_json::Map::new();
            if let Some(v) = flag_val(rest, "--boot") {
                updates.insert("auto_mount_on_boot".into(), json!(v == "on" || v == "true"));
            }
            if let Some(v) = flag_val(rest, "--shutdown") {
                updates.insert("safe_unmount_on_shutdown".into(), json!(v == "on" || v == "true"));
            }
            if let Some(v) = flag_val(rest, "--sleep") {
                updates.insert("unmount_on_sleep".into(), json!(v == "on" || v == "true"));
            }
            if let Some(v) = flag_val(rest, "--junk") {
                let on = v == "on" || v == "true";
                updates.insert("anti_macos_junk".into(), json!(on));
                updates.insert("disable_spotlight_indexing".into(), json!(on));
            }
            if updates.is_empty() {
                let res = call_daemon_api("status", json!({}));
                if res["success"] != true {
                    return print_result(&res, json_mode, quiet);
                }
                println!("{}", serde_json::to_string_pretty(&res["config"]["global_settings"]).unwrap_or_default());
                EXIT_OK
            } else {
                let res = call_daemon_api("save_global", json!({ "global_settings": Value::Object(updates) }));
                print_result(&res, json_mode, quiet)
            }
        }
        "logs" => {
            let limit = flag_val(rest, "--tail")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(80);
            if has_flag(rest, "-f") || has_flag(rest, "--follow") {
                let log_p = unimount_core::logging::active_log_path();
                let st = Command::new("/usr/bin/tail")
                    .args(["-n", &limit.to_string(), "-f", &log_p.to_string_lossy()])
                    .status();
                return if st.map(|s| s.success()).unwrap_or(false) { EXIT_OK } else { EXIT_ERR };
            }
            let res = call_daemon_api("logs", json!({ "limit": limit }));
            if res["success"] != true {
                return print_result(&res, json_mode, quiet);
            }
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if let Some(arr) = res["logs"].as_array() {
                for l in arr {
                    if let Some(s) = l.as_str() {
                        println!("{}", s);
                    }
                }
            }
            EXIT_OK
        }
        "engines" => {
            let res = call_daemon_api("status", json!({}));
            if res["success"] != true {
                return print_result(&res, json_mode, quiet);
            }
            println!("{}", serde_json::to_string_pretty(&res["engines"]).unwrap_or_default());
            EXIT_OK
        }
        "install-engine" => {
            let pos = positional_args(rest, &[]);
            let Some(eng) = pos.first() else {
                eprintln!("Usage: unimount install-engine <fuse_t|ntfs|fuse2fs|freebsd_bridge|fuse_ufs_ng|zfs|crypto|qemu|forensics|install_system>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_daemon_api(
                "install_engine",
                json!({ "engine": eng, "label": eng, "async_job": true }),
            );
            if res["success"] != true {
                return print_result(&res, json_mode, quiet);
            }
            if res["async"] == true {
                if let Some(job_id) = res["job_id"].as_str() {
                    if !json_mode && !quiet {
                        println!(
                            "==> Starting 1-Click macOS install '{}' (job: {})...",
                            eng, job_id
                        );
                    }
                    let mut cursor: usize = 0;
                    loop {
                        let st = call_daemon_api(
                            "install_job_status",
                            json!({ "job_id": job_id, "since_line": cursor }),
                        );
                        if st["success"] != true {
                            return print_result(&st, json_mode, quiet);
                        }
                        if !json_mode && !quiet {
                            if let Some(lines) = st["logs"].as_array() {
                                for l in lines {
                                    if let Some(s) = l.as_str() {
                                        println!("{}", s);
                                    }
                                }
                            }
                        }
                        if let Some(next) = st["next_line"].as_u64() {
                            cursor = next as usize;
                        }
                        let status = st["job"]["status"].as_str().unwrap_or("failed");
                        if !matches!(status, "queued" | "running") {
                            if json_mode {
                                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                            }
                            return if status == "succeeded" { EXIT_OK } else { EXIT_ERR };
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            print_result(&res, json_mode, quiet)
        }
        "setup" => {
            let res = call_daemon_api("install_system", json!({ "async_job": true }));
            if res["success"] == true && res["async"] == true {
                if let Some(job_id) = res["job_id"].as_str() {
                    if !json_mode && !quiet {
                        println!("==> Starting UniMount macOS setup (job: {})...", job_id);
                    }
                    let mut cursor: usize = 0;
                    loop {
                        let st = call_daemon_api(
                            "install_job_status",
                            json!({ "job_id": job_id, "since_line": cursor }),
                        );
                        if st["success"] != true {
                            return print_result(&st, json_mode, quiet);
                        }
                        if !json_mode && !quiet {
                            if let Some(lines) = st["logs"].as_array() {
                                for l in lines {
                                    if let Some(s) = l.as_str() {
                                        println!("{}", s);
                                    }
                                }
                            }
                        }
                        if let Some(next) = st["next_line"].as_u64() {
                            cursor = next as usize;
                        }
                        let status = st["job"]["status"].as_str().unwrap_or("failed");
                        if !matches!(status, "queued" | "running") {
                            if json_mode {
                                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                            }
                            return if status == "succeeded" { EXIT_OK } else { EXIT_ERR };
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            print_result(&res, json_mode, quiet)
        }
        "completions" => {
            let Some(sh) = rest.first() else {
                eprintln!("Usage: unimount completions <zsh|bash|fish>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            match completions::print_completions(sh) {
                Ok(script) => {
                    print!("{}", script);
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("{}", e);
                    EXIT_INVALID_ARGS
                }
            }
        }
        unknown => {
            eprintln!("Unknown command '{}'. Run `unimount help` for usage.", unknown);
            EXIT_INVALID_ARGS
        }
    };

    exit_code
}
