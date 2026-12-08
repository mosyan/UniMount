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
    } else if !quiet {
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
           rule ls | logs [--tail N] | engines | setup | completions <zsh|bash|fish> | about | version",
        unimount_core::VERSION
    );
}

fn main() {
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
            let res = call_daemon_api("status", json!({}));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res["partitions"]).unwrap_or_default());
            } else if !quiet {
                let parts = res["partitions"].as_array().cloned().unwrap_or_default();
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
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount info <id>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("status", json!({}));
            let found = res["partitions"].as_array().and_then(|arr| {
                arr.iter().find(|p| {
                    p["gpt_uuid"].as_str() == Some(id)
                        || p["bsd_name"].as_str() == Some(id.trim_start_matches("/dev/"))
                        || p["resolved_name"].as_str() == Some(id)
                })
            });
            match found {
                Some(p) => {
                    println!("{}", serde_json::to_string_pretty(p).unwrap_or_default());
                    EXIT_OK
                }
                None => {
                    eprintln!("Partition '{}' not found.", id);
                    EXIT_ERR
                }
            }
        }
        "mount" => {
            let Some(id) = rest.first() else {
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
            let Some(id) = rest.first() else {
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
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount open <id|path>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("open_finder", json!({ "mount_point": id }));
            print_result(&res, json_mode, quiet)
        }
        "write-blocker" => {
            if rest.len() < 2 {
                eprintln!("Usage: unimount write-blocker <id> <on|off|status>");
                std::process::exit(EXIT_INVALID_ARGS);
            }
            match rest[1].as_str() {
                "on" | "off" => {
                    let enabled = rest[1] == "on";
                    let res = call_daemon_api("toggle_write_blocker", json!({ "id": rest[0], "enabled": enabled }));
                    print_result(&res, json_mode, quiet)
                }
                "status" => {
                    let res = call_daemon_api("status", json!({}));
                    println!("{}", serde_json::to_string_pretty(&res["mount_profile"]).unwrap_or_default());
                    EXIT_OK
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "doctor" | "health" => {
            let id = rest.first().map(|s| s.as_str()).unwrap_or("");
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
            exit_code_for_response(&res)
        }
        "repair" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount repair <id>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("repair", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "locks" => {
            let Some(id) = rest.first() else {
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
            exit_code_for_response(&res)
        }
        "kill-eject" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount kill-eject <id>");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("kill_locks_and_eject", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "unlock" => {
            let Some(target) = rest.first() else {
                eprintln!("Usage: unimount unlock <target> [--rw|--ro] [--type T] [--password P] [--key K] [--stdin] [--keychain] [--save-keychain]");
                std::process::exit(EXIT_INVALID_ARGS);
            };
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
                    let Some(fp) = sub_args.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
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
                    let Some(id) = sub_args.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let oa = if has_flag(sub_args, "--commit") { "commit" } else { "discard" };
                    let res = call_daemon_api("unmount_image", json!({ "id": id, "overlay_action": oa }));
                    print_result(&res, json_mode, quiet)
                }
                "inspect" => {
                    let Some(fp) = sub_args.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let res = call_daemon_api("inspect_image", json!({ "file_path": fp }));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "convert" => {
                    let Some(fp) = sub_args.first() else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let to = flag_val(sub_args, "--to").unwrap_or_else(|| "iso".to_string());
                    let out = flag_val(sub_args, "-o").or_else(|| flag_val(sub_args, "--output"));
                    let res = call_daemon_api(
                        "convert_image",
                        json!({ "file_path": fp, "target_format": to, "output_path": out }),
                    );
                    print_result(&res, json_mode, quiet)
                }
                "ls" | "list" => {
                    let res = call_daemon_api("status", json!({}));
                    println!("{}", serde_json::to_string_pretty(&res["mounted_images"]).unwrap_or_default());
                    EXIT_OK
                }
                "engines" => {
                    let res = call_daemon_api("status", json!({}));
                    println!("{}", serde_json::to_string_pretty(&res["image_engines"]).unwrap_or_default());
                    EXIT_OK
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "hash" => {
            let Some(target) = rest.first() else {
                eprintln!("Usage: unimount hash <target> [--allow-unlocked] [--report <file>] [--max-bytes N]");
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let req_wb = !has_flag(rest, "--allow-unlocked");
            let report = flag_val(rest, "--report");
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
                    let vol = rest.get(1).map(|s| s.as_str()).unwrap_or("/");
                    let res = call_daemon_api("list_apfs_snapshots", json!({ "volume": vol }));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "mount" => {
                    let Some(snap) = rest.get(1) else {
                        std::process::exit(EXIT_INVALID_ARGS);
                    };
                    let vol = rest.get(2).map(|s| s.as_str()).unwrap_or("/");
                    let res = call_daemon_api("mount_apfs_snapshot", json!({ "snapshot": snap, "volume": vol }));
                    print_result(&res, json_mode, quiet)
                }
                _ => EXIT_INVALID_ARGS,
            }
        }
        "sparsebundle" => {
            if rest.len() < 2 {
                eprintln!("Usage: unimount sparsebundle <inspect|repair> <path>");
                std::process::exit(EXIT_INVALID_ARGS);
            }
            let fix = rest[0] == "repair";
            let res = call_daemon_api("repair_sparsebundle", json!({ "path": rest[1], "fix_locks": fix }));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                exit_code_for_response(&res)
            } else {
                print_result(&res, false, quiet)
            }
        }
        "usb-reset" => {
            let Some(id) = rest.first() else {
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
                    let Some(mp) = rest.get(1) else {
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
            if rest.len() < 2 {
                eprintln!("Usage: unimount ddrescue <source> <dest_image> [--mapfile F]");
                std::process::exit(EXIT_INVALID_ARGS);
            }
            let map = flag_val(rest, "--mapfile");
            let res = call_daemon_api("ddrescue_clone", json!({ "source": rest[0], "dest": rest[1], "mapfile": map }));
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
            let res = call_daemon_api("issue_web_ticket", json!({}));
            if res["success"] == true {
                let ticket = res["ticket"].as_str().unwrap_or("");
                let port = std::env::var("UNIMOUNT_API_PORT")
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(unimount_core::API_PORT);
                let url = format!("http://127.0.0.1:{}/ui/?ticket={}", port, ticket);
                if json_mode {
                    println!("{}", json!({ "success": true, "url": url, "ttl_seconds": 30 }));
                } else {
                    println!("Opening UniMount Embedded Web Control Center (single-use 30s ticket)...");
                    let _ = Command::new("/usr/bin/open").arg(&url).spawn();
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
            let Some(id) = rest.first() else {
                std::process::exit(EXIT_INVALID_ARGS);
            };
            let res = call_daemon_api("benchmark_partition", json!({ "id": id }));
            print_result(&res, json_mode, quiet)
        }
        "profile" => {
            if let Some(p) = rest.first() {
                let res = call_daemon_api("set_mount_profile", json!({ "profile": p }));
                print_result(&res, json_mode, quiet)
            } else {
                let res = call_daemon_api("status", json!({}));
                println!("{}", res["mount_profile"].as_str().unwrap_or("normal"));
                EXIT_OK
            }
        }
        "debug-bundle" => {
            let res = call_daemon_api("export_debug_bundle", json!({}));
            print_result(&res, json_mode, quiet)
        }
        "rule" => {
            let res = call_daemon_api("status", json!({}));
            println!("{}", serde_json::to_string_pretty(&res["config"]["partition_rules"]).unwrap_or_default());
            EXIT_OK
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
                updates.insert("anti_macos_junk".into(), json!(v == "on" || v == "true"));
            }
            if updates.is_empty() {
                let res = call_daemon_api("status", json!({}));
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
            let res = call_daemon_api("logs", json!({ "limit": limit }));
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
            println!("{}", serde_json::to_string_pretty(&res["engines"]).unwrap_or_default());
            EXIT_OK
        }
        "setup" => {
            let res = call_daemon_api("install_system", json!({}));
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

    std::process::exit(exit_code);
}
