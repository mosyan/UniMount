//! UniMount Official Windows CLI (`unimount.exe`)
//! 100% Feature Parity with macOS `bin/unimount` & Control Center GUI.

mod completions;

use serde_json::{json, Value};
use std::io::{self, BufRead, IsTerminal};
use std::path::Path;
use std::process::{exit, Command};
use std::time::Duration;
use unimount_core::dispatcher::handle_action;
use unimount_core::logging::active_log_path;
use unimount_core::{API_HOST, API_PORT, VERSION};

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_INVALID_ARGS: i32 = 2;
const EXIT_LOCKED: i32 = 3;
const EXIT_WRITE_BLOCKED: i32 = 4;
const EXIT_MISSING_ENG: i32 = 5;

struct GlobalOpts {
    json_mode: bool,
    quiet_mode: bool,
    no_color: bool,
}

impl GlobalOpts {
    fn color(&self, code: &str, text: &str) -> String {
        if self.no_color {
            text.to_string()
        } else {
            format!("\x1b[{}m{}\x1b[0m", code, text)
        }
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gb >= 1.0 {
        format!("{:.1} GB", gb)
    } else {
        format!("{:.0} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn api_call(action: &str, mut payload: Value, timeout_secs: u64) -> Value {
    if !payload.is_object() {
        payload = json!({});
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_string(), json!(action));
    }
    let url = format!("http://{}:{}/api", API_HOST, API_PORT);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(2))
        .timeout_read(Duration::from_secs(timeout_secs))
        .build();

    let mut req = agent
        .post(&url)
        .set("Content-Type", "application/json");
    if let Some(tok) = unimount_core::security::read_api_token() {
        req = req.set("X-UniMount-Token", &tok);
    }

    match req.send_string(&payload.to_string()) {
        Ok(resp) => {
            if let Ok(text) = resp.into_string() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                    return parsed;
                }
            }
            json!({ "success": false, "message": "Invalid JSON response from UniMount service." })
        }
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            if let Ok(mut parsed) = serde_json::from_str::<Value>(&text) {
                if let Some(obj) = parsed.as_object_mut() {
                    obj.entry("http_status").or_insert(json!(code));
                }
                return parsed;
            }
            json!({
                "success": false,
                "http_status": code,
                "message": format!("UniMount service rejected request (HTTP {}): {}", code, text.trim())
            })
        }
        Err(ureq::Error::Transport(_)) => {
            // Fallback to direct in-process core dispatcher when Windows Service is offline
            handle_action(action, &payload)
        }
    }
}

fn init_windows_console() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleCP, SetConsoleMode, SetConsoleOutputCP,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
        };
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
        for handle_id in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = GetStdHandle(handle_id);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let mut mode = 0u32;
                if GetConsoleMode(h, &mut mode) != 0 {
                    let _ = SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
    }
}

fn resolve_abs_win_path(raw: &str) -> String {
    let joined = {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(p)
        } else {
            p.to_path_buf()
        }
    };
    let best = std::fs::canonicalize(&joined).unwrap_or(joined);
    unimount_core::security::strip_verbatim_prefix(&best.to_string_lossy())
}

fn positional_args<'a>(args: &'a [String], value_flags: &[&str]) -> Vec<&'a String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if value_flags.iter().any(|f| *f == a.as_str()) {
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

fn parse_bool_flag(val: &str, flag: &str) -> Result<bool, i32> {
    match val.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        _ => {
            eprintln!("Invalid value '{}' for {}. Expected: on | off | true | false", val, flag);
            Err(EXIT_INVALID_ARGS)
        }
    }
}

fn resolve_partition<'a>(state: &'a Value, query: &str) -> Option<&'a Value> {
    let q = query
        .trim()
        .trim_start_matches(r"\\.\")
        .trim_end_matches('\\');
    if q.is_empty() {
        return None;
    }
    state.get("partitions")?.as_array()?.iter().find(|p| {
        let eq = |k: &str| {
            p.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('\\').eq_ignore_ascii_case(q))
                .unwrap_or(false)
        };
        eq("gpt_uuid") || eq("bsd_name") || eq("resolved_name") || eq("mount_point") || eq("fs_label")
    })
}

fn emit_result(opts: &GlobalOpts, res: &Value, ok_exit: i32) -> i32 {
    let ok = res.get("success").and_then(|v| v.as_bool()) == Some(true);
    if opts.json_mode {
        println!("{}", serde_json::to_string_pretty(res).unwrap_or_default());
    } else if !opts.quiet_mode {
        let prefix = if ok {
            opts.color("32", "✔")
        } else {
            opts.color("31", "✖")
        };
        let msg = res
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or(if ok { "Done." } else { "Failed." });
        if ok {
            println!("{} {}", prefix, msg);
        } else {
            eprintln!("{} {}", prefix, msg);
        }
    } else if ok {
        if let Some(mp) = res.get("mount_point").and_then(|v| v.as_str()) {
            println!("{}", mp);
        }
    } else if let Some(msg) = res.get("message").and_then(|v| v.as_str()) {
        eprintln!("{}", msg);
    }

    if ok {
        return ok_exit;
    }
    if res.get("write_blocked").and_then(|v| v.as_bool()) == Some(true) {
        return EXIT_WRITE_BLOCKED;
    }
    if res
        .get("locked_by")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false)
    {
        return EXIT_LOCKED;
    }
    if res.get("missing_driver").is_some() {
        return EXIT_MISSING_ENG;
    }
    EXIT_ERROR
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn print_table(opts: &GlobalOpts, headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, col) in r.iter().enumerate() {
            let len = strip_ansi(col).chars().count();
            if i < widths.len() && len > widths[i] {
                widths[i] = len;
            }
        }
    }

    let fmt_row = |cols: &[String]| -> String {
        cols.iter()
            .enumerate()
            .map(|(i, val)| {
                let len = strip_ansi(val).chars().count();
                let pad = widths.get(i).copied().unwrap_or(0).saturating_sub(len);
                format!("{}{}", val, " ".repeat(pad))
            })
            .collect::<Vec<_>>()
            .join("  ")
    };

    let hdrs: Vec<String> = headers.iter().map(|s| s.to_string()).collect();
    println!("{}", opts.color("1;37", &fmt_row(&hdrs)));
    let sep = widths
        .iter()
        .map(|&w| "─".repeat(w))
        .collect::<Vec<_>>()
        .join("  ");
    println!("{}", opts.color("90", &sep));
    for r in rows {
        println!("{}", fmt_row(r));
    }
}

fn print_help(opts: &GlobalOpts) {
    println!(
        "{} {} — Universal Partition Mounter, Forensic Write-Blocker & Image Tool (Windows Native)\n\
Created by Mochamad Syaiful Anwar (https://mosyans.web.id)\n\n\
{}\n  unimount <command> [arguments] [options]\n\n\
{}\n\
  ls, list [--all]              List partitions & mount status\n\
  status                        Show service, engines, and partitions summary\n\
  info <id>                     Show full metadata & GPT UUID for a partition\n\
  mount <id> [--rw | --ro]      Mount partition (by disk0pX, label, drive, or GPT UUID)\n\
  unmount <id> [--force]        Safe unmount (flush buffers + clean junk + dismount)\n\
  mount-all                     Mount all enabled auto-mount partitions\n\
  unmount-all [--shutdown]      Safe unmount all non-OS partitions\n\
  open <id>                     Open mounted volume in Windows File Explorer\n\n\
{}\n\
  write-blocker <id> <on|off|status>   Toggle 0-bit Kernel Read-Only Write-Blocker\n\
  doctor [id]                          System diagnostics (no args) or partition health check\n\
  repair <id>                          Safe Check & Repair (chkdsk /F / e2fsck -p)\n\
  locks <id>                           Show processes locking a volume (Restart Manager / handle)\n\
  kill-eject <id>                      Kill locking processes & force safe eject\n\n\
{}\n\
  unlock <target> [--rw|--ro] [--type bitlocker|luks2|veracrypt] [--key <48-digit>] [--stdin]\n\
  image mount <file> [--rw|--ro|--overlay]     Mount image/archive (or CoW overlay)\n\
  image unmount <id|path> [--discard|--commit] Unmount image (or discard/commit overlay)\n\
  image inspect <file>                         Inspect 64KB magic bytes & contents\n\
  image convert <file> --to <fmt> [-o out]     Convert .vmdk/.qcow2/.vhdx/.vdi/.raw\n\
  image ls | image engines                     List mounted images or image engine readiness\n\n\
{}\n\
  bench <id>                    Run Quick I/O Speed Benchmark (64MB Seq Write/Read)\n\
  profile [normal|forensic|minimalist]  View or switch active Mount Profile\n\
  debug-bundle                  Export logs, engine versions & status to .zip on Desktop\n\
  rule ls | rule set <id> [flags]       Manage Per-UUID rules (--boot, --policy, --label, --drive-letter, --icon, --symlink, --ignore, --junk, --fsck)\n\
  guard [--boot --shutdown --junk]      View or set global safety guard toggles\n\
  disable-fast-startup                  Disable Windows Fast Startup (HiberbootEnabled=0) for safe multi-boot\n\
  logs [--tail N] [-f|--follow]         View or stream unimountd.log\n\
  engines | install-engine <name>       Show engine status or 1-Click install engine (live logs)\n\
  setup [--optional]                    Run Windows Non-WSL driver & service setup (live logs)\n\
  completions <powershell|bash|zsh|fish> Print shell completion script\n\
  about | version | help                Show app info, version, or help\n\n\
{}\n\
  --json                        Output machine-readable JSON\n\
  --quiet, -q                   Minimal output\n\
  --no-color                    Disable ANSI colors",
        opts.color("1;36", "UniMount CLI"),
        opts.color("90", &format!("v{}", VERSION)),
        opts.color("1", "USAGE:"),
        opts.color("1", "DISKS & PARTITIONS:"),
        opts.color("1", "FORENSIC WRITE-BLOCKER & DISK DOCTOR:"),
        opts.color("1", "ENCRYPTED DRIVES & IMAGES / ARCHIVES:"),
        opts.color("1", "BENCHMARK, PROFILES, RULES & DIAGNOSTICS:"),
        opts.color("1", "GLOBAL FLAGS:"),
    );
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    init_windows_console();
    let mut raw_args: Vec<String> = std::env::args().skip(1).collect();

    let mut json_mode = false;
    let mut quiet_mode = false;
    let mut no_color_flag = false;

    raw_args.retain(|a| match a.as_str() {
        "--json" => {
            json_mode = true;
            false
        }
        "--quiet" | "-q" => {
            quiet_mode = true;
            false
        }
        "--no-color" => {
            no_color_flag = true;
            false
        }
        _ => true,
    });

    let opts = GlobalOpts {
        json_mode,
        quiet_mode,
        no_color: no_color_flag || !io::stdout().is_terminal() || std::env::var_os("NO_COLOR").is_some(),
    };

    let cmd = if raw_args.is_empty() {
        "help".to_string()
    } else {
        raw_args.remove(0)
    };

    let code = run_command(&opts, &cmd, &raw_args);
    exit(code);
}

fn run_command(opts: &GlobalOpts, cmd: &str, args: &[String]) -> i32 {
    match cmd {
        "help" | "--help" | "-h" => {
            print_help(opts);
            EXIT_OK
        }

        "version" | "--version" | "-v" => {
            if opts.json_mode {
                println!(
                    "{}",
                    json!({
                        "name": "unimount",
                        "version": VERSION,
                        "platform": "windows",
                        "author": "Mochamad Syaiful Anwar",
                        "github_owner": "https://github.com/mosyan",
                        "repository": "https://github.com/mosyan/UniMount",
                        "url": "https://mosyans.web.id"
                    })
                );
            } else {
                println!("unimount v{} (Windows Native)", VERSION);
            }
            EXIT_OK
        }

        "about" => {
            if opts.json_mode {
                println!(
                    "{}",
                    json!({
                        "name": "UniMount",
                        "version": VERSION,
                        "platform": "windows",
                        "author": "Mochamad Syaiful Anwar",
                        "github_owner": "https://github.com/mosyan/UniMount",
                        "repository": "https://github.com/mosyan/UniMount",
                        "github_contributor": "https://github.com/mosyan",
                        "website": "https://mosyans.web.id",
                        "description": "Universal Partition Mounter, Forensic Write-Blocker, Images/Archives & Crypto Mounter for Windows (Strict Non-WSL)."
                    })
                );
            } else {
                println!(
                    "{} — Universal Partition Mounter & Multi-Boot Protection Daemon (Windows Native)",
                    opts.color("1;36", &format!("UniMount v{}", VERSION))
                );
                println!("Features: NTFS/EXT4/Btrfs/UFS2/ZFS, 0-Bit Write-Blocker, Smart Disk Doctor, BitLocker/LUKS2/VeraCrypt, Images & CoW Overlay");
                println!(
                    "Created & Engineered by {} — {}",
                    opts.color("1", "Mochamad Syaiful Anwar"),
                    opts.color("4;34", "https://mosyans.web.id")
                );
                println!(
                    "GitHub: Repository {} (https://github.com/mosyan/UniMount)",
                    opts.color("36", "@mosyan")
                );
            }
            EXIT_OK
        }

        "ls" | "list" => {
            let show_all = args.iter().any(|a| a == "--all");
            let st = api_call("status", json!({}), 35);
            if st["success"] != true {
                return emit_result(opts, &st, EXIT_OK);
            }
            let mut parts = st["partitions"].as_array().cloned().unwrap_or_default();
            if !show_all {
                parts.retain(|p| p.pointer("/rule/ignored").and_then(|v| v.as_bool()) != Some(true));
            }
            if opts.json_mode {
                println!("{}", serde_json::to_string_pretty(&parts).unwrap_or_default());
            } else if parts.is_empty() {
                println!("{}", opts.color("33", "No partitions detected."));
            } else {
                let rows: Vec<Vec<String>> = parts
                    .iter()
                    .map(|p| {
                        let wb = p.pointer("/rule/write_blocker").and_then(|v| v.as_bool()) == Some(true);
                        let is_host_os = p["is_host_os_drive"].as_bool() == Some(true);
                        let mounted = p["mounted"].as_bool() == Some(true);
                        let rw = p["read_write"].as_bool() == Some(true);
                        let enc = p["encrypted"].as_bool() == Some(true);
                        let status = if is_host_os {
                            opts.color("36", "System OS")
                        } else if mounted {
                            if rw {
                                opts.color("32", "Mounted R/W")
                            } else {
                                opts.color("33", "Mounted R/O")
                            }
                        } else if enc {
                            opts.color("31", "Locked (Enc)")
                        } else {
                            opts.color("90", "Unmounted")
                        };
                        let wb_str = if is_host_os {
                            opts.color("36", "PROTECTED")
                        } else if wb {
                            opts.color("33", "STRICT R/O")
                        } else {
                            opts.color("90", "off")
                        };
                        let sz = p["size_bytes"].as_u64().unwrap_or(0);
                        let free = p["free_bytes"].as_u64().unwrap_or(0);
                        let cap = if free > 0 {
                            format!("{} ({} free)", fmt_bytes(sz), fmt_bytes(free))
                        } else {
                            fmt_bytes(sz)
                        };
                        vec![
                            p["bsd_name"].as_str().unwrap_or("-").to_string(),
                            p["resolved_name"].as_str().unwrap_or("-").to_string(),
                            p["filesystem"].as_str().unwrap_or("-").to_uppercase(),
                            status,
                            wb_str,
                            cap,
                            if mounted {
                                p["mount_point"].as_str().unwrap_or("-").to_string()
                            } else {
                                "-".to_string()
                            },
                        ]
                    })
                    .collect();
                print_table(
                    opts,
                    &["DISK", "NAME", "FS", "STATUS", "WRITE-BLOCKER", "CAPACITY", "MOUNTPOINT"],
                    &rows,
                );
            }
            EXIT_OK
        }

        "status" => {
            let st = api_call("status", json!({}), 35);
            if opts.json_mode {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return if st["success"] == true { EXIT_OK } else { EXIT_ERROR };
            }
            if st["success"] != true {
                return emit_result(opts, &st, EXIT_OK);
            }
            let daemon_ok = st["running_as_root"].as_bool() == Some(true);
            let winfsp_ok = st.pointer("/engines/winfsp/installed").and_then(|v| v.as_bool()) == Some(true);
            let p_count = st["partitions"].as_array().map(|a| a.len()).unwrap_or(0);
            let i_count = st["mounted_images"].as_array().map(|a| a.len()).unwrap_or(0);
            println!("{}", opts.color("1;36", "UniMount System Status (Windows Native)"));
            println!(
                "  Windows Service : {}",
                if daemon_ok {
                    opts.color("32", &format!("Active (PID {})", st["daemon_pid"]))
                } else {
                    opts.color("33", "User Mode (Run: unimount setup)")
                }
            );
            println!(
                "  WinFsp Driver   : {}",
                if winfsp_ok {
                    opts.color("32", "Active (Strict Non-WSL)")
                } else {
                    opts.color("33", "Optional / Missing")
                }
            );
            println!("  Partitions      : {} detected | Mounted Images: {}", p_count, i_count);
            EXIT_OK
        }

        "info" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount info <disk0pX | name | E: | uuid>");
                return EXIT_INVALID_ARGS;
            };
            let st = api_call("status", json!({}), 35);
            let Some(part) = resolve_partition(&st, target) else {
                eprintln!("{}", opts.color("31", &format!("Partition '{}' not found.", target)));
                return EXIT_ERROR;
            };
            if opts.json_mode {
                println!("{}", serde_json::to_string_pretty(part).unwrap_or_default());
            } else if let Some(obj) = part.as_object() {
                for (k, v) in obj {
                    if k == "rule" {
                        continue;
                    }
                    println!("  {:<20} {}", opts.color("36", k), v);
                }
                println!("  {:<20} {}", opts.color("36", "rule"), part["rule"]);
            }
            EXIT_OK
        }

        "mount" => {
            let pos = positional_args(args, &[]);
            let Some(target) = pos.first().copied() else {
                eprintln!("Usage: unimount mount <id> [--rw | --ro]");
                return EXIT_INVALID_ARGS;
            };
            let mode = if args.iter().any(|a| a == "--ro") {
                Some("ro")
            } else if args.iter().any(|a| a == "--rw") {
                Some("rw")
            } else {
                None
            };
            let st = api_call("status", json!({}), 35);
            let part = resolve_partition(&st, target);
            let id = part
                .and_then(|p| p["gpt_uuid"].as_str())
                .unwrap_or(target.as_str());
            let eff_mode = mode
                .or_else(|| part.and_then(|p| p.pointer("/rule/mount_mode")).and_then(|v| v.as_str()))
                .unwrap_or("rw");
            let res = api_call("mount", json!({ "id": id, "mode": eff_mode }), 60);
            emit_result(opts, &res, EXIT_OK)
        }

        "unmount" | "eject" => {
            let pos = positional_args(args, &[]);
            let Some(target) = pos.first().copied() else {
                eprintln!("Usage: unimount unmount <id> [--force]");
                return EXIT_INVALID_ARGS;
            };
            let force = args.iter().any(|a| a == "--force");
            let st = api_call("status", json!({}), 35);
            let id = resolve_partition(&st, target)
                .and_then(|p| p["gpt_uuid"].as_str())
                .unwrap_or(target.as_str());
            let res = api_call("unmount", json!({ "id": id, "force": force }), 60);
            emit_result(opts, &res, EXIT_OK)
        }

        "mount-all" => {
            let res = api_call("mount_all", json!({}), 90);
            emit_result(opts, &res, EXIT_OK)
        }

        "unmount-all" => {
            let shutdown = args.iter().any(|a| a == "--shutdown");
            let res = api_call("unmount_all", json!({ "shutdown": shutdown }), 90);
            emit_result(opts, &res, EXIT_OK)
        }

        "open" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount open <id>");
                return EXIT_INVALID_ARGS;
            };
            let st = api_call("status", json!({}), 35);
            let mp = resolve_partition(&st, target)
                .and_then(|p| p["mount_point"].as_str())
                .unwrap_or(target.as_str());
            if mp.is_empty() || mp.starts_with("\\\\") || !Path::new(mp).is_dir() {
                eprintln!("{}", opts.color("31", &format!("Volume '{}' is not a valid mounted directory or drive.", target)));
                return EXIT_ERROR;
            }
            let _ = api_call("open_explorer", json!({ "mount_point": mp }), 15);
            #[cfg(windows)]
            {
                let _ = Command::new("explorer.exe").arg(mp).spawn();
            }
            if !opts.quiet_mode {
                println!("{}", opts.color("32", &format!("Opened {} in File Explorer.", mp)));
            }
            EXIT_OK
        }

        "write-blocker" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount write-blocker <id> <on | off | status>");
                return EXIT_INVALID_ARGS;
            };
            let sub = args.get(1).map(|s| s.to_lowercase()).unwrap_or_else(|| "status".to_string());
            if !matches!(sub.as_str(), "on" | "off" | "status") {
                eprintln!("Usage: unimount write-blocker <id> <on | off | status>");
                return EXIT_INVALID_ARGS;
            }
            let st = api_call("status", json!({}), 35);
            let Some(part) = resolve_partition(&st, target) else {
                eprintln!("{}", opts.color("31", &format!("Partition '{}' not found.", target)));
                return EXIT_ERROR;
            };
            let uuid = part["gpt_uuid"].as_str().unwrap_or(target);
            if sub == "status" {
                let wb = part.pointer("/rule/write_blocker").and_then(|v| v.as_bool()) == Some(true);
                if opts.json_mode {
                    println!(
                        "{}",
                        json!({ "bsd_name": part["bsd_name"], "gpt_uuid": uuid, "write_blocker": wb })
                    );
                } else {
                    println!(
                        "{} ({}): Write-Blocker {}",
                        part["resolved_name"].as_str().unwrap_or(""),
                        part["bsd_name"].as_str().unwrap_or(""),
                        if wb { opts.color("33", "ON (Strict R/O)") } else { opts.color("90", "OFF") }
                    );
                }
                return EXIT_OK;
            }
            let res = api_call(
                "toggle_write_blocker",
                json!({ "gpt_uuid": uuid, "enabled": sub == "on" }),
                35,
            );
            emit_result(opts, &res, EXIT_OK)
        }

        "doctor" | "health" => {
            if let Some(target) = args.first() {
                let st = api_call("status", json!({}), 35);
                let id = resolve_partition(&st, target)
                    .and_then(|p| p["gpt_uuid"].as_str())
                    .unwrap_or(target.as_str());
                let res = api_call("health", json!({ "id": id }), 60);
                if opts.json_mode {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                } else {
                    let ok = res["healthy"].as_bool() == Some(true) || res["status"].as_str() == Some("clean");
                    println!(
                        "{} {}",
                        if ok { opts.color("32", "✔") } else { opts.color("33", "⚠") },
                        res["message"].as_str().unwrap_or("")
                    );
                }
                let ok = res["healthy"].as_bool() == Some(true) || res["status"].as_str() == Some("clean");
                return if ok { EXIT_OK } else { EXIT_ERROR };
            }

            // Global Windows System Doctor
            let st = api_call("status", json!({}), 35);
            let eng = &st["engines"];
            let daemon_ok = st["running_as_root"].as_bool() == Some(true);
            let winfsp_ok = eng.pointer("/winfsp/installed").and_then(|v| v.as_bool()) == Some(true);
            let apfs_ok = eng.pointer("/apfs_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let hfs_ok = eng.pointer("/hfs_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let ext4_ok = eng.pointer("/ext4_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let btrfs_ok = eng.pointer("/btrfs_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let ufs_ok = eng.pointer("/ufs_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let zfs_ok = eng.pointer("/zfs_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let whpx_ok = eng.pointer("/hvf_bridge_engine/whpx_available").and_then(|v| v.as_bool()) == Some(true);
            let qemu_ok = eng.pointer("/hvf_bridge_engine/installed").and_then(|v| v.as_bool()) == Some(true);
            let fast_startup = eng["fast_startup_enabled"].as_bool() == Some(true);

            let checks = vec![
                ("daemon", "Windows Service (UniMountService)", daemon_ok, false, if daemon_ok { format!("Active (PID {})", st["daemon_pid"]) } else { "Not running as SYSTEM/Admin".to_string() }),
                ("apfs", "Apple APFS Engine (Paragon/apfs-fuse)", apfs_ok, true, if apfs_ok { "Ready".to_string() } else { "Optional (Paragon APFS / MacDrive / WinFsp apfs-fuse / WHPX)".to_string() }),
                ("hfs", "Apple HFS+/HFSX Engine (AppleHFS/WHPX)", hfs_ok, true, if hfs_ok { "Ready".to_string() } else { "Optional (AppleHFS.sys Boot Camp / Paragon HFS+ / WHPX)".to_string() }),
                ("winfsp", "WinFsp User-Mode FS (Strict Non-WSL)", winfsp_ok, true, if winfsp_ok { "Ready".to_string() } else { "Optional (winget install WinFsp.WinFsp)".to_string() }),
                ("ext4", "EXT2/3/4 Engine (Ext2Fsd / fuse2fs)", ext4_ok, true, if ext4_ok { "Ready".to_string() } else { "Optional (Ext2Fsd / WinFsp fuse2fs)".to_string() }),
                ("btrfs", "WinBtrfs Kernel Driver (Btrfs R/W)", btrfs_ok, true, if btrfs_ok { "Ready".to_string() } else { "Optional (maharmstone/btrfs)".to_string() }),
                ("ufs", "FreeBSD UFS2 Engine (fuse-ufs)", ufs_ok, true, if ufs_ok { "Ready".to_string() } else { "Optional".to_string() }),
                ("openzfs", "OpenZFS on Windows Pool Engine", zfs_ok, true, if zfs_ok { "Ready".to_string() } else { "Optional".to_string() }),
                ("qemu_whpx", "QEMU & Windows Hypervisor (WHPX)", whpx_ok && qemu_ok, true, format!("WHPX: {} | QEMU: {}", if whpx_ok { "Active" } else { "Off" }, if qemu_ok { "Installed" } else { "Optional" })),
                ("fast_startup", "Multi-Boot Fast Startup Guard", !fast_startup, true, if !fast_startup { "Safe (Fast Startup OFF)".to_string() } else { "WARNING: Fast Startup ON (may dirty NTFS for macOS/Linux)".to_string() }),
            ];

            if opts.json_mode {
                let json_checks: Vec<Value> = checks
                    .iter()
                    .map(|(k, l, ok, _, s)| json!({ "key": k, "label": l, "ok": ok, "status": s }))
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "success": true,
                        "platform": "windows",
                        "strict_non_wsl": true,
                        "checks": json_checks,
                        "all_core_ready": daemon_ok
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("{}", opts.color("1;36", "UniMount System Doctor (Windows Native · Strict Non-WSL)"));
                for (_, label, ok, optional, status) in &checks {
                    let icon = if *ok {
                        opts.color("32", "[✔]")
                    } else if *optional {
                        opts.color("33", "[!]")
                    } else {
                        opts.color("31", "[✖]")
                    };
                    println!("  {} {:<38} {}", icon, label, status);
                }
            }
            if daemon_ok { EXIT_OK } else { EXIT_ERROR }
        }

        "repair" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount repair <id>");
                return EXIT_INVALID_ARGS;
            };
            let st = api_call("status", json!({}), 35);
            let id = resolve_partition(&st, target)
                .and_then(|p| p["gpt_uuid"].as_str())
                .unwrap_or(target.as_str());
            let res = api_call("repair", json!({ "id": id }), 120);
            emit_result(opts, &res, EXIT_OK)
        }

        "locks" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount locks <id>");
                return EXIT_INVALID_ARGS;
            };
            let st = api_call("status", json!({}), 35);
            let id = resolve_partition(&st, target)
                .and_then(|p| p["gpt_uuid"].as_str())
                .unwrap_or(target.as_str());
            let res = api_call("lsof", json!({ "id": id }), 35);
            let locks = res["locks"].as_array().cloned().unwrap_or_default();
            if opts.json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if locks.is_empty() {
                println!("{}", opts.color("32", &format!("✔ No open file locks on {}.", target)));
            } else {
                let rows: Vec<Vec<String>> = locks
                    .iter()
                    .map(|l| {
                        vec![
                            l["pid"].to_string(),
                            l["command"].as_str().unwrap_or("-").to_string(),
                            l["user"].as_str().unwrap_or("-").to_string(),
                            l["path"].as_str().unwrap_or("-").to_string(),
                        ]
                    })
                    .collect();
                print_table(opts, &["PID", "COMMAND", "USER", "PATH"], &rows);
            }
            if locks.is_empty() { EXIT_OK } else { EXIT_LOCKED }
        }

        "kill-eject" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount kill-eject <id>");
                return EXIT_INVALID_ARGS;
            };
            let st = api_call("status", json!({}), 35);
            let id = resolve_partition(&st, target)
                .and_then(|p| p["gpt_uuid"].as_str())
                .unwrap_or(target.as_str());
            let res = api_call("kill_locks_and_eject", json!({ "id": id }), 60);
            emit_result(opts, &res, EXIT_OK)
        }

        "unlock" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount unlock <disk0pX | file.hc> [--rw|--ro] [--type <bitlocker|luks2|veracrypt>] [--password <pw>] [--key <48-digit>] [--stdin]");
                return EXIT_INVALID_ARGS;
            };
            let mode = if args.iter().any(|a| a == "--ro") { "ro" } else { "rw" };
            let use_stdin = args.iter().any(|a| a == "--stdin");
            let rec_key = flag_value(args, "--key").unwrap_or_default();
            let explicit_pw = flag_value(args, "--password");
            let explicit_type = flag_value(args, "--type").unwrap_or_default();

            let pw = if let Some(p) = explicit_pw {
                p
            } else if use_stdin || !io::stdin().is_terminal() {
                let mut line = String::new();
                let _ = io::stdin().lock().read_line(&mut line);
                line.trim_end_matches(&['\r', '\n'][..]).to_string()
            } else if rec_key.is_empty() {
                rpassword::prompt_password(format!("Enter encryption password for {}: ", target))
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let abs_target = if Path::new(target).is_file() {
                Some(resolve_abs_win_path(target))
            } else {
                None
            };
            let st = api_call("status", json!({}), 35);
            let part = if abs_target.is_some() {
                None
            } else {
                resolve_partition(&st, target)
            };
            let real_target = abs_target
                .as_deref()
                .or_else(|| part.and_then(|p| p["gpt_uuid"].as_str()))
                .unwrap_or(target.as_str());
            let enc_type = if explicit_type.is_empty() {
                part.and_then(|p| p["encryption_type"].as_str()).unwrap_or("")
            } else {
                &explicit_type
            };

            let res = api_call(
                "unlock_encrypted",
                json!({
                    "target": real_target,
                    "password": pw,
                    "recovery_key": rec_key,
                    "mode": mode,
                    "encryption_type": enc_type
                }),
                60,
            );
            emit_result(opts, &res, EXIT_OK)
        }

        "image" => {
            let sub = args.first().map(|s| s.as_str()).unwrap_or("ls");
            let rest = if args.len() > 1 { &args[1..] } else { &[] };
            match sub {
                "mount" => {
                    let pos = positional_args(rest, &[]);
                    let Some(file) = pos.first().copied() else {
                        eprintln!("Usage: unimount image mount <file> [--rw | --ro | --overlay]");
                        return EXIT_INVALID_ARGS;
                    };
                    let overlay = rest.iter().any(|a| a == "--overlay" || a == "--cow");
                    let mode = if rest.iter().any(|a| a == "--rw") { "rw" } else { "ro" };
                    let abs = resolve_abs_win_path(file);
                    let res = if overlay {
                        api_call("mount_image_overlay", json!({ "file_path": abs }), 90)
                    } else {
                        api_call("mount_image", json!({ "file_path": abs, "mode": mode }), 90)
                    };
                    emit_result(opts, &res, EXIT_OK)
                }
                "unmount" | "detach" => {
                    let pos = positional_args(rest, &[]);
                    let Some(target) = pos.first().copied() else {
                        eprintln!("Usage: unimount image unmount <id|mount_point|filename> [--discard | --commit]");
                        return EXIT_INVALID_ARGS;
                    };
                    let oa = if rest.iter().any(|a| a == "--commit") { "commit" } else { "discard" };
                    let res = api_call("unmount_image", json!({ "id": target, "overlay_action": oa }), 90);
                    emit_result(opts, &res, EXIT_OK)
                }
                "inspect" => {
                    let pos = positional_args(rest, &[]);
                    let Some(file) = pos.first().copied() else {
                        eprintln!("Usage: unimount image inspect <file>");
                        return EXIT_INVALID_ARGS;
                    };
                    let abs = resolve_abs_win_path(file);
                    let res = api_call("inspect_image", json!({ "file_path": abs }), 60);
                    if opts.json_mode {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    } else if res["success"] == true {
                        println!("{}", res["report"].as_str().unwrap_or(""));
                    } else {
                        eprintln!("{}", opts.color("31", res["message"].as_str().unwrap_or("Inspect failed.")));
                    }
                    if res["success"] == true { EXIT_OK } else { EXIT_ERROR }
                }
                "convert" => {
                    let pos = positional_args(rest, &["--to", "-o"]);
                    let Some(file) = pos.first().copied() else {
                        eprintln!("Usage: unimount image convert <file> --to <qcow2|raw|vmdk|vdi|vhdx|vhd|iso> [-o <output>]");
                        return EXIT_INVALID_ARGS;
                    };
                    let Some(to_fmt) = flag_value(rest, "--to") else {
                        eprintln!("Usage: unimount image convert <file> --to <qcow2|raw|vmdk|vdi|vhdx|vhd|iso> [-o <output>]");
                        return EXIT_INVALID_ARGS;
                    };
                    let abs = resolve_abs_win_path(file);
                    let out_path = flag_value(rest, "-o")
                        .map(|p| resolve_abs_win_path(&p))
                        .unwrap_or_default();
                    let res = api_call(
                        "convert_image",
                        json!({ "file_path": abs, "target_format": to_fmt, "output_path": out_path }),
                        180,
                    );
                    emit_result(opts, &res, EXIT_OK)
                }
                "ls" | "list" => {
                    let st = api_call("status", json!({}), 35);
                    let imgs = st["mounted_images"].as_array().cloned().unwrap_or_default();
                    if opts.json_mode {
                        println!("{}", serde_json::to_string_pretty(&imgs).unwrap_or_default());
                    } else if imgs.is_empty() {
                        println!("{}", opts.color("90", "No disk images or archives currently mounted."));
                    } else {
                        let rows: Vec<Vec<String>> = imgs
                            .iter()
                            .map(|i| {
                                vec![
                                    i["id"].as_str().unwrap_or("-").to_string(),
                                    i["file_name"].as_str().unwrap_or("-").to_string(),
                                    i["format"].as_str().unwrap_or("-").to_string(),
                                    i["engine"].as_str().unwrap_or("-").to_string(),
                                    i["mode"].as_str().unwrap_or("ro").to_uppercase(),
                                    i["mount_point"].as_str().unwrap_or("-").to_string(),
                                ]
                            })
                            .collect();
                        print_table(opts, &["ID", "FILE", "FORMAT", "ENGINE", "MODE", "MOUNTPOINT"], &rows);
                    }
                    EXIT_OK
                }
                "engines" => {
                    let st = api_call("status", json!({}), 35);
                    let ie = &st["image_engines"];
                    if opts.json_mode {
                        println!("{}", serde_json::to_string_pretty(ie).unwrap_or_default());
                    } else if let Some(map) = ie.as_object() {
                        for (k, v) in map {
                            let status = match v {
                                Value::Bool(true) => opts.color("32", "Native Ready"),
                                Value::String(s) if !s.is_empty() => opts.color("32", s),
                                _ => opts.color("33", "Not Installed"),
                            };
                            println!("  {:<16} {}", opts.color("36", k), status);
                        }
                    }
                    EXIT_OK
                }
                _ => {
                    eprintln!("Unknown image subcommand '{}'. Use: mount | unmount | inspect | convert | ls | engines", sub);
                    EXIT_INVALID_ARGS
                }
            }
        }

        "bench" | "benchmark" => {
            let Some(target) = args.first() else {
                eprintln!("Usage: unimount bench <disk0pX | name | E: | uuid>");
                return EXIT_INVALID_ARGS;
            };
            let st = api_call("status", json!({}), 35);
            let id = resolve_partition(&st, target)
                .and_then(|p| p["gpt_uuid"].as_str())
                .unwrap_or(target.as_str());
            let res = api_call("benchmark_partition", json!({ "id": id }), 90);
            emit_result(opts, &res, EXIT_OK)
        }

        "profile" => {
            if let Some(prof) = args.first() {
                let res = api_call("set_mount_profile", json!({ "profile": prof }), 35);
                return emit_result(opts, &res, EXIT_OK);
            }
            let st = api_call("status", json!({}), 35);
            let cur = st["mount_profile"].as_str().unwrap_or("normal");
            if opts.json_mode {
                println!("{}", json!({ "mount_profile": cur }));
            } else {
                println!("Active Mount Profile: {}", opts.color("36", cur));
            }
            EXIT_OK
        }

        "debug-bundle" => {
            let res = api_call("export_debug_bundle", json!({}), 60);
            emit_result(opts, &res, EXIT_OK)
        }

        "rule" => {
            let sub = args.first().map(|s| s.as_str()).unwrap_or("ls");
            let st = api_call("status", json!({}), 35);
            let parts = st["partitions"].as_array().cloned().unwrap_or_default();
            match sub {
                "ls" | "list" => {
                    if opts.json_mode {
                        let out: Vec<Value> = parts
                            .iter()
                            .map(|p| json!({ "bsd": p["bsd_name"], "name": p["resolved_name"], "rule": p["rule"] }))
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                    } else {
                        let rows: Vec<Vec<String>> = parts
                            .iter()
                            .map(|p| {
                                let r = &p["rule"];
                                vec![
                                    p["bsd_name"].as_str().unwrap_or("-").to_string(),
                                    p["resolved_name"].as_str().unwrap_or("-").to_string(),
                                    r["mount_mode"].as_str().unwrap_or("rw").to_string(),
                                    if r["auto_mount_boot"].as_bool() != Some(false) { "ON" } else { "OFF" }.to_string(),
                                    r["custom_icon"].as_str().unwrap_or("auto").to_string(),
                                    if r["ignored"].as_bool() == Some(true) { "HIDDEN" } else { "visible" }.to_string(),
                                    p["gpt_uuid"].as_str().unwrap_or("-").to_string(),
                                ]
                            })
                            .collect();
                        print_table(opts, &["DISK", "NAME", "MODE", "BOOT", "ICON", "VISIBILITY", "GPT_UUID"], &rows);
                    }
                    EXIT_OK
                }
                "set" => {
                    let Some(target) = args.get(1) else {
                        eprintln!("Usage: unimount rule set <id> [--boot on|off] [--policy rw|ro|ask|ignore] [--label NAME] [--drive-letter E:|auto] [--icon ICON] [--symlink PATH]");
                        return EXIT_INVALID_ARGS;
                    };
                    let Some(part) = resolve_partition(&st, target) else {
                        eprintln!("{}", opts.color("31", &format!("Partition '{}' not found.", target)));
                        return EXIT_ERROR;
                    };
                    if part["is_host_os_drive"].as_bool() == Some(true) {
                        eprintln!("{}", opts.color("31", "Host OS system partition cannot be modified by per-UUID mount rules."));
                        return EXIT_ERROR;
                    }
                    let mut rule = part["rule"].clone();
                    let uuid = part["gpt_uuid"].as_str().unwrap_or(target).to_string();
                    let rest = &args[2..];
                    let mut i = 0;
                    let mut naming_explicit = false;
                    let mut pending_symlink: Option<String> = None;
                    while i < rest.len() {
                        let flag = rest[i].as_str();
                        let Some(val) = rest.get(i + 1).map(|s| s.as_str()) else {
                            eprintln!("Missing value for flag: {}", flag);
                            return EXIT_INVALID_ARGS;
                        };
                        i += 2;
                        match flag {
                            "--boot" => {
                                let Ok(on) = parse_bool_flag(val, flag) else { return EXIT_INVALID_ARGS; };
                                rule["auto_mount_boot"] = json!(on);
                            }
                            "--mode" | "--policy" => match val {
                                "ignore" => {
                                    rule["ignored"] = json!(true);
                                    rule["auto_mount_boot"] = json!(false);
                                }
                                "ask" => {
                                    rule["ignored"] = json!(false);
                                    rule["auto_mount_policy"] = json!("ask");
                                    rule["auto_mount_boot"] = json!(false);
                                }
                                "rw" | "ro" => {
                                    rule["ignored"] = json!(false);
                                    rule["auto_mount_policy"] = json!(val);
                                    rule["mount_mode"] = json!(val);
                                }
                                _ => {
                                    eprintln!("Invalid mode/policy '{}'. Use: rw | ro | ask | ignore", val);
                                    return EXIT_INVALID_ARGS;
                                }
                            },
                            "--naming" => {
                                naming_explicit = true;
                                rule["naming_mode"] = json!(if val == "custom" { "custom" } else { "auto_gparted" });
                            }
                            "--label" => {
                                rule["custom_name"] = json!(val);
                                if !naming_explicit {
                                    rule["naming_mode"] = json!("custom");
                                }
                            }
                            "--drive-letter" => {
                                let cleaned = val.trim();
                                if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("auto") {
                                    rule["drive_letter"] = Value::Null;
                                } else if let Some(letter) = unimount_core::security::extract_drive_root_letter(cleaned) {
                                    if matches!(letter, 'A' | 'B' | 'C') {
                                        eprintln!("Drive letter {}: is reserved and cannot be assigned.", letter);
                                        return EXIT_INVALID_ARGS;
                                    }
                                    rule["drive_letter"] = json!(format!("{}:", letter));
                                } else {
                                    eprintln!("Invalid drive letter '{}'. Use e.g. E: or auto", val);
                                    return EXIT_INVALID_ARGS;
                                }
                            }
                            "--icon" => rule["custom_icon"] = json!(val),
                            "--symlink" => {
                                rule["symlink_path"] = json!(val);
                                pending_symlink = Some(val.to_string());
                            }
                            "--ignore" => {
                                let Ok(on) = parse_bool_flag(val, flag) else { return EXIT_INVALID_ARGS; };
                                rule["ignored"] = json!(on);
                            }
                            "--junk" => {
                                let Ok(on) = parse_bool_flag(val, flag) else { return EXIT_INVALID_ARGS; };
                                rule["anti_macos_junk"] = json!(on);
                            }
                            "--fsck" => {
                                let Ok(on) = parse_bool_flag(val, flag) else { return EXIT_INVALID_ARGS; };
                                rule["run_fsck_premount"] = json!(on);
                            }
                            _ => {
                                eprintln!("Unknown flag: {}", flag);
                                return EXIT_INVALID_ARGS;
                            }
                        }
                    }
                    let res = api_call("save_rule", json!({ "gpt_uuid": uuid, "rule": rule }), 35);
                    if res["success"] != true {
                        return emit_result(opts, &res, EXIT_OK);
                    }
                    if let Some(sym) = pending_symlink {
                        let sym_res = api_call("set_symlink_pin", json!({ "gpt_uuid": uuid, "symlink_path": sym }), 35);
                        if sym_res["success"] != true {
                            return emit_result(opts, &sym_res, EXIT_OK);
                        }
                    }
                    emit_result(opts, &res, EXIT_OK)
                }
                _ => {
                    eprintln!("Unknown rule subcommand '{}'. Use: ls | set", sub);
                    EXIT_INVALID_ARGS
                }
            }
        }

        "guard" => {
            let st = api_call("status", json!({}), 35);
            let mut g = st.pointer("/config/global_settings").cloned().unwrap_or_else(|| json!({}));
            if args.is_empty() {
                if opts.json_mode {
                    println!("{}", serde_json::to_string_pretty(&g).unwrap_or_default());
                } else {
                    let on_off = |b: bool| if b { opts.color("32", "ON") } else { opts.color("90", "OFF") };
                    println!("  auto_mount_on_boot      : {}", on_off(g["auto_mount_on_boot"].as_bool() != Some(false)));
                    println!("  safe_unmount_on_shutdown: {}", on_off(g["safe_unmount_on_shutdown"].as_bool() != Some(false)));
                    println!("  anti_windows_junk       : {}", on_off(g["anti_windows_junk"].as_bool() != Some(false)));
                }
                return EXIT_OK;
            }
            let mut i = 0;
            while i < args.len() {
                let flag = args[i].as_str();
                let Some(val) = args.get(i + 1).map(|s| s.as_str()) else {
                    eprintln!("Missing value for guard flag: {}", flag);
                    return EXIT_INVALID_ARGS;
                };
                i += 2;
                let Ok(on) = parse_bool_flag(val, flag) else { return EXIT_INVALID_ARGS; };
                match flag {
                    "--boot" => g["auto_mount_on_boot"] = json!(on),
                    "--shutdown" => g["safe_unmount_on_shutdown"] = json!(on),
                    "--junk" => {
                        g["anti_macos_junk"] = json!(on);
                        g["anti_windows_junk"] = json!(on);
                        g["disable_spotlight_indexing"] = json!(on);
                    }
                    _ => {
                        eprintln!("Unknown guard flag: {}", flag);
                        return EXIT_INVALID_ARGS;
                    }
                }
            }
            let res = api_call("save_global", json!({ "global_settings": g }), 35);
            emit_result(opts, &res, EXIT_OK)
        }

        "disable-fast-startup" => {
            let res = api_call("disable_fast_startup", json!({}), 35);
            emit_result(opts, &res, EXIT_OK)
        }

        "logs" => {
            let follow = args.iter().any(|a| a == "--follow" || a == "-f");
            let tail_n: usize = flag_value(args, "--tail")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .max(1);
            if follow {
                let log_file = active_log_path();
                if log_file.exists() {
                    #[cfg(windows)]
                    if let Ok(q_log) = unimount_core::security::ps_single_quote(&log_file.to_string_lossy()) {
                        let _ = Command::new("powershell.exe")
                            .args([
                                "-NoProfile",
                                "-Command",
                                &format!("Get-Content -Path {} -Tail {} -Wait", q_log, tail_n),
                            ])
                            .status();
                        return EXIT_OK;
                    }
                }
            }
            let res = api_call("logs", json!({}), 20);
            let lines: Vec<String> = res["recent_logs"]
                .as_array()
                .map(|arr| {
                    let start = arr.len().saturating_sub(tail_n);
                    arr[start..]
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if opts.json_mode {
                println!("{}", serde_json::to_string_pretty(&lines).unwrap_or_default());
            } else {
                for l in lines {
                    println!("{}", l);
                }
            }
            EXIT_OK
        }

        "engines" => {
            let st = api_call("status", json!({}), 35);
            let eng = &st["engines"];
            if opts.json_mode {
                println!("{}", serde_json::to_string_pretty(eng).unwrap_or_default());
            } else if let Some(map) = eng.as_object() {
                for (k, v) in map {
                    if !v.is_object() {
                        continue;
                    }
                    let ok = v["installed"].as_bool() == Some(true)
                        || v["running_as_root"].as_bool() == Some(true);
                    let desc = v["description"].as_str().unwrap_or("");
                    println!(
                        "  {:<18} {}  {}",
                        opts.color("36", k),
                        if ok { opts.color("32", "READY") } else { opts.color("33", "OPTIONAL/OFF") },
                        desc
                    );
                }
            }
            EXIT_OK
        }

        "install-engine" => {
            let pos = positional_args(args, &[]);
            let Some(eng) = pos.first() else {
                eprintln!("Usage: unimount install-engine <winfsp|sshfs|ext4|btrfs|zfs|qemu|veracrypt|7zip|optional_all|install_system>");
                return EXIT_INVALID_ARGS;
            };
            let include_opt = args.iter().any(|a| a == "--optional");
            let res = api_call(
                "install_engine",
                json!({ "engine": eng, "label": eng, "include_optional": include_opt, "async_job": true }),
                30,
            );
            if res["success"] != true {
                return emit_result(opts, &res, EXIT_OK);
            }
            if res["async"] == true {
                if let Some(job_id) = res["job_id"].as_str() {
                    if !opts.json_mode && !opts.quiet_mode {
                        println!("==> Starting 1-Click Windows install '{}' (job: {})...", eng, job_id);
                    }
                    let mut cursor: usize = 0;
                    loop {
                        let st = api_call(
                            "install_job_status",
                            json!({ "job_id": job_id, "since_line": cursor }),
                            20,
                        );
                        if st["success"] != true {
                            return emit_result(opts, &st, EXIT_OK);
                        }
                        if !opts.json_mode && !opts.quiet_mode {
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
                            if opts.json_mode {
                                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                            }
                            return if status == "succeeded" { EXIT_OK } else { EXIT_ERROR };
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            emit_result(opts, &res, EXIT_OK)
        }

        "setup" => {
            let include_opt = args.iter().any(|a| a == "--optional");
            let res = api_call(
                "install_system",
                json!({ "include_optional": include_opt, "async_job": true }),
                30,
            );
            if res["success"] == true && res["async"] == true {
                if let Some(job_id) = res["job_id"].as_str() {
                    if !opts.json_mode && !opts.quiet_mode {
                        println!("==> Starting Windows Non-WSL driver & service setup (job: {})...", job_id);
                    }
                    let mut cursor: usize = 0;
                    loop {
                        let st = api_call(
                            "install_job_status",
                            json!({ "job_id": job_id, "since_line": cursor }),
                            20,
                        );
                        if st["success"] != true {
                            return emit_result(opts, &st, EXIT_OK);
                        }
                        if !opts.json_mode && !opts.quiet_mode {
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
                            if opts.json_mode {
                                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                            }
                            return if status == "succeeded" { EXIT_OK } else { EXIT_ERROR };
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            emit_result(opts, &res, EXIT_OK)
        }

        "completions" => {
            let shell = args.first().map(|s| s.as_str()).unwrap_or("powershell");
            match shell {
                "powershell" | "pwsh" | "ps1" => {
                    print!("{}", completions::POWERSHELL_COMPLETION);
                    EXIT_OK
                }
                "bash" => {
                    print!("{}", completions::BASH_COMPLETION);
                    EXIT_OK
                }
                "zsh" => {
                    print!("{}", completions::ZSH_COMPLETION);
                    EXIT_OK
                }
                "fish" => {
                    print!("{}", completions::FISH_COMPLETION);
                    EXIT_OK
                }
                _ => {
                    eprintln!("Unsupported shell '{}'. Choose: powershell | bash | zsh | fish", shell);
                    EXIT_INVALID_ARGS
                }
            }
        }

        _ => {
            eprintln!(
                "{}",
                opts.color("31", &format!("Unknown command '{}'. Run 'unimount help' for usage.", cmd))
            );
            EXIT_INVALID_ARGS
        }
    }
}

