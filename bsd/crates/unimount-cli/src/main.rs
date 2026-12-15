//! UniMount BSD Family Official CLI & Interactive TUI (`unimount`)

mod tui;

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;
use unimount_core::config::daemon_socket_path;
use unimount_core::dispatcher::dispatch_action;
use unimount_core::security::{read_api_token, zeroize_string};
use unimount_core::{detect_bsd_flavor, API_HOST, API_PORT, VERSION};

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_INVALID_ARGS: u8 = 2;
const EXIT_LOCKED: u8 = 3;
const EXIT_MISSING_ENGINE: u8 = 5;

fn call_daemon_or_local(action: &str, mut payload: Value) -> Value {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_string(), json!(action));
    }

    // 1. Prefer BSD Unix Domain Socket (authenticated via getpeereid)
    let sock_path = daemon_socket_path();
    if let Ok(mut stream) = UnixStream::connect(&sock_path) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        if writeln!(stream, "{}", payload).is_ok() {
            let mut resp = String::new();
            let mut reader = BufReader::new(stream);
            if reader.read_line(&mut resp).is_ok() && !resp.trim().is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(&resp) {
                    return val;
                }
            }
        }
    }

    // 2. Loopback HTTP fallback with X-UniMount-Token
    let url = format!("http://{}:{}/api", API_HOST, API_PORT);
    let mut req = ureq::post(&url).timeout(Duration::from_secs(15));
    if let Some(tok) = read_api_token() {
        req = req.set("X-UniMount-Token", &tok);
    }
    if let Ok(resp) = req.send_json(payload.clone()) {
        if let Ok(val) = resp.into_json::<Value>() {
            return val;
        }
    }

    // 3. Direct offline core fallback
    dispatch_action(action, &payload)
}

fn exit_code_for_result(res: &Value) -> u8 {
    if res["success"] == true {
        return EXIT_OK;
    }
    if res["locked"] == true {
        return EXIT_LOCKED;
    }
    if res["missing_engine"] == true {
        return EXIT_MISSING_ENGINE;
    }
    EXIT_ERROR
}

fn print_usage() {
    println!(
        "UniMount BSD Family CLI v{} ({})\n\
         Usage: unimount [--json] <command> [args]\n\n\
         Commands:\n\
           status | list                  Show BSD disks, partitions, engines & active mounts\n\
           mount <target> [--ro|--rw]     Mount a partition by BSD name, UUID/DUID, or label\n\
           unmount | eject <target> [-f]  Safely unmount a partition\n\
           mount-all                      Auto-mount all enabled managed partitions\n\
           unmount-all                    Safely unmount all managed non-OS partitions\n\
           kill-eject <target>            Terminate non-critical locks (fstat) & eject\n\
           locks | lsof <mount_point>     Inspect processes holding open files via fstat\n\
           health <target>                Check partition superblock health\n\
           doctor                         Run BSD Family System Doctor diagnostics\n\
           benchmark <target>             Run safe sequential I/O benchmark\n\
           unlock <dev> [--type geli|zfs|softraid] [--ro]\n\
           inspect <image>                Detect disk image format via magic bytes\n\
           mount-image <image> [--ro|--rw]\n\
           unmount-image <id|mount_point>\n\
           hash <path>                    Streaming dual SHA-256 + BLAKE3 forensic hash\n\
           profile <normal|forensic|minimalist>\n\
           geom                           Atomic FreeBSD kern.geom.confxml topology\n\
           gnop <create|destroy> <dev>    GEOM 0-Bit Write-Blocker provider (.nop)\n\
           gpart-backup <disk>            Partition Table Time-Machine backup\n\
           efi [next <bootnum>]           UEFI Multi-Boot list / 1-Click Next-Boot\n\
           telemetry <disk>               Base-system nvmecontrol/camcontrol telemetry\n\
           capsicum-inspect <file>        Capsicum cap_enter(2) sandboxed magic inspect\n\
           zfs <datasets|bectl>           OpenZFS datasets & Boot Environments (bectl)\n\
           jails                          List running FreeBSD Jails (jls)\n\
           tarfs <archive> <mp>           Kernel tarfs(5) archive mount (FreeBSD 14+)\n\
           install-engine <name>          1-Click install/build BSD engine with live streaming logs\n\
           logs [limit]                   Show recent daemon logs\n\
           web                            Mint authenticated URL for Embedded Web Control Center\n\
           tui                            Launch interactive 4-tab terminal UI\n\
           version                        Show version & detected BSD flavor",
        VERSION,
        detect_bsd_flavor().as_str()
    );
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let json_mode = if let Some(pos) = args.iter().position(|a| a == "--json") {
        args.remove(pos);
        true
    } else {
        false
    };

    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::from(EXIT_OK);
    }

    let cmd = args[0].as_str();
    match cmd {
        "version" | "--version" | "-V" => {
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "version": VERSION,
                        "platform": "bsd",
                        "bsd_flavor": detect_bsd_flavor().as_str()
                    })
                );
            } else {
                println!("unimount {} (bsd/{})", VERSION, detect_bsd_flavor().as_str());
            }
            ExitCode::from(EXIT_OK)
        }
        "tui" => match tui::run_tui(call_daemon_or_local) {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err(e) => {
                eprintln!("TUI error: {}", e);
                ExitCode::from(EXIT_ERROR)
            }
        },
        "web" => {
            let url = format!("http://{}:{}/api/web-ticket", API_HOST, API_PORT);
            let mut req = ureq::post(&url).timeout(Duration::from_secs(5));
            if let Some(tok) = read_api_token() {
                req = req.set("X-UniMount-Token", &tok);
            }
            match req.call() {
                Ok(resp) => {
                    if let Ok(val) = resp.into_json::<Value>() {
                        if json_mode {
                            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
                        } else {
                            println!("Open UniMount BSD Web Control Center:\n{}", val["url"].as_str().unwrap_or(""));
                        }
                        return ExitCode::from(EXIT_OK);
                    }
                    ExitCode::from(EXIT_ERROR)
                }
                Err(e) => {
                    eprintln!("unimountd is not reachable on http://{}:{}: {}", API_HOST, API_PORT, e);
                    ExitCode::from(EXIT_ERROR)
                }
            }
        }
        "status" | "list" => {
            let res = call_daemon_or_local("status", json!({}));
            if json_mode {
                let _ = writeln!(
                    std::io::stdout(),
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_default()
                );
            } else {
                println!(
                    "UniMount BSD v{} ({}) — Profile: {}",
                    res["version"].as_str().unwrap_or(VERSION),
                    res["bsd_flavor"].as_str().unwrap_or("bsd"),
                    res["mount_profile"].as_str().unwrap_or("normal")
                );
                if let Some(parts) = res["partitions"].as_array() {
                    if parts.is_empty() {
                        println!("  (no managed partitions detected)");
                    }
                    for p in parts {
                        println!(
                            "  {:<10} {:<8} {:<18} {}",
                            p["bsd_name"].as_str().unwrap_or(""),
                            p["filesystem"].as_str().unwrap_or(""),
                            p["resolved_name"].as_str().unwrap_or(""),
                            if p["mounted"] == true {
                                format!("MOUNTED @ {}", p["mount_point"].as_str().unwrap_or(""))
                            } else {
                                "UNMOUNTED".to_string()
                            }
                        );
                    }
                }
            }
            ExitCode::from(exit_code_for_result(&res))
        }
        "mount" => {
            if args.len() < 2 {
                eprintln!("Usage: unimount mount <target> [--ro|--rw]");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let mode = if args.iter().any(|a| a == "--ro") {
                Some("ro")
            } else if args.iter().any(|a| a == "--rw") {
                Some("rw")
            } else {
                None
            };
            let res = call_daemon_or_local("mount", json!({ "target": args[1], "mode": mode }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "unmount" | "eject" => {
            if args.len() < 2 {
                eprintln!("Usage: unimount unmount <target> [--force]");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let force = args.iter().any(|a| a == "--force" || a == "-f");
            let res = call_daemon_or_local("unmount", json!({ "target": args[1], "force": force }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "mount-all" => {
            let res = call_daemon_or_local("mount_all", json!({}));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "unmount-all" => {
            let res = call_daemon_or_local("unmount_all", json!({}));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "kill-eject" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("kill_locks_and_eject", json!({ "target": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "locks" | "lsof" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("locks", json!({ "mount_point": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "health" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("health", json!({ "target": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "doctor" => {
            let res = call_daemon_or_local("doctor", json!({}));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if let Some(checks) = res["checks"].as_array() {
                for c in checks {
                    let badge = if c["ok"] == true { "PASS" } else { "WARN" };
                    println!(
                        "[{}] {}: {}",
                        badge,
                        c["name"].as_str().unwrap_or(""),
                        c["detail"].as_str().unwrap_or("")
                    );
                }
            }
            ExitCode::from(exit_code_for_result(&res))
        }
        "benchmark" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("benchmark_partition", json!({ "target": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "unlock" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let enc_type = args
                .windows(2)
                .find(|w| w[0] == "--type")
                .map(|w| w[1].as_str())
                .unwrap_or("geli");
            let ro = args.iter().any(|a| a == "--ro");
            let mut pw = rpassword::prompt_password("Passphrase: ").unwrap_or_default();
            let res = call_daemon_or_local(
                "unlock_encrypted",
                json!({
                    "target": args[1],
                    "encryption_type": enc_type,
                    "passphrase": pw,
                    "mode": if ro { "ro" } else { "rw" }
                }),
            );
            zeroize_string(&mut pw);
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "inspect" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("inspect_image", json!({ "path": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "mount-image" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let mode = if args.iter().any(|a| a == "--rw") { "rw" } else { "ro" };
            let res = call_daemon_or_local("mount_image", json!({ "path": args[1], "mode": mode }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "unmount-image" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("unmount_image", json!({ "id": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "hash" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("hash_device", json!({ "path": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "profile" => {
            if args.len() < 2 {
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("set_mount_profile", json!({ "profile": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "geom" => {
            let res = call_daemon_or_local("geom_topology", json!({}));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "gnop" => {
            if args.len() < 3 {
                eprintln!("Usage: unimount gnop <create|destroy> <dev>");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let action = if args[1] == "destroy" { "gnop_destroy" } else { "gnop_create" };
            let res = call_daemon_or_local(action, json!({ "target": args[2] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "gpart-backup" => {
            if args.len() < 2 {
                eprintln!("Usage: unimount gpart-backup <disk>");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("gpart_backup", json!({ "disk": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "efi" => {
            let res = if args.len() >= 3 && args[1] == "next" {
                call_daemon_or_local("efi_next_boot", json!({ "boot_num": args[2] }))
            } else {
                call_daemon_or_local("efi_boot_list", json!({}))
            };
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "telemetry" => {
            if args.len() < 2 {
                eprintln!("Usage: unimount telemetry <disk>");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("drive_telemetry", json!({ "disk": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "capsicum-inspect" => {
            if args.len() < 2 {
                eprintln!("Usage: unimount capsicum-inspect <file>");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local("capsicum_inspect", json!({ "path": args[1] }));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "zfs" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("datasets");
            let action = if sub == "bectl" { "bectl_list" } else { "zfs_datasets" };
            let res = call_daemon_or_local(action, json!({}));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "jails" => {
            let res = call_daemon_or_local("jail_list", json!({}));
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "tarfs" => {
            if args.len() < 3 {
                eprintln!("Usage: unimount tarfs <archive> <mount_point>");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let res = call_daemon_or_local(
                "tarfs_mount",
                json!({ "path": args[1], "mount_point": args[2] }),
            );
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "install-engine" => {
            if args.len() < 2 {
                eprintln!("Usage: unimount install-engine <apfs-fuse|ntfs-3g|exfat|fuse-ext2|bindfs|hfsfuse|forensics|qemu|install_system>");
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
            let eng = &args[1];
            let res = call_daemon_or_local(
                "install_engine",
                json!({ "engine": eng, "label": eng, "async_job": true }),
            );
            if res["success"] != true {
                output_result(&res, json_mode);
                return ExitCode::from(exit_code_for_result(&res));
            }
            if res["async"] == true {
                if let Some(job_id) = res["job_id"].as_str() {
                    if !json_mode {
                        println!(
                            "==> Starting 1-Click BSD install '{}' (job: {})...",
                            eng, job_id
                        );
                    }
                    let mut cursor: usize = 0;
                    loop {
                        let st = call_daemon_or_local(
                            "install_job_status",
                            json!({ "job_id": job_id, "since_line": cursor }),
                        );
                        if st["success"] != true {
                            output_result(&st, json_mode);
                            return ExitCode::from(EXIT_ERROR);
                        }
                        if let Some(lines) = st["logs"].as_array() {
                            if !json_mode {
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
                            return ExitCode::from(if status == "succeeded" { EXIT_OK } else { EXIT_ERROR });
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            output_result(&res, json_mode);
            ExitCode::from(exit_code_for_result(&res))
        }
        "logs" => {
            let limit: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(100);
            let res = call_daemon_or_local("logs", json!({ "limit": limit }));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if let Some(lines) = res["logs"].as_array() {
                for l in lines {
                    println!("{}", l.as_str().unwrap_or(""));
                }
            }
            ExitCode::from(exit_code_for_result(&res))
        }
        unknown => {
            eprintln!("Unknown command '{}'. Run `unimount --help`.", unknown);
            ExitCode::from(EXIT_INVALID_ARGS)
        }
    }
}

fn output_result(res: &Value, json_mode: bool) {
    let mut out = std::io::stdout();
    if json_mode {
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(res).unwrap_or_default());
    } else if let Some(msg) = res["message"].as_str() {
        let _ = writeln!(out, "{}", msg);
    } else {
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(res).unwrap_or_default());
    }
}
