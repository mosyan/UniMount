//! UniMount Official Linux Native CLI (`unimount`)
//!
//! 100% command, flag, JSON output, and POSIX exit-code parity (`0`..`5`)
//! with macOS `bin/unimount` and Windows `unimount-cli`.

mod completions;
mod notify;
mod tui;

use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read};
use std::process::{exit, Command};
use std::time::Duration;
use unimount_core::dispatcher::handle_action;
use unimount_core::engines::find_binary;
use unimount_core::logging::active_log_path;
use unimount_core::security::{read_api_token, zeroize_string};

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_INVALID_ARGS: i32 = 2;
const EXIT_LOCKED: i32 = 3;
const EXIT_WRITE_BLOCKED: i32 = 4;
const EXIT_MISSING_ENG: i32 = 5;

struct GlobalOpts {
    json_out: bool,
    quiet: bool,
    no_color: bool,
}

fn c(opts: &GlobalOpts, code: &str, text: &str) -> String {
    if opts.no_color {
        text.to_string()
    } else {
        format!("\x1b[{}m{}\x1b[0m", code, text)
    }
}

/// Call local `unimountd` HTTP API (`127.0.0.1:19845/api`) with `X-UniMount-Token`.
/// Never silently swallows HTTP 401/403/405/413/500 rejections or read timeouts; falls back to
/// in-process `handle_action()` ONLY when the daemon TCP connection itself is refused/unreachable.
fn call_api(action: &str, mut payload: Value) -> Value {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("action".to_string(), json!(action));
    } else {
        payload = json!({ "action": action });
    }

    let is_long_op = matches!(
        action,
        "hash_device"
            | "convert_image"
            | "repair"
            | "install_system"
            | "install_drivers"
            | "install_engine"
            | "benchmark_partition"
            | "ddrescue_clone"
    );
    let read_timeout = if is_long_op {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(60)
    };

    let url = format!("http://{}:{}/api", unimount_core::API_HOST, unimount_core::API_PORT);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(2))
        .timeout_read(read_timeout)
        .timeout_write(Duration::from_secs(15))
        .build();

    let mut req = agent
        .post(&url)
        .set("Content-Type", "application/json");
    if let Some(tok) = read_api_token() {
        req = req.set("X-UniMount-Token", &tok);
    }

    match req.send_json(payload.clone()) {
        Ok(resp) => resp
            .into_json::<Value>()
            .unwrap_or_else(|e| json!({ "success": false, "message": format!("Invalid daemon JSON: {}", e) })),
        Err(ureq::Error::Status(code, resp)) => {
            resp.into_json::<Value>().unwrap_or_else(|_| {
                json!({
                    "success": false,
                    "http_status": code,
                    "message": format!("Daemon rejected request with HTTP {}", code)
                })
            })
        }
        Err(ureq::Error::Transport(t)) => {
            if matches!(
                t.kind(),
                ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns
            ) {
                if action == "issue_web_ticket" {
                    return json!({
                        "success": false,
                        "daemon_offline": true,
                        "message": "unimountd service is not running (start with `sudo systemctl start unimountd`)."
                    });
                }
                // Daemon offline: execute directly in-process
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
    if res["write_blocked"].as_bool() == Some(true)
        || res["blkroset_required"].as_bool() == Some(true)
    {
        return EXIT_WRITE_BLOCKED;
    }
    if res["locked"].as_bool() == Some(true)
        || res["locked_by"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
    {
        return EXIT_LOCKED;
    }
    if res["missing_engine"].as_bool() == Some(true) {
        return EXIT_MISSING_ENG;
    }
    EXIT_ERROR
}

fn print_result(opts: &GlobalOpts, res: &Value) -> i32 {
    let code = exit_code_for_response(res);
    if opts.json_out {
        println!("{}", serde_json::to_string_pretty(res).unwrap_or_default());
        return code;
    }
    if opts.quiet {
        if let Some(mp) = res["mount_point"].as_str().filter(|s| !s.is_empty()) {
            println!("{}", mp);
        } else if code != EXIT_OK {
            eprintln!("{}", res["message"].as_str().unwrap_or("Error"));
        }
        return code;
    }
    let msg = res["message"].as_str().unwrap_or(if code == EXIT_OK { "OK" } else { "Failed" });
    if code == EXIT_OK {
        println!("{} {}", c(opts, "32;1", "✓"), msg);
    } else {
        eprintln!("{} {}", c(opts, "31;1", "✗"), msg);
    }
    if let Some(out) = res["output"].as_str().filter(|s| !s.trim().is_empty()) {
        println!("{}", out);
    }
    code
}

fn format_gb(bytes: u64) -> String {
    if bytes == 0 {
        return "0 GB".to_string();
    }
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gb >= 1.0 {
        format!("{:.1} GB", gb)
    } else {
        format!("{:.0} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn print_help() {
    println!(
        "UniMount {} (Linux Native) — Universal Partition Mounter, Forensic Write-Blocker & Image Engine
by Mochamad Syaiful Anwar (@mosyans) — https://mosyans.web.id

USAGE:
  unimount [GLOBAL FLAGS] <COMMAND> [ARGS...]

GLOBAL FLAGS:
  --json                 Machine-readable JSON output
  -q, --quiet            Minimal output (mount point or error only)
  --no-color             Disable ANSI terminal colors

COMMANDS:
  ls | list [--all]                      List discovered partitions (--all includes ignored)
  status [--waybar]                      Show daemon/engine/partition summary or Waybar JSON
  tui                                    Launch built-in interactive ratatui Terminal UI (SSH-ready)
  prompt [--format starship|tmux|json]   Ultra-fast (<2ms) shell prompt status segment
  notify-watch                           Watch USB/disk hotplug & pop interactive desktop notifications
  info <id>                              Inspect detailed metadata for one partition
  mount <id> [--rw | --ro | --cow-sandbox]
                                         Mount partition (respects Write-Blocker & Dirty Guard)
  unmount | eject <id> [--force]         Safely flush and unmount partition
  mount-all                              Mount all enabled auto-mount partitions
  unmount-all [--shutdown]               Safely unmount all managed partitions & images
  open <id>                              Open mounted partition in File Manager (xdg-open)
  write-blocker <id> <on|off|status>     Toggle 0-bit kernel BLKROSET write-blocker
  doctor [id] | health <id>              Run global system doctor or partition health check
  repair <id>                            Run safe filesystem repair (e2fsck / ntfsfix)
  locks <id>                             Show processes locking a mounted partition
  kill-eject <id>                        Terminate non-system lockers and force eject
  unlock <target> [--rw|--ro] [--type bitlocker|luks2|veracrypt|filevault]
                  [--password PW | --key 48-DIGIT | --stdin | --tpm2 | --fido2 | --token-only]
  gaming setup-steam <id>                1-Click Steam/Proton NTFS Guard (exec + compatdata link)
  flatpak-bridge <id|mp> [app_id]        Bridge Flatpak sandbox permission to mounted drive
  trim | fstrim <id>                     Safe SSD fstrim (blocked on RO/Forensic/Write-Blocker)
  rescue <id> [--no-chroot | --cleanup]  1-Click OS Rescue & Chroot Mount (auto-cleanup)
  lvm [ls | activate [vg]]               List or activate LVM2 Volume Groups (`vgchange -ay`)
  btrfs <ls <id> | mount <id> <subvol> [--ro|--rw] | clone <id> <snap> <new>>
                                         Btrfs subvolumes & Snapper/Timeshift Time-Travel
  fstab <sync [--dry-run] [--lazy] | rollback>
                                         Safe /etc/fstab sync (`findmnt --verify` + nofail)
  zfs <ls | unlock <dataset> [--ro] [--stdin]>
                                         ZFS Native Encryption & Boot Environment Inspector
  oci <ls | mount <layer_id|image.tar>>  Docker / Podman / OCI Layer Inspector (R/O)
  hash <id|path> [--save] [--allow-unlocked]
                                         Chain-of-Custody dual hasher (SHA-256 + BLAKE3)
  raid <ls | assemble-ro | stop <md>>    mdadm Software RAID Forensic R/O Reassembler
  clone <id> --out <file.img> [--mount-ro]
                                         GNU ddrescue bad-sector cloning & live RO mount
  alerts                                 Show live Linux kernel /dev/kmsg storage alerts
  remote <ls|sshfs|nbd|iscsi|rbd|unmount> Network & SAN storage (SSHFS/NBD/iSCSI/Ceph RBD)
  virtiofs <ls | start <id|dir> [--tag T] | stop <id|tag>>
                                         1-Click QEMU/KVM virtiofsd socket bridge
  image mount <file> [--rw|--ro|--overlay|--cow|--ram-overlay]
  image unmount | detach <id|mp|name> [--discard|--commit]
  image inspect <file>                   Inspect 64KB+512B magic signature & disk metadata
  image convert <file> --to <fmt> [-o <out>]
  image ls | list                        List active mounted images & CoW overlays
  image engines                          Show available Linux image/archive engines
  bench | benchmark <id>                 64MB seq RW or 16MB zero-write raw RO I/O test
  profile [normal|forensic|minimalist]   Get or switch global Mount Profile
  debug-bundle                           Export diagnostic .zip bundle to Desktop
  rule ls | list                         List configured per-UUID partition rules
  rule set <id> [--boot on|off] [--mode|--policy rw|ro|ask|ignore]
                [--naming custom|auto_gparted] [--label NAME] [--icon ICON]
                [--symlink PATH] [--ignore on|off] [--junk on|off] [--fsck on|off]
                [--idmap on|off] [--selinux-container on|off] [--steam-guard on|off]
  guard [--boot on|off] [--shutdown on|off] [--sleep on|off] [--junk on|off]
  logs [--tail N] [-f | --follow]        Show or follow daemon audit logs
  engines                                Show kernel modules, FUSE3 & userspace drivers
  install-engine <name>                  1-Click install engine (ntfs|hfs|apfs_fuse|fuse_ufs_ng|freebsd_bridge|bindfs|zfs|crypto|qemu|forensics|images|remote|linux_fs)
  efi [ls | next <BootXXXX>]             List UEFI boot entries or arm one-shot BootNext
  ptable <backup <disk>|ls|restore <file> <disk>> Partition Table Time-Machine (sfdisk/sgdisk)
  mutation-audit [clear]                 Show/clear real-time fanotify Foreign-OS mutation ring buffer
  scsi-rescan                            Zero-reboot SCSI/SATA host bus rescan
  usb-reset <dev>                        Software USB port reset (external USB enclosures only)
  web [--print-url]                      Open Embedded Modern Web Control Center (0-WebKit UI)
  setup [--optional]                     Install Linux filesystem tools & enable unimountd
  completions <bash|zsh|fish|powershell> Print shell completion script
  about | version | help                 Show metadata, version, or help

EXIT CODES:
  0 OK | 1 Error | 2 Invalid Args | 3 Locked | 4 Write-Blocked | 5 Missing Engine",
        unimount_core::VERSION
    );
}

fn parse_on_off(v: &str) -> Option<bool> {
    match v.trim().to_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Some(true),
        "off" | "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = GlobalOpts {
        json_out: false,
        quiet: false,
        no_color: !io::stdout().is_terminal() || std::env::var_os("NO_COLOR").is_some(),
    };
    let mut args = Vec::new();
    for a in raw_args {
        match a.as_str() {
            "--json" => opts.json_out = true,
            "-q" | "--quiet" => opts.quiet = true,
            "--no-color" => opts.no_color = true,
            _ => args.push(a),
        }
    }

    if args.is_empty() {
        print_help();
        exit(EXIT_OK);
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let code = match cmd {
        "help" | "-h" | "--help" => {
            print_help();
            EXIT_OK
        }
        "version" | "-v" | "--version" => {
            if opts.json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "app": "UniMount",
                        "version": unimount_core::VERSION,
                        "platform": "linux",
                        "arch": std::env::consts::ARCH
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "UniMount {} (Linux Native, {})",
                    unimount_core::VERSION,
                    std::env::consts::ARCH
                );
            }
            EXIT_OK
        }
        "about" => {
            let info = json!({
                "app": "UniMount by Mosyans",
                "version": unimount_core::VERSION,
                "platform": "linux",
                "arch": std::env::consts::ARCH,
                "author": "Mochamad Syaiful Anwar (@mosyans)",
                "website": "https://mosyans.web.id",
                "repository": "https://github.com/mosyan/UniMount",
                "license": "MIT"
            });
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&info).unwrap_or_default());
            } else {
                println!(
                    "{} v{} — Linux Native Edition (Rust + Kernel/FUSE3 + systemd/OpenRC/runit)",
                    c(&opts, "36;1", "UniMount"),
                    unimount_core::VERSION
                );
                println!("Author : Mochamad Syaiful Anwar (@mosyans)");
                println!("Web    : https://mosyans.web.id");
                println!("Repo   : https://github.com/mosyan/UniMount");
                println!("License: MIT");
            }
            EXIT_OK
        }
        "completions" => {
            let Some(shell) = rest.first() else {
                eprintln!("Usage: unimount completions <bash|zsh|fish|powershell>");
                exit(EXIT_INVALID_ARGS);
            };
            if let Some(script) = completions::get_completion_script(shell) {
                print!("{}", script);
                EXIT_OK
            } else {
                eprintln!("Unknown shell '{}'. Supported: bash, zsh, fish, powershell.", shell);
                EXIT_INVALID_ARGS
            }
        }
        "status" => {
            if rest.iter().any(|a| a == "--waybar") {
                let st = unimount_core::prompt_state::read_prompt_state().unwrap_or_else(|| {
                    let res = call_api("status", json!({}));
                    unimount_core::prompt_state::PromptState {
                        profile: res["mount_profile"].as_str().unwrap_or("normal").to_string(),
                        mounted_count: res["partitions"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter(|p| {
                                        p["mounted"].as_bool().unwrap_or(false)
                                            && !p["is_host_os_drive"].as_bool().unwrap_or(false)
                                    })
                                    .count()
                            })
                            .unwrap_or(0)
                            + res["mounted_images"].as_array().map(|a| a.len()).unwrap_or(0),
                        write_blocked_count: {
                            let is_forensic = res["mount_profile"].as_str() == Some("forensic");
                            res["partitions"]
                                .as_array()
                                .map(|arr| {
                                    arr.iter()
                                        .filter(|p| {
                                            !p["is_host_os_drive"].as_bool().unwrap_or(false)
                                                && (is_forensic
                                                    || p["rule"]["write_blocker"].as_bool().unwrap_or(false))
                                        })
                                        .count()
                                })
                                .unwrap_or(0)
                        },
                        cow_overlay_count: res["mounted_images"]
                            .as_array()
                            .map(|arr| arr.iter().filter(|i| i["overlay"].as_bool().unwrap_or(false)).count())
                            .unwrap_or(0),
                        alert_count: res["storage_alerts"].as_array().map(|a| a.len()).unwrap_or(0),
                        usb_bottleneck_count: res["partitions"]
                            .as_array()
                            .map(|arr| arr.iter().filter(|p| p["usb_bottleneck"].as_bool().unwrap_or(false)).count())
                            .unwrap_or(0),
                        max_temp_c: res["partitions"]
                            .as_array()
                            .and_then(|arr| arr.iter().filter_map(|p| p["smart_temp_c"].as_i64()).max())
                            .map(|t| t as i32),
                    }
                });
                println!(
                    "{}",
                    serde_json::to_string(&unimount_core::prompt_state::format_waybar_json(&st))
                        .unwrap_or_else(|_| "{}".to_string())
                );
                return;
            }
            let res = call_api("status", json!({}));
            if res["success"].as_bool() == Some(false) {
                exit(print_result(&opts, &res));
            }
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if opts.quiet {
                println!("{}", res["mount_profile"].as_str().unwrap_or("normal"));
            } else {
                let running = res["engines"]["system_daemon"]["running"].as_bool().unwrap_or(false);
                let init = res["engines"]["system_daemon"]["init_system"].as_str().unwrap_or("unknown");
                let prof = res["mount_profile"].as_str().unwrap_or("normal");
                let parts = res["partitions"].as_array().map(|a| a.len()).unwrap_or(0);
                let imgs = res["mounted_images"].as_array().map(|a| a.len()).unwrap_or(0);
                println!("{} v{} (Linux Native)", c(&opts, "36;1", "UniMount"), unimount_core::VERSION);
                println!("Daemon  : {} (init={})", if running { c(&opts, "32;1", "ACTIVE") } else { c(&opts, "33;1", "STOPPED / USER MODE") }, init);
                println!("Profile : {}", prof.to_uppercase());
                println!("Volumes : {} partition(s), {} mounted image(s)", parts, imgs);
            }
            EXIT_OK
        }
        "tui" => match tui::run_tui(call_api) {
            Ok(()) => EXIT_OK,
            Err(e) => {
                eprintln!("TUI error: {}", e);
                EXIT_ERROR
            }
        },
        "prompt" => {
            let mut fmt = "starship";
            for i in 0..rest.len() {
                if rest[i] == "--format" && i + 1 < rest.len() {
                    fmt = rest[i + 1].as_str();
                } else if rest[i] == "--tmux" {
                    fmt = "tmux";
                }
            }
            if opts.json_out {
                fmt = "json";
            }
            if let Some(st) = unimount_core::prompt_state::read_prompt_state() {
                let out = unimount_core::prompt_state::format_prompt_segment(&st, fmt);
                if !out.is_empty() {
                    println!("{}", out);
                }
            }
            EXIT_OK
        }
        "notify-watch" => match notify::run_hotplug_notifier(call_api) {
            Ok(()) => EXIT_OK,
            Err(e) => {
                eprintln!("Notifier error: {}", e);
                EXIT_MISSING_ENG
            }
        },
        "ls" | "list" => {
            let show_all = rest.iter().any(|a| a == "--all" || a == "-a");
            let res = call_api("status", json!({}));
            if res["success"].as_bool() == Some(false) {
                exit(print_result(&opts, &res));
            }
            let parts = res["partitions"].as_array().cloned().unwrap_or_default();
            let filtered: Vec<Value> = parts
                .into_iter()
                .filter(|p| show_all || !p["rule"]["ignored"].as_bool().unwrap_or(false))
                .collect();
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&filtered).unwrap_or_default());
            } else if opts.quiet {
                for p in &filtered {
                    println!("{}", p["device_node"].as_str().unwrap_or(p["bsd_name"].as_str().unwrap_or("-")));
                }
            } else if filtered.is_empty() {
                println!("No eligible partitions discovered.");
            } else {
                println!(
                    "{:<14} {:<18} {:<10} {:<10} {:<12} MOUNT POINT",
                    "DEVICE", "NAME", "FS", "SIZE", "STATE"
                );
                for p in &filtered {
                    let dev = p["bsd_name"].as_str().unwrap_or("-");
                    let name = p["resolved_name"].as_str().unwrap_or("-");
                    let fs = p["filesystem"].as_str().unwrap_or("-");
                    let sz = format_gb(p["size_bytes"].as_u64().unwrap_or(0));
                    let mounted = p["mounted"].as_bool().unwrap_or(false);
                    let rw = p["read_write"].as_bool().unwrap_or(false);
                    let state = if p["is_host_os_drive"].as_bool().unwrap_or(false) {
                        "HOST-OS"
                    } else if p["encrypted"].as_bool().unwrap_or(false) && !mounted {
                        "LOCKED"
                    } else if mounted {
                        if rw { "RW" } else { "RO" }
                    } else {
                        "UNMOUNTED"
                    };
                    let mp = p["mount_point"].as_str().unwrap_or("-");
                    println!("{:<14} {:<18} {:<10} {:<10} {:<12} {}", dev, name, fs, sz, state, mp);
                }
            }
            EXIT_OK
        }
        "info" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount info <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("status", json!({}));
            let needle = id.trim().strip_prefix("/dev/").unwrap_or(id.trim());
            let found = res["partitions"].as_array().and_then(|arr| {
                arr.iter().find(|p| {
                    p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                        || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(needle)).unwrap_or(false)
                        || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                        || p["mount_point"].as_str() == Some(id.as_str())
                })
            });
            match found {
                Some(p) => {
                    println!("{}", serde_json::to_string_pretty(p).unwrap_or_default());
                    EXIT_OK
                }
                None => {
                    eprintln!("Partition '{}' not found.", id);
                    EXIT_ERROR
                }
            }
        }
        "mount" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount mount <id> [--rw | --ro | --cow-sandbox]");
                exit(EXIT_INVALID_ARGS);
            };
            if rest.iter().any(|a| a == "--cow-sandbox") {
                let res = call_api("mount_cow_sandbox", json!({ "id": id }));
                print_result(&opts, &res)
            } else {
                let mode = if rest.iter().any(|a| a == "--ro") {
                    Some("ro")
                } else if rest.iter().any(|a| a == "--rw") {
                    Some("rw")
                } else {
                    None
                };
                let mut payload = json!({ "id": id });
                if let Some(m) = mode {
                    payload["mode"] = json!(m);
                }
                let res = call_api("mount", payload);
                print_result(&opts, &res)
            }
        }
        "unmount" | "eject" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount unmount <id> [--force]");
                exit(EXIT_INVALID_ARGS);
            };
            let force = rest.iter().any(|a| a == "--force" || a == "-f");
            let res = call_api("unmount", json!({ "id": id, "force": force }));
            print_result(&opts, &res)
        }
        "mount-all" => {
            let res = call_api("mount_all", json!({}));
            print_result(&opts, &res)
        }
        "unmount-all" => {
            let shutdown = rest.iter().any(|a| a == "--shutdown");
            let res = call_api("unmount_all", json!({ "shutdown": shutdown }));
            print_result(&opts, &res)
        }
        "open" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount open <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let status = call_api("status", json!({}));
            let needle = id.trim().strip_prefix("/dev/").unwrap_or(id.trim());
            let mp = status["partitions"]
                .as_array()
                .and_then(|arr| {
                    arr.iter().find(|p| {
                        p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                            || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(needle)).unwrap_or(false)
                            || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                    })
                })
                .and_then(|p| p["mount_point"].as_str())
                .filter(|s| !s.is_empty());
            match mp {
                Some(path) => {
                    if let Some(xdg) = find_binary("xdg-open") {
                        let _ = Command::new(xdg).arg(path).spawn();
                        println!("Opened {}", path);
                        EXIT_OK
                    } else {
                        eprintln!("xdg-open not found. Mount point: {}", path);
                        EXIT_MISSING_ENG
                    }
                }
                None => {
                    eprintln!("Partition '{}' is not mounted or not found.", id);
                    EXIT_ERROR
                }
            }
        }
        "write-blocker" => {
            if rest.len() < 2 {
                eprintln!("Usage: unimount write-blocker <id> <on|off|status>");
                exit(EXIT_INVALID_ARGS);
            }
            let id = &rest[0];
            let sub = rest[1].to_lowercase();
            if sub == "status" {
                let res = call_api("status", json!({}));
                let needle = id.trim().strip_prefix("/dev/").unwrap_or(id.trim());
                let found = res["partitions"].as_array().and_then(|arr| {
                    arr.iter().find(|p| {
                        p["gpt_uuid"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                            || p["bsd_name"].as_str().map(|s| s.eq_ignore_ascii_case(needle)).unwrap_or(false)
                            || p["resolved_name"].as_str().map(|s| s.eq_ignore_ascii_case(id)).unwrap_or(false)
                    })
                });
                if let Some(p) = found {
                    let wb = p["rule"]["write_blocker"].as_bool().unwrap_or(false);
                    if opts.json_out {
                        println!("{}", serde_json::to_string_pretty(&json!({ "success": true, "write_blocker": wb })).unwrap_or_default());
                    } else {
                        println!("Write-Blocker ({}): {}", id, if wb { "ON" } else { "OFF" });
                    }
                    EXIT_OK
                } else {
                    eprintln!("Partition '{}' not found.", id);
                    EXIT_ERROR
                }
            } else if let Some(enabled) = parse_on_off(&sub) {
                let res = call_api("toggle_write_blocker", json!({ "id": id, "enabled": enabled }));
                print_result(&opts, &res)
            } else {
                eprintln!("Invalid state '{}'. Use: on | off | status.", rest[1]);
                EXIT_INVALID_ARGS
            }
        }
        "doctor" | "health" => {
            let payload = if let Some(id) = rest.first() {
                json!({ "id": id })
            } else {
                json!({})
            };
            let act = if cmd == "doctor" && rest.is_empty() { "doctor" } else { "health" };
            let res = call_api(act, payload);
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else {
                if let Some(checks) = res["checks"].as_array() {
                    println!("{}", c(&opts, "36;1", "=== UniMount Linux System Doctor ==="));
                    for chk in checks {
                        let ok = chk["ok"].as_bool().unwrap_or(false);
                        let icon = if ok { c(&opts, "32;1", "✓") } else { c(&opts, "33;1", "!") };
                        println!("{} {:<52} {}", icon, chk["name"].as_str().unwrap_or(""), chk["detail"].as_str().unwrap_or(""));
                    }
                }
                let _ = print_result(&opts, &res);
            }
            if res["success"].as_bool() == Some(false) || res["healthy"].as_bool() == Some(false) {
                if res["success"].as_bool() == Some(false) {
                    exit_code_for_response(&res)
                } else {
                    EXIT_ERROR
                }
            } else {
                EXIT_OK
            }
        }
        "repair" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount repair <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("repair", json!({ "id": id }));
            print_result(&opts, &res)
        }
        "locks" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount locks <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("lsof", json!({ "id": id }));
            if res["success"].as_bool() == Some(false) {
                exit(print_result(&opts, &res));
            }
            let locks = res["locks"].as_array().cloned().unwrap_or_default();
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else if locks.is_empty() {
                println!("No active open-file locks found on '{}'.", id);
            } else {
                for l in &locks {
                    println!(
                        "PID {:<7} {:<16} {:<10} {}",
                        l["pid"].as_u64().unwrap_or(0),
                        l["command"].as_str().unwrap_or("-"),
                        l["user"].as_str().unwrap_or("-"),
                        l["path"].as_str().unwrap_or("-")
                    );
                }
            }
            if locks.is_empty() { EXIT_OK } else { EXIT_LOCKED }
        }
        "kill-eject" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount kill-eject <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("kill_locks_and_eject", json!({ "id": id }));
            print_result(&opts, &res)
        }
        "unlock" => {
            let Some(target) = rest.first() else {
                eprintln!("Usage: unimount unlock <target> [--rw|--ro] [--type TYPE] [--password PW | --key KEY | --stdin]");
                exit(EXIT_INVALID_ARGS);
            };
            let mut mode = "rw";
            let mut enc_type: Option<String> = None;
            let mut token_mode: Option<String> = None;
            let mut password = String::new();
            let mut recovery_key = String::new();
            let mut read_stdin = false;
            let mut i = 1;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--ro" => mode = "ro",
                    "--rw" => mode = "rw",
                    "--stdin" => read_stdin = true,
                    "--tpm2" => token_mode = Some("tpm2".to_string()),
                    "--fido2" => token_mode = Some("fido2".to_string()),
                    "--token-only" => token_mode = Some("token_only".to_string()),
                    "--type" if i + 1 < rest.len() => {
                        i += 1;
                        enc_type = Some(rest[i].clone());
                    }
                    "--password" if i + 1 < rest.len() => {
                        i += 1;
                        password = rest[i].clone();
                    }
                    "--key" if i + 1 < rest.len() => {
                        i += 1;
                        recovery_key = rest[i].clone();
                    }
                    other => {
                        eprintln!("Unknown or incomplete unlock flag '{}'.", other);
                        exit(EXIT_INVALID_ARGS);
                    }
                }
                i += 1;
            }
            if read_stdin {
                let mut buf = String::new();
                let _ = io::stdin().read_to_string(&mut buf);
                password = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
            } else if token_mode.is_none() && password.is_empty() && recovery_key.is_empty() && io::stdin().is_terminal() {
                password = rpassword::prompt_password("Passphrase: ").unwrap_or_default();
            }
            let mut payload = json!({
                "target": target,
                "password": password,
                "recovery_key": recovery_key,
                "mode": mode
            });
            if let Some(t) = enc_type {
                payload["encryption_type"] = json!(t);
            }
            if let Some(tm) = token_mode {
                payload["token_mode"] = json!(tm);
            }
            let res = call_api("unlock_encrypted", payload);
            zeroize_string(&mut password);
            zeroize_string(&mut recovery_key);
            print_result(&opts, &res)
        }
        "gaming" => {
            if rest.first().map(|s| s.as_str()) == Some("setup-steam") && rest.len() >= 2 {
                let res = call_api("setup_steam_ntfs", json!({ "id": rest[1] }));
                print_result(&opts, &res)
            } else {
                eprintln!("Usage: unimount gaming setup-steam <id>");
                EXIT_INVALID_ARGS
            }
        }
        "flatpak-bridge" => {
            let Some(target) = rest.first() else {
                eprintln!("Usage: unimount flatpak-bridge <id|mount_point> [app_id]");
                exit(EXIT_INVALID_ARGS);
            };
            let mut payload = if target.starts_with('/') && !target.starts_with("/dev/") {
                json!({ "mount_point": target })
            } else {
                json!({ "id": target })
            };
            if let Some(app_id) = rest.get(1) {
                payload["app_id"] = json!(app_id);
            }
            let res = call_api("bridge_flatpak", payload);
            print_result(&opts, &res)
        }
        "trim" | "fstrim" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount trim <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("fstrim_partition", json!({ "id": id }));
            print_result(&opts, &res)
        }
        "rescue" => handle_rescue_cmd(&opts, rest),
        "lvm" => handle_lvm_cmd(&opts, rest),
        "btrfs" => handle_btrfs_cmd(&opts, rest),
        "fstab" => handle_fstab_cmd(&opts, rest),
        "zfs" => handle_zfs_cmd(&opts, rest),
        "oci" => handle_oci_cmd(&opts, rest),
        "hash" => handle_hash_cmd(&opts, rest),
        "raid" => handle_raid_cmd(&opts, rest),
        "clone" => handle_clone_cmd(&opts, rest),
        "alerts" => {
            let res = call_api("storage_alerts", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "remote" => handle_remote_cmd(&opts, rest),
        "virtiofs" => handle_virtiofs_cmd(&opts, rest),
        "image" => handle_image_cmd(&opts, rest),
        "bench" | "benchmark" => {
            let Some(id) = rest.first() else {
                eprintln!("Usage: unimount benchmark <id>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("benchmark_partition", json!({ "id": id }));
            print_result(&opts, &res)
        }
        "profile" => {
            if let Some(prof) = rest.first() {
                let res = call_api("set_mount_profile", json!({ "profile": prof }));
                print_result(&opts, &res)
            } else {
                let res = call_api("status", json!({}));
                if res["success"].as_bool() == Some(false) {
                    exit(print_result(&opts, &res));
                }
                let p = res["mount_profile"].as_str().unwrap_or("normal");
                if opts.json_out {
                    println!("{}", serde_json::to_string_pretty(&json!({ "mount_profile": p })).unwrap_or_default());
                } else if opts.quiet {
                    println!("{}", p);
                } else {
                    println!("Active Mount Profile: {}", p);
                }
                EXIT_OK
            }
        }
        "debug-bundle" => {
            let res = call_api("export_debug_bundle", json!({}));
            print_result(&opts, &res)
        }
        "rule" => handle_rule_cmd(&opts, rest),
        "guard" => handle_guard_cmd(&opts, rest),
        "logs" => handle_logs_cmd(&opts, rest),
        "engines" => {
            let res = call_api("status", json!({ "refresh_engines": true }));
            if res["success"].as_bool() == Some(false) {
                exit(print_result(&opts, &res));
            }
            println!("{}", serde_json::to_string_pretty(&res["engines"]).unwrap_or_default());
            EXIT_OK
        }
        "web" | "webui" | "ui" => {
            let print_only = rest.iter().any(|a| a == "--print-url" || a == "--url");
            // Mint a single-use 30-second launch ticket via authenticated POST /api so the
            // persistent 256-bit api.token NEVER appears in browser argv (/proc/<pid>/cmdline)!
            let ticket_res = call_api("issue_web_ticket", json!({}));
            let Some(ticket) = ticket_res["ticket"].as_str().filter(|s| s.len() == 64) else {
                eprintln!(
                    "Could not obtain single-use Web UI ticket from unimountd ({}). Ensure `unimountd` service is running and your user can read /run/unimount/api.token.",
                    ticket_res["message"].as_str().unwrap_or("daemon unreachable")
                );
                exit(EXIT_ERROR);
            };
            let url = format!(
                "http://{}:{}/ui/?ticket={}",
                unimount_core::API_HOST,
                unimount_core::API_PORT,
                ticket
            );
            if print_only {
                println!("{}", url);
                EXIT_OK
            } else {
                // Launch lightweight standalone app window on Chromium-family, else any browser / xdg-open
                let app_browsers = [
                    "chromium",
                    "chromium-browser",
                    "google-chrome",
                    "google-chrome-stable",
                    "brave-browser",
                    "vivaldi",
                    "microsoft-edge",
                ];
                let mut launched = false;
                for b in app_browsers {
                    if let Some(bin) = find_binary(b) {
                        if Command::new(&bin)
                            .arg(format!("--app={}", url))
                            .arg("--window-size=1180,760")
                            .spawn()
                            .is_ok()
                        {
                            launched = true;
                            println!("Opened UniMount Web Control Center in {} app window.", b);
                            break;
                        }
                    }
                }
                if !launched {
                    for b in ["firefox", "firefox-esr", "falkon", "midori", "epiphany", "xdg-open"] {
                        if let Some(bin) = find_binary(b) {
                            if Command::new(&bin).arg(&url).spawn().is_ok() {
                                launched = true;
                                println!("Opened UniMount Web Control Center via {}.", b);
                                break;
                            }
                        }
                    }
                }
                if launched {
                    EXIT_OK
                } else {
                    println!("No graphical browser found. Open this URL locally (or via SSH port forward -L 19845:127.0.0.1:19845):");
                    println!("{}", url);
                    EXIT_OK
                }
            }
        }
        "setup" => {
            let include_optional = rest.iter().any(|a| a == "--optional");
            let res = call_api("install_system", json!({ "include_optional": include_optional }));
            print_result(&opts, &res)
        }
        "install-engine" => {
            let Some(engine) = rest.first() else {
                eprintln!("Usage: unimount install-engine <ntfs|hfs|apfs_fuse|fuse_ufs_ng|freebsd_bridge|bindfs|zfs|crypto|qemu|forensics|images|remote|linux_fs>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api(
                "install_engine",
                json!({ "engine": engine, "label": engine, "async_job": true }),
            );
            if res["async"].as_bool() == Some(true) {
                if let Some(job_id) = res["job_id"].as_str() {
                    let mut cursor = 0usize;
                    loop {
                        let poll = call_api(
                            "install_job_status",
                            json!({ "job_id": job_id, "since_line": cursor }),
                        );
                        if let Some(lines) = poll["logs"].as_array() {
                            for l in lines {
                                if let Some(s) = l.as_str() {
                                    println!("{}", s);
                                }
                            }
                        }
                        cursor = poll["next_line"].as_u64().unwrap_or(cursor as u64) as usize;
                        let st = poll["job"]["status"].as_str().unwrap_or("failed");
                        match st {
                            "succeeded" => break EXIT_OK,
                            "failed" | "cancelled" => break EXIT_ERROR,
                            _ => std::thread::sleep(Duration::from_millis(500)),
                        }
                    }
                } else {
                    print_result(&opts, &res)
                }
            } else {
                print_result(&opts, &res)
            }
        }
        "efi" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
            match sub {
                "ls" | "list" => {
                    let res = call_api("efi_list", json!({}));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "next" => {
                    let Some(num) = rest.get(1) else {
                        eprintln!("Usage: unimount efi next <BootXXXX>");
                        exit(EXIT_INVALID_ARGS);
                    };
                    let res = call_api("efi_set_next_boot", json!({ "boot_num": num }));
                    print_result(&opts, &res)
                }
                _ => {
                    eprintln!("Usage: unimount efi [ls | next <BootXXXX>]");
                    EXIT_INVALID_ARGS
                }
            }
        }
        "ptable" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
            match sub {
                "ls" | "list" => {
                    let res = call_api("ptable_list", json!({}));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "backup" => {
                    let Some(disk) = rest.get(1) else {
                        eprintln!("Usage: unimount ptable backup <disk>");
                        exit(EXIT_INVALID_ARGS);
                    };
                    let res = call_api("ptable_backup", json!({ "disk": disk }));
                    print_result(&opts, &res)
                }
                "restore" => {
                    if rest.len() < 3 {
                        eprintln!("Usage: unimount ptable restore <backup_file> <disk>");
                        exit(EXIT_INVALID_ARGS);
                    }
                    let res = call_api(
                        "ptable_restore",
                        json!({ "backup": rest[1], "disk": rest[2] }),
                    );
                    print_result(&opts, &res)
                }
                _ => {
                    eprintln!("Usage: unimount ptable <backup <disk> | ls | restore <file> <disk>>");
                    EXIT_INVALID_ARGS
                }
            }
        }
        "mutation-audit" => {
            if rest.first().map(|s| s.as_str()) == Some("clear") {
                let res = call_api("mutation_audit_clear", json!({}));
                print_result(&opts, &res)
            } else {
                let res = call_api("mutation_audit_list", json!({ "limit": 100 }));
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                exit_code_for_response(&res)
            }
        }
        "scsi-rescan" => {
            let res = call_api("scsi_rescan", json!({}));
            print_result(&opts, &res)
        }
        "usb-reset" => {
            let Some(dev) = rest.first() else {
                eprintln!("Usage: unimount usb-reset </dev/sdX>");
                exit(EXIT_INVALID_ARGS);
            };
            let res = call_api("usb_reset", json!({ "device": dev }));
            print_result(&opts, &res)
        }
        other => {
            eprintln!("Unknown command '{}'. Run `unimount help` for usage.", other);
            EXIT_INVALID_ARGS
        }
    };

    exit(code);
}

fn handle_image_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let Some(sub) = rest.first().map(|s| s.as_str()) else {
        eprintln!("Usage: unimount image <mount|unmount|detach|inspect|convert|ls|engines>");
        return EXIT_INVALID_ARGS;
    };
    let tail = &rest[1..];
    match sub {
        "mount" => {
            let Some(file) = tail.first() else {
                eprintln!("Usage: unimount image mount <file> [--rw|--ro|--overlay|--cow]");
                return EXIT_INVALID_ARGS;
            };
            if tail.iter().any(|a| a == "--ram-overlay") {
                let res = call_api("mount_image_ram_overlay", json!({ "file_path": file }));
                return print_result(opts, &res);
            }
            if tail.iter().any(|a| a == "--overlay" || a == "--cow") {
                let res = call_api("mount_image_overlay", json!({ "file_path": file }));
                return print_result(opts, &res);
            }
            let mode = if tail.iter().any(|a| a == "--rw") { "rw" } else { "ro" };
            let res = call_api("mount_image", json!({ "file_path": file, "mode": mode }));
            print_result(opts, &res)
        }
        "unmount" | "detach" => {
            let Some(target) = tail.first() else {
                eprintln!("Usage: unimount image unmount <id|mp|name> [--discard|--commit]");
                return EXIT_INVALID_ARGS;
            };
            let ov = if tail.iter().any(|a| a == "--commit") {
                "commit"
            } else {
                "discard"
            };
            let res = call_api("unmount_image", json!({ "id": target, "overlay_action": ov }));
            print_result(opts, &res)
        }
        "inspect" => {
            let Some(file) = tail.first() else {
                eprintln!("Usage: unimount image inspect <file>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_api("inspect_image", json!({ "file_path": file }));
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                return exit_code_for_response(&res);
            }
            if let Some(report) = res["report"].as_str() {
                println!("{}", report);
                EXIT_OK
            } else {
                print_result(opts, &res)
            }
        }
        "convert" => {
            let Some(file) = tail.first() else {
                eprintln!("Usage: unimount image convert <file> --to <fmt> [-o <out>]");
                return EXIT_INVALID_ARGS;
            };
            let mut to_fmt: Option<String> = None;
            let mut out_path: Option<String> = None;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--to" if i + 1 < tail.len() => {
                        i += 1;
                        to_fmt = Some(tail[i].clone());
                    }
                    "-o" | "--output" if i + 1 < tail.len() => {
                        i += 1;
                        out_path = Some(tail[i].clone());
                    }
                    _ => {}
                }
                i += 1;
            }
            let Some(fmt) = to_fmt else {
                eprintln!("Missing required `--to <format>` flag.");
                return EXIT_INVALID_ARGS;
            };
            let mut payload = json!({ "file_path": file, "target_format": fmt });
            if let Some(o) = out_path {
                payload["output_path"] = json!(o);
            }
            let res = call_api("convert_image", payload);
            print_result(opts, &res)
        }
        "ls" | "list" => {
            let res = call_api("status", json!({}));
            if res["success"].as_bool() == Some(false) {
                return print_result(opts, &res);
            }
            println!("{}", serde_json::to_string_pretty(&res["mounted_images"]).unwrap_or_default());
            EXIT_OK
        }
        "engines" => {
            let res = call_api("status", json!({ "refresh_engines": true }));
            if res["success"].as_bool() == Some(false) {
                return print_result(opts, &res);
            }
            println!("{}", serde_json::to_string_pretty(&res["image_engines"]).unwrap_or_default());
            EXIT_OK
        }
        _ => {
            eprintln!("Unknown image subcommand '{}'.", sub);
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_rule_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let Some(sub) = rest.first().map(|s| s.as_str()) else {
        eprintln!("Usage: unimount rule <ls|set>");
        return EXIT_INVALID_ARGS;
    };
    match sub {
        "ls" | "list" => {
            let res = call_api("status", json!({}));
            if res["success"].as_bool() == Some(false) {
                return print_result(opts, &res);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&res["config"]["partition_rules"]).unwrap_or_default()
            );
            EXIT_OK
        }
        "set" => {
            if rest.len() < 2 {
                eprintln!("Usage: unimount rule set <id> [--boot on|off] [--mode rw|ro] [--label NAME] ...");
                return EXIT_INVALID_ARGS;
            }
            let id = &rest[1];
            let mut rule = serde_json::Map::new();
            let mut explicit_naming = false;
            let mut i = 2;
            while i < rest.len() {
                let flag = rest[i].as_str();
                if i + 1 >= rest.len() {
                    eprintln!("Flag '{}' requires a value.", flag);
                    return EXIT_INVALID_ARGS;
                }
                i += 1;
                let val = &rest[i];
                match flag {
                    "--boot" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("auto_mount_boot".to_string(), json!(b));
                    }
                    "--mode" | "--policy" => {
                        if val == "ignore" {
                            rule.insert("ignored".to_string(), json!(true));
                            rule.insert("auto_mount_policy".to_string(), json!("ignore"));
                        } else if matches!(val.as_str(), "rw" | "ro" | "ask") {
                            rule.insert("ignored".to_string(), json!(false));
                            rule.insert("auto_mount_policy".to_string(), json!(val));
                            if matches!(val.as_str(), "rw" | "ro") {
                                rule.insert("mount_mode".to_string(), json!(val));
                            }
                        } else {
                            return EXIT_INVALID_ARGS;
                        }
                    }
                    "--naming" => {
                        explicit_naming = true;
                        rule.insert("naming_mode".to_string(), json!(val));
                    }
                    "--label" => {
                        rule.insert("custom_name".to_string(), json!(val));
                        if !explicit_naming {
                            rule.insert("naming_mode".to_string(), json!("custom"));
                        }
                    }
                    "--icon" => {
                        rule.insert("custom_icon".to_string(), json!(val));
                    }
                    "--symlink" => {
                        rule.insert("symlink_path".to_string(), json!(val));
                    }
                    "--ignore" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("ignored".to_string(), json!(b));
                    }
                    "--junk" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("anti_macos_junk".to_string(), json!(b));
                    }
                    "--fsck" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("run_fsck_premount".to_string(), json!(b));
                    }
                    "--idmap" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("idmap_current_user".to_string(), json!(b));
                    }
                    "--selinux-container" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("selinux_container_context".to_string(), json!(b));
                    }
                    "--steam-guard" => {
                        let Some(b) = parse_on_off(val) else { return EXIT_INVALID_ARGS; };
                        rule.insert("steam_ntfs_guard".to_string(), json!(b));
                    }
                    _ => {
                        eprintln!("Unknown rule flag '{}'.", flag);
                        return EXIT_INVALID_ARGS;
                    }
                }
                i += 1;
            }
            let res = call_api("save_rule", json!({ "gpt_uuid": id, "rule": Value::Object(rule) }));
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Unknown rule subcommand '{}'.", sub);
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_guard_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    if rest.is_empty() {
        let res = call_api("status", json!({}));
        if res["success"].as_bool() == Some(false) {
            return print_result(opts, &res);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&res["config"]["global_settings"]).unwrap_or_default()
        );
        return EXIT_OK;
    }
    let mut gs = serde_json::Map::new();
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        if i + 1 >= rest.len() {
            return EXIT_INVALID_ARGS;
        }
        i += 1;
        let Some(b) = parse_on_off(&rest[i]) else {
            return EXIT_INVALID_ARGS;
        };
        match flag {
            "--boot" => {
                gs.insert("auto_mount_on_boot".to_string(), json!(b));
            }
            "--shutdown" => {
                gs.insert("safe_unmount_on_shutdown".to_string(), json!(b));
            }
            "--sleep" => {
                gs.insert("unmount_on_sleep".to_string(), json!(b));
            }
            "--junk" => {
                gs.insert("anti_macos_junk".to_string(), json!(b));
                gs.insert("anti_windows_junk".to_string(), json!(b));
                gs.insert("disable_spotlight_indexing".to_string(), json!(b));
            }
            _ => return EXIT_INVALID_ARGS,
        }
        i += 1;
    }
    let res = call_api("save_global", json!({ "global_settings": Value::Object(gs) }));
    print_result(opts, &res)
}

fn handle_logs_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    if rest.iter().any(|a| a == "-f" || a == "--follow") {
        let log_path = active_log_path();
        if let Some(tail) = find_binary("tail") {
            let _ = Command::new(tail)
                .args(["-f", &log_path.to_string_lossy()])
                .status();
            return EXIT_OK;
        }
    }
    let mut limit: u64 = 100;
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--tail" && i + 1 < rest.len() {
            limit = rest[i + 1].parse::<u64>().unwrap_or(100).max(1);
            i += 2;
        } else {
            i += 1;
        }
    }
    let res = call_api("logs", json!({ "limit": limit }));
    if res["success"].as_bool() == Some(false) {
        return print_result(opts, &res);
    }
    if opts.json_out {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else if let Some(lines) = res["logs"].as_array() {
        for l in lines {
            if let Some(s) = l.as_str() {
                println!("{}", s);
            }
        }
    }
    EXIT_OK
}

fn handle_rescue_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    if rest.is_empty() || rest.first().map(|s| s.as_str()) == Some("ls") {
        let res = call_api("list_rescue", json!({}));
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        return exit_code_for_response(&res);
    }
    if rest.iter().any(|a| a == "--cleanup") {
        let Some(target) = rest.iter().find(|a| !a.starts_with('-')) else {
            eprintln!("Usage: unimount rescue --cleanup <id|rescue_root>");
            return EXIT_INVALID_ARGS;
        };
        let res = call_api("cleanup_rescue", json!({ "id": target }));
        return print_result(opts, &res);
    }
    let Some(id) = rest.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("Usage: unimount rescue <id> [--no-chroot] [--cleanup]");
        return EXIT_INVALID_ARGS;
    };
    let no_chroot = rest.iter().any(|a| a == "--no-chroot");
    let res = call_api("mount_rescue", json!({ "id": id }));
    let code = print_result(opts, &res);
    if code != EXIT_OK || no_chroot || opts.json_out {
        return code;
    }
    let Some(root) = res["rescue_root"].as_str() else {
        return code;
    };
    let shell = if std::path::Path::new(root).join("bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    println!("Entering chroot at {} ({}). Exit shell to automatically unmount all bind-mounts...", root, shell);
    let _ = if unimount_core::security::is_root() {
        Command::new("chroot").args([root, shell, "-l"]).status()
    } else if let Some(sudo) = find_binary("sudo") {
        Command::new(sudo).args(["chroot", root, shell, "-l"]).status()
    } else {
        eprintln!("Run manually as root: sudo chroot {} {}", root, shell);
        return EXIT_OK;
    };
    println!("Chroot shell exited — cleaning up bind-mounts at {}...", root);
    let cleanup = call_api("cleanup_rescue", json!({ "id": root }));
    print_result(opts, &cleanup)
}

fn handle_lvm_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
    match sub {
        "ls" | "list" => {
            let res = call_api("lvm_list", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "activate" => {
            let mut payload = json!({});
            if let Some(vg) = rest.get(1) {
                payload["vg"] = json!(vg);
            }
            let res = call_api("lvm_activate", payload);
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Usage: unimount lvm [ls | activate [vg_name]]");
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_btrfs_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let Some(sub) = rest.first().map(|s| s.as_str()) else {
        eprintln!("Usage: unimount btrfs <ls <id> | mount <id> <subvol> [--ro|--rw] | clone <id> <snap> <new_name>>");
        return EXIT_INVALID_ARGS;
    };
    match sub {
        "ls" | "list" => {
            let Some(id) = rest.get(1) else {
                eprintln!("Usage: unimount btrfs ls <id>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_api("btrfs_list", json!({ "id": id }));
            if opts.json_out {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                return exit_code_for_response(&res);
            }
            if let Some(subs) = res["subvolumes"].as_array() {
                println!("{:<6} {:<10} {:<22} PATH", "ID", "KIND", "DATE");
                for s in subs {
                    println!(
                        "{:<6} {:<10} {:<22} {}",
                        s["id"].as_u64().unwrap_or(0),
                        s["kind"].as_str().unwrap_or("standard"),
                        s["snapshot_date"].as_str().unwrap_or("-"),
                        s["path"].as_str().unwrap_or("-")
                    );
                }
                EXIT_OK
            } else {
                print_result(opts, &res)
            }
        }
        "mount" => {
            if rest.len() < 3 {
                eprintln!("Usage: unimount btrfs mount <id> <subvol> [--ro|--rw]");
                return EXIT_INVALID_ARGS;
            }
            let mode = if rest.iter().any(|a| a == "--ro") { "ro" } else { "rw" };
            let res = call_api("btrfs_mount", json!({ "id": rest[1], "subvol": rest[2], "mode": mode }));
            print_result(opts, &res)
        }
        "clone" => {
            if rest.len() < 4 {
                eprintln!("Usage: unimount btrfs clone <id> <snapshot_path> <new_subvol_name>");
                return EXIT_INVALID_ARGS;
            }
            let res = call_api("btrfs_clone", json!({ "id": rest[1], "snapshot": rest[2], "new_name": rest[3] }));
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Unknown btrfs subcommand '{}'.", sub);
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_fstab_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("sync");
    match sub {
        "sync" => {
            let dry_run = rest.iter().any(|a| a == "--dry-run");
            let lazy = rest.iter().any(|a| a == "--lazy" || a == "--automount");
            let res = call_api("fstab_sync", json!({ "dry_run": dry_run, "lazy": lazy }));
            if !opts.json_out {
                if let Some(block) = res["managed_block"].as_str() {
                    println!("{}", block);
                }
            }
            print_result(opts, &res)
        }
        "rollback" => {
            let res = call_api("fstab_rollback", json!({}));
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Usage: unimount fstab <sync [--dry-run] [--lazy] | rollback>");
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_zfs_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
    match sub {
        "ls" | "list" => {
            let res = call_api("zfs_datasets", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "unlock" | "mount" => {
            let Some(ds) = rest.get(1) else {
                eprintln!("Usage: unimount zfs unlock <dataset> [--ro] [--stdin]");
                return EXIT_INVALID_ARGS;
            };
            let mode = if rest.iter().any(|a| a == "--ro") { "ro" } else { "rw" };
            let mut pw = if rest.iter().any(|a| a == "--stdin") {
                let mut b = String::new();
                let _ = io::stdin().read_to_string(&mut b);
                b.trim_end_matches(&['\r', '\n'][..]).to_string()
            } else if io::stdin().is_terminal() {
                rpassword::prompt_password("ZFS Passphrase (Enter if unencrypted): ").unwrap_or_default()
            } else {
                String::new()
            };
            let res = call_api("zfs_unlock_mount", json!({ "dataset": ds, "password": pw, "mode": mode }));
            zeroize_string(&mut pw);
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Usage: unimount zfs <ls | unlock <dataset> [--ro] [--stdin]>");
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_oci_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
    match sub {
        "ls" | "list" => {
            let res = call_api("oci_list", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "mount" => {
            let Some(target) = rest.get(1) else {
                eprintln!("Usage: unimount oci mount <layer_id | image.tar>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_api("oci_mount", json!({ "target": target }));
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Usage: unimount oci <ls | mount <layer_id|image.tar>>");
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_hash_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let Some(target) = rest.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("Usage: unimount hash <id|path> [--save] [--allow-unlocked]");
        return EXIT_INVALID_ARGS;
    };
    let save = rest.iter().any(|a| a == "--save");
    let require_wb = !rest.iter().any(|a| a == "--allow-unlocked");
    let res = call_api(
        "hash_device",
        json!({ "id": target, "require_blkroset": require_wb, "save_report": save }),
    );
    if !opts.json_out && res["success"].as_bool() == Some(true) {
        println!("SHA-256 : {}", res["sha256"].as_str().unwrap_or("-"));
        println!("BLAKE3  : {}", res["blake3"].as_str().unwrap_or("-"));
        if let Some(rp) = res["report_path"].as_str() {
            println!("Report  : {}", rp);
        }
    }
    print_result(opts, &res)
}

fn handle_raid_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
    match sub {
        "ls" | "list" => {
            let res = call_api("raid_list", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "assemble-ro" | "assemble" => {
            let res = call_api("raid_assemble_ro", json!({}));
            print_result(opts, &res)
        }
        "stop" => {
            let Some(dev) = rest.get(1) else {
                eprintln!("Usage: unimount raid stop <md0|/dev/md0>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_api("raid_stop", json!({ "device": dev }));
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Usage: unimount raid <ls | assemble-ro | stop <md>>");
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_clone_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    if rest.first().map(|s| s.as_str()) == Some("ls") {
        let res = call_api("ddrescue_jobs", json!({}));
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        return exit_code_for_response(&res);
    }
    let Some(id) = rest.first() else {
        eprintln!("Usage: unimount clone <id> --out <file.img> [--mount-ro] | unimount clone ls");
        return EXIT_INVALID_ARGS;
    };
    let mut out_path: Option<String> = None;
    let mut i = 1;
    while i < rest.len() {
        if matches!(rest[i].as_str(), "--out" | "-o") && i + 1 < rest.len() {
            i += 1;
            out_path = Some(rest[i].clone());
        }
        i += 1;
    }
    let Some(out) = out_path else {
        eprintln!("Missing required `--out <output.img>` flag.");
        return EXIT_INVALID_ARGS;
    };
    let mount_ro = rest.iter().any(|a| a == "--mount-ro");
    let res = call_api(
        "ddrescue_clone",
        json!({ "id": id, "output_path": out, "auto_mount_ro": mount_ro }),
    );
    print_result(opts, &res)
}

fn handle_remote_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
    match sub {
        "ls" | "list" => {
            let res = call_api("remote_list", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "sshfs" => {
            let Some(spec) = rest.get(1) else {
                eprintln!("Usage: unimount remote sshfs <user@host:/path> [--ro] [--key FILE]");
                return EXIT_INVALID_ARGS;
            };
            let mode = if rest.iter().any(|a| a == "--ro") { "ro" } else { "rw" };
            let mut key: Option<String> = None;
            for i in 2..rest.len() {
                if rest[i] == "--key" && i + 1 < rest.len() {
                    key = Some(rest[i + 1].clone());
                }
            }
            let mut payload = json!({ "spec": spec, "mode": mode });
            if let Some(k) = key {
                payload["identity_file"] = json!(k);
            }
            let res = call_api("remote_mount_sshfs", payload);
            print_result(opts, &res)
        }
        "nbd" => {
            let Some(host) = rest.get(1) else {
                eprintln!("Usage: unimount remote nbd <host> [port] [export_name] [--ro]");
                return EXIT_INVALID_ARGS;
            };
            let pos: Vec<&String> = rest[2..].iter().filter(|a| !a.starts_with('-')).collect();
            let (port, export) = match pos.first() {
                Some(first) => {
                    if let Ok(p) = first.parse::<u16>() {
                        (p, pos.get(1).map(|s| (*s).clone()))
                    } else {
                        (10809, Some((*first).clone()))
                    }
                }
                None => (10809, None),
            };
            let mode = if rest.iter().any(|a| a == "--ro") { "ro" } else { "rw" };
            let mut payload = json!({ "host": host, "port": port, "mode": mode });
            if let Some(e) = export {
                payload["export_name"] = json!(e);
            }
            let res = call_api("remote_attach_nbd", payload);
            print_result(opts, &res)
        }
        "unmount" | "detach" => {
            let Some(target) = rest.get(1) else {
                eprintln!("Usage: unimount remote unmount <id|mount_point|dev>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_api("remote_unmount", json!({ "target": target }));
            print_result(opts, &res)
        }
        "iscsi" => {
            let act = rest.get(1).map(|s| s.as_str()).unwrap_or("");
            match act {
                "discover" if rest.len() >= 3 => {
                    let res = call_api("iscsi_discover", json!({ "portal": rest[2] }));
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    exit_code_for_response(&res)
                }
                "login" if rest.len() >= 4 => {
                    let res = call_api("iscsi_login", json!({ "portal": rest[2], "iqn": rest[3] }));
                    print_result(opts, &res)
                }
                "logout" if rest.len() >= 3 => {
                    let res = call_api("iscsi_logout", json!({ "iqn": rest[2] }));
                    print_result(opts, &res)
                }
                _ => {
                    eprintln!("Usage: unimount remote iscsi <discover <portal> | login <portal> <iqn> | logout <iqn>>");
                    EXIT_INVALID_ARGS
                }
            }
        }
        "rbd" => {
            let act = rest.get(1).map(|s| s.as_str()).unwrap_or("");
            match act {
                "map" if rest.len() >= 3 => {
                    let mode = if rest.iter().any(|a| a == "--ro") { "ro" } else { "rw" };
                    let res = call_api("rbd_map", json!({ "spec": rest[2], "mode": mode }));
                    print_result(opts, &res)
                }
                "unmap" if rest.len() >= 3 => {
                    let res = call_api("rbd_unmap", json!({ "target": rest[2] }));
                    print_result(opts, &res)
                }
                _ => {
                    eprintln!("Usage: unimount remote rbd <map <pool/image> [--ro] | unmap <dev|pool/image>>");
                    EXIT_INVALID_ARGS
                }
            }
        }
        _ => {
            eprintln!("Usage: unimount remote <ls|sshfs|nbd|iscsi|rbd|unmount>");
            EXIT_INVALID_ARGS
        }
    }
}

fn handle_virtiofs_cmd(opts: &GlobalOpts, rest: &[String]) -> i32 {
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("ls");
    match sub {
        "ls" | "list" => {
            let res = call_api("virtiofs_list", json!({}));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            exit_code_for_response(&res)
        }
        "start" => {
            let Some(target) = rest.get(1) else {
                eprintln!("Usage: unimount virtiofs start <id|mount_point> [--tag NAME]");
                return EXIT_INVALID_ARGS;
            };
            let mut tag: Option<String> = None;
            for i in 2..rest.len() {
                if rest[i] == "--tag" && i + 1 < rest.len() {
                    tag = Some(rest[i + 1].clone());
                }
            }
            let mut payload = json!({ "id": target });
            if let Some(t) = tag {
                payload["tag"] = json!(t);
            }
            let res = call_api("virtiofs_start", payload);
            if !opts.json_out && res["success"].as_bool() == Some(true) {
                if let Some(q) = res["bridge"]["qemu_args"].as_str() {
                    println!("QEMU Args:\n  {}", q);
                }
            }
            print_result(opts, &res)
        }
        "stop" => {
            let Some(target) = rest.get(1) else {
                eprintln!("Usage: unimount virtiofs stop <id|tag|mount_point>");
                return EXIT_INVALID_ARGS;
            };
            let res = call_api("virtiofs_stop", json!({ "id": target }));
            print_result(opts, &res)
        }
        _ => {
            eprintln!("Usage: unimount virtiofs <ls | start <id|dir> [--tag NAME] | stop <id|tag>>");
            EXIT_INVALID_ARGS
        }
    }
}
