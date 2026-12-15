//! Async Background 1-Click Engine Installer with Live Stdout/Stderr Streaming & Cancellation
//! for macOS Native Rust Edition (arm64 + x86_64, macOS 11 Big Sur -> macOS 27).
//!
//! Solves synchronous HTTP blocking & silent installs across Homebrew formulas/casks,
//! trusted root scripts (`install-macos-rust.sh`, `compile-fuse2fs.sh`, `install-openzfs.sh`,
//! `build-freebsd-bridge.sh`), and `fuse-ufs2-ng` source rebuilds:
//! - Returns immediately (< 5 ms) with a `job_id` so the UI opens a live streaming console modal.
//! - Serializes Homebrew & installer runs (`INSTALL_PM_MUTEX`) so concurrent clicks queue cleanly.
//! - Streams merged `stdout` & `stderr` line-by-line (splitting `\n` AND `\r` for live `brew`/`curl`/
//!   `make` progress) into a bounded 2,500-line ring buffer per job.
//! - Automatically drops root LaunchDaemon privileges to the active console desktop user when
//!   running Homebrew (`sudo -u <user> -H --`), since `brew` refuses UID 0.
//! - Spawns each installer in its own POSIX process group (`setpgid(0, 0)`) so `Cancel` cleanly
//!   terminates the entire child tree (`sh`/`brew`/`curl`/`make`) with zero zombie processes.

use crate::darwin_disk::invalidate_partition_cache;
use crate::logging::log;
use crate::macho_guard::find_trusted_binary;
use crate::prompt_state::refresh_prompt_state;
use crate::security::{is_root, is_trusted_root_script, resolve_desktop_user};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_STORED_JOBS: usize = 20;
const MAX_LINES_PER_JOB: usize = 2500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallJobSummary {
    pub id: String,
    pub engine: String,
    pub label: String,
    pub status: String,
    pub command_preview: String,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub elapsed_secs: u64,
    pub total_lines: usize,
    pub last_line: String,
}

struct InstallJobRecord {
    id: String,
    engine: String,
    label: String,
    status: String,
    command_preview: String,
    pid: Option<u32>,
    pgid: Option<i32>,
    exit_code: Option<i32>,
    started_at: String,
    finished_at: Option<String>,
    started_instant: Instant,
    finished_elapsed_secs: Option<u64>,
    logs: Vec<String>,
    dropped_lines: usize,
    cancel_flag: Arc<AtomicBool>,
}

impl InstallJobRecord {
    fn total_lines(&self) -> usize {
        self.dropped_lines + self.logs.len()
    }

    fn elapsed_secs(&self) -> u64 {
        self.finished_elapsed_secs
            .unwrap_or_else(|| self.started_instant.elapsed().as_secs())
    }

    fn summary(&self) -> InstallJobSummary {
        InstallJobSummary {
            id: self.id.clone(),
            engine: self.engine.clone(),
            label: self.label.clone(),
            status: self.status.clone(),
            command_preview: self.command_preview.clone(),
            pid: self.pid,
            exit_code: self.exit_code,
            started_at: self.started_at.clone(),
            finished_at: self.finished_at.clone(),
            elapsed_secs: self.elapsed_secs(),
            total_lines: self.total_lines(),
            last_line: self.logs.last().cloned().unwrap_or_default(),
        }
    }

    fn push_line(&mut self, line: String) {
        let cleaned = strip_ansi_escapes(&line);
        let trimmed = cleaned.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.trim().is_empty() {
            return;
        }
        if self.logs.len() >= MAX_LINES_PER_JOB {
            self.logs.remove(0);
            self.dropped_lines += 1;
        }
        self.logs.push(trimmed);
    }
}

static INSTALL_JOBS: Mutex<Vec<InstallJobRecord>> = Mutex::new(Vec::new());
static INSTALL_PM_MUTEX: Mutex<()> = Mutex::new(());

pub fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            if ch >= ' ' || ch == '\t' {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub fn split_stream_lines(buf: &mut Vec<u8>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (idx, &b) in buf.iter().enumerate() {
        if b == b'\n' || b == b'\r' {
            if idx > start {
                lines.push(String::from_utf8_lossy(&buf[start..idx]).to_string());
            }
            start = idx + 1;
        }
    }
    if start > 0 {
        buf.drain(..start);
    }
    lines
}

fn append_job_line(job_id: &str, line: String) {
    if let Ok(mut jobs) = INSTALL_JOBS.lock() {
        if let Some(j) = jobs.iter_mut().find(|j| j.id == job_id) {
            j.push_line(line);
        }
    }
}

fn set_job_status(job_id: &str, status: &str, pid: Option<u32>, pgid: Option<i32>) {
    if let Ok(mut jobs) = INSTALL_JOBS.lock() {
        if let Some(j) = jobs.iter_mut().find(|j| j.id == job_id) {
            j.status = status.to_string();
            if pid.is_some() {
                j.pid = pid;
            }
            if pgid.is_some() {
                j.pgid = pgid;
            }
        }
    }
}

fn finish_job(job_id: &str, status: &str, exit_code: Option<i32>, final_msg: &str) {
    if let Ok(mut jobs) = INSTALL_JOBS.lock() {
        if let Some(j) = jobs.iter_mut().find(|j| j.id == job_id) {
            j.status = status.to_string();
            j.exit_code = exit_code;
            j.pid = None;
            j.pgid = None;
            j.finished_at = Some(Utc::now().to_rfc3339());
            j.finished_elapsed_secs = Some(j.started_instant.elapsed().as_secs());
            if !final_msg.is_empty() {
                j.push_line(final_msg.to_string());
            }
        }
    }
}

fn pipe_reader_thread<R: Read + Send + 'static>(
    mut reader: R,
    job_id: String,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut raw_buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw_buf.extend_from_slice(&chunk[..n]);
                    for line in split_stream_lines(&mut raw_buf) {
                        append_job_line(&job_id, line);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if !raw_buf.is_empty() {
            append_job_line(&job_id, String::from_utf8_lossy(&raw_buf).to_string());
        }
    })
}

fn run_streaming_step(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    program: &str,
    args: &[String],
    envs: &[(String, String)],
) -> Result<i32, String> {
    if cancel_flag.load(Ordering::Relaxed) {
        return Err("Cancelled by user.".to_string());
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning `{}`: {}", program, e))?;
    let pid = child.id();
    set_job_status(job_id, "running", Some(pid), Some(pid as i32));

    let out_handle = child
        .stdout
        .take()
        .map(|s| pipe_reader_thread(s, job_id.to_string()));
    let err_handle = child
        .stderr
        .take()
        .map(|s| pipe_reader_thread(s, job_id.to_string()));

    let exit_status = loop {
        if cancel_flag.load(Ordering::Relaxed) {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGTERM);
            }
            thread::sleep(Duration::from_millis(800));
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            if let Some(h) = out_handle {
                let _ = h.join();
            }
            if let Some(h) = err_handle {
                let _ = h.join();
            }
            return Err("Cancelled by user.".to_string());
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => thread::sleep(Duration::from_millis(150)),
            Err(e) => return Err(format!("wait error: {}", e)),
        }
    };

    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    Ok(exit_status.code().unwrap_or(-1))
}

enum MacInstallPlan {
    TrustedScript {
        script_path: PathBuf,
        elevate_via_osascript: bool,
        display_cmd: String,
        success_msg: String,
    },
    FuseUfsRebuild {
        src_dir: PathBuf,
        display_cmd: String,
    },
    Homebrew {
        brew_bin: PathBuf,
        brew_args: Vec<String>,
        run_as_user: Option<(String, String)>,
        display_cmd: String,
    },
}

fn find_trusted_script_path(script_name: &str) -> Result<(PathBuf, bool), Value> {
    let candidates = [
        Path::new("/Library/Application Support/UniMount/scripts").join(script_name),
        Path::new("/Applications/UniMount.app/Contents/Resources/scripts").join(script_name),
    ];
    if is_root() {
        for c in &candidates {
            if is_trusted_root_script(c) {
                return Ok((c.clone(), false));
            }
        }
    } else {
        for c in &candidates {
            if c.is_file() {
                return Ok((c.clone(), true));
            }
        }
    }
    Err(json!({
        "success": false,
        "message": format!(
            "SECURITY BLOCK: Trusted script '{}' not found under /Library/Application Support/UniMount/scripts or /Applications/UniMount.app.",
            script_name
        )
    }))
}

fn resolve_macos_install_plan(engine: &str) -> Result<MacInstallPlan, Value> {
    let eng = engine.trim();
    let script_spec = match eng {
        "install_system" => Some((
            "install-macos-rust.sh",
            "SUKSES: macOS drivers & Root LaunchDaemon setup completed!",
        )),
        "compile_fuse2fs" | "fuse2fs" => Some((
            "compile-fuse2fs.sh",
            "SUKSES: fuse2fs (EXT4 Read-Write) installed to /usr/local/sbin/fuse2fs!",
        )),
        "install_openzfs" | "zfs" => Some((
            "install-openzfs.sh",
            "SUKSES: OpenZFS on macOS installed successfully!",
        )),
        "install_freebsd_bridge" | "freebsd_bridge" => Some((
            "build-freebsd-bridge.sh",
            "SUKSES: Tier 2 Micro-FreeBSD Bridge image ready for native FreeBSD SU+J R/W!",
        )),
        _ => None,
    };

    if let Some((script_name, success_msg)) = script_spec {
        let (script_path, elevate) = find_trusted_script_path(script_name)?;
        let display_cmd = if elevate {
            format!("osascript (admin) /bin/sh '{}'", script_path.display())
        } else {
            format!("/bin/sh '{}'", script_path.display())
        };
        return Ok(MacInstallPlan::TrustedScript {
            script_path,
            elevate_via_osascript: elevate,
            display_cmd,
            success_msg: success_msg.to_string(),
        });
    }

    if eng == "fuse_ufs_ng" {
        let candidates = [
            Path::new("/Library/Application Support/UniMount/vendor/fuse-ufs2-src"),
            Path::new("/Applications/UniMount.app/Contents/Resources/vendor/fuse-ufs2-src"),
        ];
        let Some(src_dir) = candidates.iter().find(|p| p.is_dir()) else {
            return Err(json!({
                "success": false,
                "message": "vendor/fuse-ufs2-src not found. Rebuild from UniMount source: `cd vendor/fuse-ufs2-src && ./configure && make`."
            }));
        };
        return Ok(MacInstallPlan::FuseUfsRebuild {
            src_dir: src_dir.to_path_buf(),
            display_cmd: format!("cd '{}' && ./configure && make", src_dir.display()),
        });
    }

    let brew_args: &[&str] = match eng {
        "fuse_t" => &["install", "--cask", "macos-fuse-t/homebrew-cask/fuse-t"],
        "ntfs" => &["install", "gromgit/fuse/ntfs-3g-mac"],
        "crypto" => &["install", "dislocker", "qemu"],
        "qemu" => &["install", "qemu"],
        "forensics" => &["install", "ddrescue", "smartmontools"],
        _ => {
            return Err(json!({
                "success": false,
                "message": format!("Unsupported or disallowed macOS engine identifier '{}'.", eng)
            }));
        }
    };

    let Some(brew_bin) = find_trusted_binary("brew") else {
        return Err(json!({
            "success": false,
            "message": format!(
                "Homebrew not found. Install Homebrew from https://brew.sh then run: brew {}",
                brew_args.join(" ")
            )
        }));
    };

    let run_as_user = if is_root() {
        let (uid, _, user, home) = resolve_desktop_user();
        if uid >= 501 && !user.is_empty() && user != "root" {
            Some((user, home.to_string_lossy().to_string()))
        } else {
            return Err(json!({
                "success": false,
                "message": format!(
                    "Cannot run Homebrew as root (no console desktop user detected). Run manually as your user: {} {}",
                    brew_bin.display(),
                    brew_args.join(" ")
                )
            }));
        }
    } else {
        None
    };

    let args_owned: Vec<String> = brew_args.iter().map(|s| (*s).to_string()).collect();
    let display_cmd = format!("brew {}", args_owned.join(" "));
    Ok(MacInstallPlan::Homebrew {
        brew_bin,
        brew_args: args_owned,
        run_as_user,
        display_cmd,
    })
}

/// Start an asynchronous background 1-Click macOS engine installation job and return immediately with `job_id`.
pub fn start_install_engine_job(engine: &str, label: &str) -> Value {
    let eng = engine.trim();
    if eng.is_empty() {
        return json!({ "success": false, "message": "Missing engine identifier." });
    }
    let display_label = if label.trim().is_empty() {
        eng.to_string()
    } else {
        label.trim().to_string()
    };

    if let Ok(jobs) = INSTALL_JOBS.lock() {
        if let Some(existing) = jobs
            .iter()
            .rev()
            .find(|j| j.engine == eng && matches!(j.status.as_str(), "queued" | "running"))
        {
            return json!({
                "success": true,
                "async": true,
                "reused": true,
                "job_id": existing.id,
                "job": existing.summary(),
                "message": format!("Installation for '{}' is already in progress.", existing.label)
            });
        }
    }

    let plan = match resolve_macos_install_plan(eng) {
        Ok(p) => p,
        Err(err_val) => return err_val,
    };

    let cmd_preview = match &plan {
        MacInstallPlan::TrustedScript { display_cmd, .. } => display_cmd.clone(),
        MacInstallPlan::FuseUfsRebuild { display_cmd, .. } => display_cmd.clone(),
        MacInstallPlan::Homebrew { display_cmd, .. } => display_cmd.clone(),
    };

    let job_id = format!(
        "inst_{}_{}",
        eng.replace('-', "_"),
        Utc::now().timestamp_millis() % 1_000_000
    );
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let mut rec = InstallJobRecord {
        id: job_id.clone(),
        engine: eng.to_string(),
        label: display_label.clone(),
        status: "queued".to_string(),
        command_preview: cmd_preview.clone(),
        pid: None,
        pgid: None,
        exit_code: None,
        started_at: Utc::now().to_rfc3339(),
        finished_at: None,
        started_instant: Instant::now(),
        finished_elapsed_secs: None,
        logs: Vec::new(),
        dropped_lines: 0,
        cancel_flag: cancel_flag.clone(),
    };
    rec.push_line(format!(
        "[unimount-macos] Queued 1-Click install for '{}' ({})",
        display_label, cmd_preview
    ));
    let initial_summary = rec.summary();

    if let Ok(mut jobs) = INSTALL_JOBS.lock() {
        while jobs.len() >= MAX_STORED_JOBS {
            if let Some(pos) = jobs
                .iter()
                .position(|j| !matches!(j.status.as_str(), "queued" | "running"))
            {
                jobs.remove(pos);
            } else {
                break;
            }
        }
        jobs.push(rec);
    }

    log(
        "INFO",
        &format!(
            "[INSTALLER] Started macOS background job {} for '{}' ({})",
            job_id, eng, cmd_preview
        ),
    );

    let bg_id = job_id.clone();
    let bg_eng = eng.to_string();
    let bg_label = display_label.clone();

    thread::spawn(move || {
        let _pm_lock = match INSTALL_PM_MUTEX.try_lock() {
            Ok(g) => g,
            Err(_) => {
                append_job_line(
                    &bg_id,
                    "[queue] Another macOS installation is currently running — waiting safely for lock...".to_string(),
                );
                INSTALL_PM_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
            }
        };

        if cancel_flag.load(Ordering::Relaxed) {
            finish_job(
                &bg_id,
                "cancelled",
                None,
                "[unimount-macos] Cancelled before execution.",
            );
            return;
        }

        let outcome: Result<String, (Option<i32>, String)> = match plan {
            MacInstallPlan::TrustedScript {
                script_path,
                elevate_via_osascript,
                success_msg,
                ..
            } => {
                let envs = vec![("LC_ALL".to_string(), "C.UTF-8".to_string())];
                let (prog, args) = if elevate_via_osascript {
                    append_job_line(
                        &bg_id,
                        "[auth] Requesting macOS Administrator privileges via native prompt..."
                            .to_string(),
                    );
                    let escaped = script_path.to_string_lossy().replace('\'', "'\\''");
                    let apple_script = format!(
                        "do shell script \"/bin/sh '{}'\" with administrator privileges",
                        escaped
                    );
                    (
                        "/usr/bin/osascript".to_string(),
                        vec!["-e".to_string(), apple_script],
                    )
                } else {
                    append_job_line(
                        &bg_id,
                        format!("[exec] Running trusted root script: {}", script_path.display()),
                    );
                    (
                        "/bin/sh".to_string(),
                        vec![script_path.to_string_lossy().to_string()],
                    )
                };
                match run_streaming_step(&bg_id, &cancel_flag, &prog, &args, &envs) {
                    Ok(0) => Ok(success_msg),
                    Ok(code) => Err((
                        Some(code),
                        format!("Setup script exited with code {}. Review logs above.", code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
            MacInstallPlan::FuseUfsRebuild { src_dir, .. } => {
                append_job_line(
                    &bg_id,
                    format!(
                        "[exec] Rebuilding hardened fuse-ufs2-ng from {}...",
                        src_dir.display()
                    ),
                );
                let args = vec![
                    "-c".to_string(),
                    "cd \"$1\" && ./configure && make".to_string(),
                    "--".to_string(),
                    src_dir.to_string_lossy().to_string(),
                ];
                let envs = vec![("LC_ALL".to_string(), "C.UTF-8".to_string())];
                match run_streaming_step(&bg_id, &cancel_flag, "/bin/sh", &args, &envs) {
                    Ok(0) => Ok("SUKSES: Hardened fuse-ufs2-ng rebuilt successfully!".to_string()),
                    Ok(code) => Err((
                        Some(code),
                        format!("fuse-ufs2-ng rebuild exited with code {}.", code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
            MacInstallPlan::Homebrew {
                brew_bin,
                brew_args,
                run_as_user,
                ..
            } => {
                let mut envs = vec![
                    ("HOMEBREW_NO_AUTO_UPDATE".to_string(), "1".to_string()),
                    ("HOMEBREW_NO_ENV_HINTS".to_string(), "1".to_string()),
                    ("HOMEBREW_NO_COLOR".to_string(), "1".to_string()),
                    ("LC_ALL".to_string(), "C.UTF-8".to_string()),
                ];
                let (prog, args) = if let Some((user, home)) = run_as_user {
                    append_job_line(
                        &bg_id,
                        format!(
                            "[brew] Running Homebrew as desktop user '{}' (dropping root LaunchDaemon UID 0)...",
                            user
                        ),
                    );
                    envs.push(("HOME".to_string(), home));
                    let mut sudo_args = vec![
                        "-u".to_string(),
                        user,
                        "-H".to_string(),
                        "--".to_string(),
                        brew_bin.to_string_lossy().to_string(),
                    ];
                    sudo_args.extend(brew_args.iter().cloned());
                    ("/usr/bin/sudo".to_string(), sudo_args)
                } else {
                    (brew_bin.to_string_lossy().to_string(), brew_args.clone())
                };
                append_job_line(
                    &bg_id,
                    format!("[exec] {} {}", brew_bin.display(), brew_args.join(" ")),
                );
                match run_streaming_step(&bg_id, &cancel_flag, &prog, &args, &envs) {
                    Ok(0) => Ok(format!("SUKSES: Engine '{}' installed via Homebrew!", bg_label)),
                    Ok(code) => Err((
                        Some(code),
                        format!("Homebrew exited with code {}. Review logs above.", code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
        };

        invalidate_partition_cache();
        refresh_prompt_state();

        match outcome {
            Ok(msg) => {
                log(
                    "INFO",
                    &format!("[INSTALLER] macOS job {} ({}) succeeded: {}", bg_id, bg_eng, msg),
                );
                finish_job(&bg_id, "succeeded", Some(0), &format!("[DONE] {}", msg));
            }
            Err((code, msg)) => {
                let st = if cancel_flag.load(Ordering::Relaxed) {
                    "cancelled"
                } else {
                    "failed"
                };
                log(
                    "WARN",
                    &format!("[INSTALLER] macOS job {} ({}) {}: {}", bg_id, bg_eng, st, msg),
                );
                finish_job(&bg_id, st, code, &format!("[{}] {}", st.to_uppercase(), msg));
            }
        }
    });

    json!({
        "success": true,
        "async": true,
        "job_id": job_id,
        "job": initial_summary,
        "message": format!("Started 1-Click macOS installation for '{}' in background.", display_label)
    })
}

pub fn get_install_job(job_id: &str, since_line: usize) -> Value {
    let Ok(jobs) = INSTALL_JOBS.lock() else {
        return json!({ "success": false, "message": "Job registry lock error." });
    };
    let Some(j) = jobs.iter().find(|j| j.id == job_id) else {
        return json!({ "success": false, "message": format!("Install job '{}' not found.", job_id) });
    };
    let start_idx = since_line.saturating_sub(j.dropped_lines).min(j.logs.len());
    let new_lines = j.logs[start_idx..].to_vec();
    json!({
        "success": true,
        "job": j.summary(),
        "since_line": since_line,
        "next_line": j.total_lines(),
        "logs": new_lines,
    })
}

pub fn list_install_jobs() -> Value {
    let items: Vec<InstallJobSummary> = INSTALL_JOBS
        .lock()
        .map(|jobs| jobs.iter().rev().map(|j| j.summary()).collect())
        .unwrap_or_default();
    json!(items)
}

pub fn cancel_install_job(job_id: &str) -> Value {
    let Ok(mut jobs) = INSTALL_JOBS.lock() else {
        return json!({ "success": false, "message": "Job registry lock error." });
    };
    let Some(j) = jobs.iter_mut().find(|j| j.id == job_id) else {
        return json!({ "success": false, "message": format!("Install job '{}' not found.", job_id) });
    };
    if !matches!(j.status.as_str(), "queued" | "running") {
        return json!({
            "success": true,
            "job": j.summary(),
            "message": format!("Job '{}' is already {}.", job_id, j.status)
        });
    }
    j.cancel_flag.store(true, Ordering::Relaxed);
    j.push_line("[unimount-macos] Cancellation requested — terminating installer process tree...".to_string());
    if let Some(pgid) = j.pgid {
        if pgid > 1 {
            unsafe {
                libc::kill(-pgid, libc::SIGTERM);
            }
        }
    }
    json!({
        "success": true,
        "job": j.summary(),
        "message": format!("Cancelling installation job '{}'.", j.label)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_macos_strip_ansi_and_split_stream_lines() {
        let mut buf = b"\x1b[34m==> Downloading fuse-t...\x1b[0m\r50%\nDone\nrem".to_vec();
        let lines = split_stream_lines(&mut buf);
        assert_eq!(lines.len(), 3);
        assert_eq!(strip_ansi_escapes(&lines[0]), "==> Downloading fuse-t...");
        assert_eq!(lines[1], "50%");
        assert_eq!(lines[2], "Done");
        assert_eq!(buf, b"rem");
    }

    #[test]
    fn test_macos_rejects_unknown_engine() {
        let res = start_install_engine_job("evil; rm -rf /", "Bad");
        assert_eq!(res["success"].as_bool(), Some(false));
    }
}
