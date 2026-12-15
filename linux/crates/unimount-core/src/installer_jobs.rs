//! Async Background 1-Click Engine Installer with Live Stdout/Stderr Streaming & Cancellation
//!
//! Solves synchronous HTTP blocking & silent installs:
//! - Returns immediately (< 5 ms) with a `job_id` so the UI opens a live streaming console modal.
//! - Serializes distro package-manager invocations (`INSTALL_PM_MUTEX`) + uses `DPkg::Lock::Timeout=120`
//!   so concurrent clicks queue cleanly instead of colliding on `/var/lib/dpkg/lock-frontend`.
//! - Streams both `stdout` and `stderr` line-by-line (splitting `\n` AND `\r` for live `curl`/`apt`
//!   progress) into a bounded 2,500-line ring buffer per job.
//! - Spawns each installer in its own POSIX process group (`setpgid(0, 0)`) so `Cancel` terminates
//!   the entire child tree (`bash` + `curl` + `apt-get` + `git` + `make`) with zero zombie processes.

use crate::dispatcher::resolve_linux_engine_packages;
use crate::engines::{find_binary, invalidate_engine_caches};
use crate::linux_disk::invalidate_partition_cache;
use crate::logging::log;
use crate::security::{is_root, is_trusted_root_script};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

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
    status: String, // "queued" | "running" | "succeeded" | "failed" | "cancelled"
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

/// Strip common ANSI CSI/OSC escape codes so terminal logs display cleanly in HTML `<pre>`.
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

/// Split raw bytes into live lines on either `\n` or `\r` so `curl` / `apt` progress streams live.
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
    prefix: &'static str,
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
                        if prefix.is_empty() {
                            append_job_line(&job_id, line);
                        } else {
                            append_job_line(&job_id, format!("{}{}", prefix, line));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if !raw_buf.is_empty() {
            let tail = String::from_utf8_lossy(&raw_buf).to_string();
            append_job_line(&job_id, tail);
        }
    })
}

fn run_streaming_step(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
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
    // Put child into its own process group so Cancel cleanly kills the entire subtree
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
        .map(|s| pipe_reader_thread(s, job_id.to_string(), ""));
    let err_handle = child
        .stderr
        .take()
        .map(|s| pipe_reader_thread(s, job_id.to_string(), ""));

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

enum InstallPlan {
    Script {
        script_path: String,
        script_args: Vec<String>,
        display_cmd: String,
        success_msg: String,
    },
    PackageManager {
        pm_name: &'static str,
        pm_bin: String,
        args: Vec<String>,
        display_cmd: String,
    },
}

fn resolve_install_plan(engine: &str) -> Result<InstallPlan, Value> {
    if matches!(engine, "install_system" | "install_system_optional") {
        let include_optional = engine == "install_system_optional";
        let candidates = [
            "/usr/share/unimount/install-deps.sh",
            "/usr/local/share/unimount/install-deps.sh",
        ];
        let Some(script) = candidates
            .iter()
            .find(|p| is_trusted_root_script(Path::new(p)))
        else {
            return Err(json!({
                "success": false,
                "message": "Trusted root-owned setup script not found at /usr/share/unimount/install-deps.sh. Install via your distro package manager or `sudo unimount setup`."
            }));
        };
        let script_args = if include_optional {
            vec!["--optional".to_string()]
        } else {
            Vec::new()
        };
        return Ok(InstallPlan::Script {
            script_path: (*script).to_string(),
            script_args,
            display_cmd: format!(
                "bash {}{}",
                script,
                if include_optional { " --optional" } else { "" }
            ),
            success_msg: "SUKSES: Linux filesystem tools & unimountd service configured!"
                .to_string(),
        });
    }

    let script_spec = match engine {
        "freebsd_bridge" => Some((
            "build-freebsd-bridge.sh",
            "SUKSES: Tier 2 Micro-FreeBSD Bridge image + cloud-init seed ISO ready for native FreeBSD SU+J R/W!",
            "Run `sudo ./scripts/build-freebsd-bridge.sh` from the UniMount source directory.",
        )),
        "apfs_fuse" => Some((
            "build-apfs-fuse-linux.sh",
            "SUKSES: Compiled & installed `/usr/local/bin/apfs-fuse` for Apple APFS & FileVault!",
            "Run `sudo ./scripts/build-apfs-fuse-linux.sh` from the UniMount source directory.",
        )),
        "fuse_ufs_ng" => Some((
            "build-fuse-ufs2-ng-linux.sh",
            "SUKSES: Compiled & installed hardened FreeBSD 12-15 CRC32C `fuse-ufs2-ng` at `/usr/local/bin/fuse-ufs`!",
            "Run `sudo ./scripts/build-fuse-ufs2-ng-linux.sh` from the UniMount source directory.",
        )),
        _ => None,
    };

    if let Some((script_name, success_msg, hint)) = script_spec {
        let candidates = [
            format!("/usr/share/unimount/scripts/{}", script_name),
            format!("/usr/local/share/unimount/scripts/{}", script_name),
        ];
        let Some(script) = candidates
            .iter()
            .find(|p| is_trusted_root_script(Path::new(p)))
        else {
            return Err(json!({
                "success": false,
                "message": format!("Trusted builder script not found under /usr/share/unimount/scripts/{}. {}", script_name, hint)
            }));
        };
        return Ok(InstallPlan::Script {
            script_path: script.clone(),
            script_args: Vec::new(),
            display_cmd: format!("bash {}", script),
            success_msg: success_msg.to_string(),
        });
    }

    let pm_candidates = ["apt-get", "dnf", "yum", "pacman", "zypper", "apk", "xbps-install"];
    let Some((pm_name, pm_bin)) = pm_candidates
        .iter()
        .find_map(|name| find_binary(name).map(|b| (*name, b)))
    else {
        return Err(json!({
            "success": false,
            "message": "No supported Linux package manager (apt-get/dnf/yum/pacman/zypper/apk/xbps-install) detected."
        }));
    };

    let Some(raw_args) = resolve_linux_engine_packages(engine, pm_name) else {
        return Err(json!({
            "success": false,
            "message": format!("Unsupported or disallowed engine identifier '{}'.", engine)
        }));
    };

    let args: Vec<String> = raw_args.into_iter().map(|s| s.to_string()).collect();
    let display_cmd = format!("{} {}", pm_name, args.join(" "));
    Ok(InstallPlan::PackageManager {
        pm_name,
        pm_bin,
        args,
        display_cmd,
    })
}

fn apt_cache_is_stale() -> bool {
    let cache = Path::new("/var/cache/apt/pkgcache.bin");
    let Ok(meta) = std::fs::metadata(cache) else {
        return true;
    };
    let Ok(modified) = meta.modified() else {
        return true;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d > Duration::from_secs(6 * 3600))
        .unwrap_or(true)
}

/// Start an asynchronous background 1-Click engine installation job and return immediately with `job_id`.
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

    // Deduplicate: if this engine already has a queued/running job, return it immediately!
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

    let plan = match resolve_install_plan(eng) {
        Ok(p) => p,
        Err(err_val) => return err_val,
    };

    if !is_root() && find_binary("pkexec").is_none() {
        let cmd_preview = match &plan {
            InstallPlan::Script { display_cmd, .. } => display_cmd.clone(),
            InstallPlan::PackageManager { display_cmd, .. } => display_cmd.clone(),
        };
        return json!({
            "success": false,
            "requires_root": true,
            "message": format!("Root privileges or `pkexec` required. Run manually: sudo {}", cmd_preview)
        });
    }

    let job_id = format!(
        "inst_{}_{}",
        eng,
        Utc::now().timestamp_millis() % 1_000_000
    );
    let cmd_preview = match &plan {
        InstallPlan::Script { display_cmd, .. } => display_cmd.clone(),
        InstallPlan::PackageManager { display_cmd, .. } => display_cmd.clone(),
    };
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
        "[unimount] Queued 1-Click install for '{}' ({})",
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
        &format!("[INSTALLER] Started background job {} for '{}' ({})", job_id, eng, cmd_preview),
    );

    let bg_id = job_id.clone();
    let bg_eng = eng.to_string();
    let bg_label = display_label.clone();

    thread::spawn(move || {
        // Serialize package-manager runs so concurrent clicks never collide on dpkg/rpm/pacman locks
        let _pm_lock = match INSTALL_PM_MUTEX.try_lock() {
            Ok(g) => g,
            Err(_) => {
                append_job_line(
                    &bg_id,
                    "[queue] Another installation is currently running — waiting safely for lock...".to_string(),
                );
                INSTALL_PM_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
            }
        };

        if cancel_flag.load(Ordering::Relaxed) {
            finish_job(&bg_id, "cancelled", None, "[unimount] Cancelled before execution.");
            return;
        }

        let envs_apt = [
            ("DEBIAN_FRONTEND", "noninteractive"),
            ("APT_LISTCHANGES_FRONTEND", "none"),
            ("LC_ALL", "C.UTF-8"),
        ];

        let outcome: Result<String, (Option<i32>, String)> = match plan {
            InstallPlan::Script {
                script_path,
                script_args,
                success_msg,
                ..
            } => {
                append_job_line(&bg_id, format!("[exec] Running trusted builder script: {}", script_path));
                let (prog, args) = if is_root() {
                    let mut a = vec![script_path.clone()];
                    a.extend(script_args.iter().cloned());
                    ("bash".to_string(), a)
                } else {
                    let mut a = vec!["bash".to_string(), script_path.clone()];
                    a.extend(script_args.iter().cloned());
                    (
                        find_binary("pkexec").unwrap_or_else(|| "pkexec".to_string()),
                        a,
                    )
                };
                match run_streaming_step(&bg_id, &cancel_flag, &prog, &args, &envs_apt) {
                    Ok(0) => Ok(success_msg),
                    Ok(code) => Err((
                        Some(code),
                        format!("Builder script exited with code {}. Review logs above.", code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
            InstallPlan::PackageManager {
                pm_name,
                pm_bin,
                args,
                ..
            } => {
                let is_apt = pm_name == "apt-get";
                if is_apt && is_root() && apt_cache_is_stale() {
                    append_job_line(&bg_id, "[apt] Package index stale — running `apt-get update` first...".to_string());
                    let upd_args = vec![
                        "-o".to_string(),
                        "DPkg::Lock::Timeout=120".to_string(),
                        "update".to_string(),
                    ];
                    let _ = run_streaming_step(&bg_id, &cancel_flag, &pm_bin, &upd_args, &envs_apt);
                }

                let mut full_args = Vec::new();
                if is_apt {
                    full_args.push("-o".to_string());
                    full_args.push("DPkg::Lock::Timeout=120".to_string());
                }
                full_args.extend(args.iter().cloned());

                append_job_line(
                    &bg_id,
                    format!("[exec] {} {}", pm_name, full_args.join(" ")),
                );

                let (prog, exec_args) = if is_root() {
                    (pm_bin.clone(), full_args.clone())
                } else {
                    let mut pk = vec![pm_bin.clone()];
                    pk.extend(full_args.clone());
                    (find_binary("pkexec").unwrap_or_else(|| "pkexec".to_string()), pk)
                };

                match run_streaming_step(&bg_id, &cancel_flag, &prog, &exec_args, &envs_apt) {
                    Ok(0) => Ok(format!("SUKSES: Engine '{}' installed via {}!", bg_label, pm_name)),
                    Ok(code) if is_apt && is_root() && !cancel_flag.load(Ordering::Relaxed) => {
                        // Graceful per-package retry on APT so one renamed/unavailable optional package
                        // (e.g. `p7zip-full` vs `7zip` on Kali/Trixie) does not fail the entire group!
                        append_job_line(
                            &bg_id,
                            format!(
                                "[apt] Batch install exited with code {} — refreshing index & installing available packages individually...",
                                code
                            ),
                        );
                        let upd_args = vec![
                            "-o".to_string(),
                            "DPkg::Lock::Timeout=120".to_string(),
                            "update".to_string(),
                        ];
                        let _ = run_streaming_step(&bg_id, &cancel_flag, &pm_bin, &upd_args, &envs_apt);

                        let pkgs: Vec<String> = args
                            .iter()
                            .filter(|a| !a.starts_with('-') && a.as_str() != "install")
                            .cloned()
                            .collect();
                        let mut installed_ok = Vec::new();
                        let mut failed_pkgs = Vec::new();
                        for pkg in pkgs {
                            if cancel_flag.load(Ordering::Relaxed) {
                                break;
                            }
                            let mut try_names = vec![pkg.clone()];
                            if pkg == "p7zip-full" {
                                try_names.push("7zip".to_string());
                            }
                            let mut pkg_ok = false;
                            for cand in try_names {
                                append_job_line(&bg_id, format!("[apt] Installing package: {}", cand));
                                let single_args = vec![
                                    "-o".to_string(),
                                    "DPkg::Lock::Timeout=120".to_string(),
                                    "install".to_string(),
                                    "-y".to_string(),
                                    cand.clone(),
                                ];
                                if matches!(
                                    run_streaming_step(&bg_id, &cancel_flag, &pm_bin, &single_args, &envs_apt),
                                    Ok(0)
                                ) {
                                    installed_ok.push(cand);
                                    pkg_ok = true;
                                    break;
                                }
                            }
                            if !pkg_ok {
                                failed_pkgs.push(pkg);
                            }
                        }

                        if cancel_flag.load(Ordering::Relaxed) {
                            Err((None, "Cancelled by user.".to_string()))
                        } else if !installed_ok.is_empty() {
                            let note = if failed_pkgs.is_empty() {
                                format!("SUKSES: Installed {} via apt-get!", installed_ok.join(", "))
                            } else {
                                format!(
                                    "SUKSES (partial): Installed [{}]. Skipped unavailable in repo: [{}].",
                                    installed_ok.join(", "),
                                    failed_pkgs.join(", ")
                                )
                            };
                            Ok(note)
                        } else {
                            Err((
                                Some(code),
                                format!("Failed installing '{}' packages via apt-get (exit {}).", bg_label, code),
                            ))
                        }
                    }
                    Ok(code) => Err((
                        Some(code),
                        format!("{} exited with code {}. Review logs above.", pm_name, code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
        };

        invalidate_engine_caches();
        invalidate_partition_cache();

        match outcome {
            Ok(msg) => {
                log("INFO", &format!("[INSTALLER] Job {} ({}) succeeded: {}", bg_id, bg_eng, msg));
                finish_job(&bg_id, "succeeded", Some(0), &format!("[DONE] {}", msg));
            }
            Err((code, msg)) => {
                let st = if cancel_flag.load(Ordering::Relaxed) {
                    "cancelled"
                } else {
                    "failed"
                };
                log("WARN", &format!("[INSTALLER] Job {} ({}) {}: {}", bg_id, bg_eng, st, msg));
                finish_job(&bg_id, st, code, &format!("[{}] {}", st.to_uppercase(), msg));
            }
        }
    });

    json!({
        "success": true,
        "async": true,
        "job_id": job_id,
        "job": initial_summary,
        "message": format!("Started 1-Click installation for '{}' in background.", display_label)
    })
}

/// Fetch live status & incremental log lines (`since_line`) for a specific install job.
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

/// Return compact summaries of all active & recent install jobs (newest first).
pub fn list_install_jobs() -> Value {
    let items: Vec<InstallJobSummary> = INSTALL_JOBS
        .lock()
        .map(|jobs| jobs.iter().rev().map(|j| j.summary()).collect())
        .unwrap_or_default();
    json!(items)
}

/// Cancel a queued or running install job and cleanly kill its entire POSIX process group.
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
    j.push_line("[unimount] Cancellation requested — terminating installer process tree...".to_string());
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
    fn test_strip_ansi_and_split_stream_lines() {
        let mut buf = b"\x1b[32mDownloading...\x1b[0m\r45% complete\nInstalled OK\npartial".to_vec();
        let lines = split_stream_lines(&mut buf);
        assert_eq!(lines.len(), 3);
        assert_eq!(strip_ansi_escapes(&lines[0]), "Downloading...");
        assert_eq!(lines[1], "45% complete");
        assert_eq!(lines[2], "Installed OK");
        assert_eq!(buf, b"partial");
    }

    #[test]
    fn test_reject_unknown_engine_in_async_installer() {
        let res = start_install_engine_job("evil; rm -rf /", "Bad");
        assert_eq!(res["success"].as_bool(), Some(false));
    }
}
