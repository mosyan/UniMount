//! Async Background 1-Click Engine Installer with Live Stdout/Stderr Streaming & Cancellation
//! for BSD Family (FreeBSD, GhostBSD, NomadBSD, HardenedBSD, MidnightBSD, OpenBSD, NetBSD, DragonFly BSD).
//!
//! Solves synchronous HTTP blocking & silent installs (especially the multi-minute `apfs-fuse`
//! source build and `pkg`/`pkg_add`/`pkgin` downloads):
//! - Returns immediately (< 5 ms) with a `job_id` so the UI opens a live streaming console modal.
//! - Serializes package-manager invocations (`INSTALL_PM_MUTEX`) so concurrent clicks queue
//!   cleanly instead of colliding on pkgdb locks.
//! - Streams merged `stdout` & `stderr` line-by-line (splitting `\n` AND `\r` for live download/build
//!   progress) into a bounded 2,500-line ring buffer per job.
//! - Spawns each installer in its own POSIX process group (`setpgid(0, 0)`) so `Cancel` cleanly
//!   terminates the entire child tree (`sh` + `pkg` + `git` + `cmake` + `make`) with zero zombies.

use crate::logging::log;
use crate::{detect_bsd_flavor, is_root, BsdFlavor};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_STORED_JOBS: usize = 20;
const MAX_LINES_PER_JOB: usize = 2500;

const APFS_FUSE_BSD_BUILD_SCRIPT: &str = r##"
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin
export ASSUME_ALWAYS_YES=yes
if command -v pkg >/dev/null 2>&1; then
  echo "[1/4] Installing build dependencies via pkg..."
  pkg install -y git cmake fusefs-libs3 pkgconf bzip2 python3 2>&1 || true
fi
WORK="$(mktemp -d /tmp/unimount-apfs-fuse.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
echo "[2/4] Cloning apfs-fuse from GitHub..."
git clone --depth 1 --recurse-submodules https://github.com/sgan81/apfs-fuse.git "$WORK/src" 2>&1
echo "[3/4] Patching apfs-fuse for BSD raw GEOM sector-aligned reads & FUSE3..."
python3 - "$WORK/src" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])

# 1. ApfsLib/Endian.h: BSD <sys/endian.h> bswap16/32/64 aliases
p = root / "ApfsLib/Endian.h"
s = p.read_text()
bsd_endian = """#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
#include <sys/endian.h>
#define bswap_16(x) bswap16(x)
#define bswap_32(x) bswap32(x)
#define bswap_64(x) bswap64(x)
#endif
"""
if "__FreeBSD__" not in s:
    s = s.replace("#ifdef __APPLE__", bsd_endian + "#ifdef __APPLE__", 1)
    p.write_text(s)

# 2. ApfsLib/Device.cpp & DeviceMac.h: enable DeviceMac backend on FreeBSD
for rel in ("ApfsLib/Device.cpp", "ApfsLib/DeviceMac.h"):
    p = root / rel
    p.write_text(p.read_text().replace("#ifdef __APPLE__", "#if defined(__APPLE__) || defined(__FreeBSD__)"))

# 3. ApfsLib/DeviceMac.cpp: DIOCGMEDIASIZE/DIOCGSECTORSIZE + sector-aligned pread for raw GEOM devices
p = root / "ApfsLib/DeviceMac.cpp"
s = p.read_text()
s = s.replace("#ifdef __APPLE__", "#if defined(__APPLE__) || defined(__FreeBSD__)")
s = s.replace("#include <iostream>", "#include <iostream>\n#include <vector>")
old_ioctl = """\t\tuint64_t sector_count = 0;
\t\tuint32_t sector_size = 0;

\t\tioctl(m_device, DKIOCGETBLOCKCOUNT, &sector_count);
\t\tioctl(m_device, DKIOCGETBLOCKSIZE, &sector_size);

\t\tm_size = sector_size * sector_count;"""
new_ioctl = """#ifdef __FreeBSD__
\t\toff_t mediasize = 0;
\t\tunsigned int sector_size = 512;
\t\tioctl(m_device, DIOCGMEDIASIZE, &mediasize);
\t\tioctl(m_device, DIOCGSECTORSIZE, &sector_size);
\t\tm_size = static_cast<uint64_t>(mediasize);
\t\tuint64_t sector_count = sector_size ? (m_size / sector_size) : 0;
\t\tif (sector_size >= 512) SetSectorSize(sector_size);
#else
\t\tuint64_t sector_count = 0;
\t\tuint32_t sector_size = 0;

\t\tioctl(m_device, DKIOCGETBLOCKCOUNT, &sector_count);
\t\tioctl(m_device, DKIOCGETBLOCKSIZE, &sector_size);

\t\tm_size = sector_size * sector_count;
#endif"""
s = s.replace(old_ioctl, new_ioctl, 1)

old_read = """bool DeviceMac::Read(void* data, uint64_t offs, uint64_t len)
{
\tsize_t nread;

\tnread = pread(m_device, data, len, offs);

\t// TODO: Better error handling ...
\treturn nread == len;
}"""
new_read = """bool DeviceMac::Read(void* data, uint64_t offs, uint64_t len)
{
\tif (len == 0) return true;
\tuint64_t sec = GetSectorSize() ? GetSectorSize() : 512;
\tif ((offs % sec) == 0 && (len % sec) == 0) {
\t\tssize_t nread = pread(m_device, data, len, static_cast<off_t>(offs));
\t\treturn nread == static_cast<ssize_t>(len);
\t}
\tuint64_t aligned_offs = (offs / sec) * sec;
\tuint64_t pad_head = offs - aligned_offs;
\tuint64_t aligned_len = ((pad_head + len + sec - 1) / sec) * sec;
\tstd::vector<uint8_t> buf(aligned_len);
\tssize_t nread = pread(m_device, buf.data(), aligned_len, static_cast<off_t>(aligned_offs));
\tif (nread < static_cast<ssize_t>(pad_head + len)) return false;
\tmemcpy(data, buf.data() + pad_head, len);
\treturn true;
}"""
s = s.replace(old_read, new_read, 1)
p.write_text(s)

# 4. ApfsLib/Util.cpp: termios password prompt on FreeBSD
p = root / "ApfsLib/Util.cpp"
p.write_text(p.read_text().replace("#if defined(__linux__) || defined(__APPLE__)", "#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__)"))

# 5. apfsfuse/ApfsFuse.cpp: FUSE3 headers, st_mtim, getxattr, ENOATTR fallback
p = root / "apfsfuse/ApfsFuse.cpp"
s = p.read_text()
s = s.replace("#ifdef __linux__", "#if defined(__linux__) || defined(__FreeBSD__)")
if "#ifndef ENODATA" not in s:
    s = s.replace("#include <sys/types.h>", "#include <sys/types.h>\n#include <errno.h>\n#ifndef ENODATA\n#define ENODATA ENOATTR\n#endif", 1)
p.write_text(s)

# 6. CMakeLists.txt: /usr/local include & library search paths
p = root / "CMakeLists.txt"
s = p.read_text()
if "/usr/local/lib" not in s:
    s = s.replace("include_directories(. 3rdparty/lzfse/src)", "include_directories(. 3rdparty/lzfse/src /usr/local/include)\nlink_directories(/usr/local/lib)", 1)
    p.write_text(s)
PY
echo "[4/4] Compiling & installing apfs-fuse + apfsutil to /usr/local/bin..."
mkdir -p "$WORK/src/build"
cd "$WORK/src/build"
cmake -DCMAKE_BUILD_TYPE=Release -DUSE_FUSE3=ON -DCMAKE_INSTALL_PREFIX=/usr/local .. 2>&1
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || echo 2)"
make -j"${NCPU}" apfs-fuse apfsutil 2>&1
install -m 755 apfs-fuse /usr/local/bin/apfs-fuse
install -m 755 apfsutil /usr/local/bin/apfsutil
echo "INSTALLED: /usr/local/bin/apfs-fuse and /usr/local/bin/apfsutil"
"##;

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

enum BsdInstallPlan {
    InlineShell {
        script: &'static str,
        display_cmd: String,
        success_msg: String,
    },
    PackageManager {
        pm_bin: &'static str,
        args: Vec<String>,
        pkgs: Vec<String>,
        display_cmd: String,
    },
}

fn resolve_bsd_install_plan(engine: &str, flavor: BsdFlavor) -> Result<BsdInstallPlan, Value> {
    let eng = engine.trim().to_ascii_lowercase();
    if matches!(eng.as_str(), "apfs-fuse" | "apfs" | "apfs_fuse") {
        return Ok(BsdInstallPlan::InlineShell {
            script: APFS_FUSE_BSD_BUILD_SCRIPT,
            display_cmd: "sh -c '<build apfs-fuse for BSD GEOM + FUSE3>'".to_string(),
            success_msg: "SUKSES: Built & installed /usr/local/bin/apfs-fuse and apfsutil! You can now mount raw Apple APFS partitions.".to_string(),
        });
    }

    let (pm_bin, pkgs): (&'static str, Vec<&'static str>) = match (flavor, eng.as_str()) {
        (BsdFlavor::OpenBsd, "install_system" | "system") => (
            "pkg_add",
            vec!["ntfs_3g", "exfat-fuse", "e2fsprogs", "smartmontools"],
        ),
        (BsdFlavor::OpenBsd, "ntfs" | "ntfs-3g") => ("pkg_add", vec!["ntfs_3g"]),
        (BsdFlavor::OpenBsd, "exfat") => ("pkg_add", vec!["exfat-fuse"]),
        (BsdFlavor::OpenBsd, "ext4" | "fuse-ext2") => ("pkg_add", vec!["e2fsprogs"]),
        (BsdFlavor::OpenBsd, "bindfs" | "fusefs-bindfs" | "uidmap") => ("pkg_add", vec!["bindfs"]),
        (BsdFlavor::OpenBsd, "forensics") => ("pkg_add", vec!["smartmontools"]),
        (BsdFlavor::OpenBsd, "qemu") => ("pkg_add", vec!["qemu", "smartmontools"]),

        (BsdFlavor::NetBsd, "install_system" | "system") => (
            "pkgin",
            vec!["fuse-ntfs-3g", "fuse-exfat", "e2fsprogs", "smartmontools"],
        ),
        (BsdFlavor::NetBsd, "ntfs" | "ntfs-3g") => ("pkgin", vec!["fuse-ntfs-3g"]),
        (BsdFlavor::NetBsd, "exfat") => ("pkgin", vec!["fuse-exfat"]),
        (BsdFlavor::NetBsd, "ext4" | "fuse-ext2") => ("pkgin", vec!["e2fsprogs"]),
        (BsdFlavor::NetBsd, "bindfs" | "fusefs-bindfs" | "uidmap") => {
            ("pkgin", vec!["fuse-bindfs"])
        }
        (BsdFlavor::NetBsd, "forensics") => ("pkgin", vec!["smartmontools"]),
        (BsdFlavor::NetBsd, "qemu") => ("pkgin", vec!["qemu", "smartmontools"]),

        (_, "install_system" | "system") => (
            "pkg",
            vec![
                "fusefs-ntfs",
                "fusefs-ext2",
                "fusefs-exfat",
                "fusefs-hfsfuse",
                "fusefs-bindfs",
                "smartmontools",
            ],
        ),
        (_, "ntfs" | "ntfs-3g") => ("pkg", vec!["fusefs-ntfs"]),
        (_, "exfat") => ("pkg", vec!["fusefs-exfat"]),
        (_, "ext4" | "fuse-ext2") => ("pkg", vec!["fusefs-ext2"]),
        (_, "bindfs" | "fusefs-bindfs" | "uidmap") => ("pkg", vec!["fusefs-bindfs"]),
        (_, "hfs" | "hfsfuse") => ("pkg", vec!["fusefs-hfsfuse"]),
        (_, "forensics") => ("pkg", vec!["smartmontools"]),
        (_, "qemu") => ("pkg", vec!["qemu", "smartmontools"]),

        _ => {
            return Err(json!({
                "success": false,
                "message": format!("Unsupported or disallowed BSD engine identifier '{}'.", engine)
            }));
        }
    };

    let mut args: Vec<String> = match pm_bin {
        "pkg_add" => vec!["-I".to_string()],
        "pkgin" => vec!["-y".to_string(), "install".to_string()],
        _ => vec!["install".to_string(), "-y".to_string()],
    };
    let pkgs_owned: Vec<String> = pkgs.iter().map(|s| (*s).to_string()).collect();
    args.extend(pkgs_owned.iter().cloned());
    let display_cmd = format!("{} {}", pm_bin, args.join(" "));

    Ok(BsdInstallPlan::PackageManager {
        pm_bin,
        args,
        pkgs: pkgs_owned,
        display_cmd,
    })
}

/// Start an asynchronous background 1-Click BSD engine installation job and return immediately with `job_id`.
pub fn start_install_engine_job(engine: &str, label: &str) -> Value {
    let eng = engine.trim().to_ascii_lowercase();
    if eng.is_empty() {
        return json!({ "success": false, "message": "Missing engine identifier." });
    }
    let display_label = if label.trim().is_empty() {
        eng.clone()
    } else {
        label.trim().to_string()
    };

    // Deduplicate active jobs for the same engine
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

    let flavor = detect_bsd_flavor();
    let plan = match resolve_bsd_install_plan(&eng, flavor) {
        Ok(p) => p,
        Err(err_val) => return err_val,
    };

    let cmd_preview = match &plan {
        BsdInstallPlan::InlineShell { display_cmd, .. } => display_cmd.clone(),
        BsdInstallPlan::PackageManager { display_cmd, .. } => display_cmd.clone(),
    };

    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": format!(
                "Root privileges required. Ensure root unimountd service is running or run manually as root: {}",
                cmd_preview
            )
        });
    }

    let job_id = format!(
        "inst_{}_{}",
        eng.replace('-', "_"),
        Utc::now().timestamp_millis() % 1_000_000
    );
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let mut rec = InstallJobRecord {
        id: job_id.clone(),
        engine: eng.clone(),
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
        "[unimount-bsd] Queued 1-Click install for '{}' ({})",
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
            "[INSTALLER] Started BSD background job {} for '{}' ({})",
            job_id, eng, cmd_preview
        ),
    );

    let bg_id = job_id.clone();
    let bg_eng = eng.clone();
    let bg_label = display_label.clone();

    thread::spawn(move || {
        let _pm_lock = match INSTALL_PM_MUTEX.try_lock() {
            Ok(g) => g,
            Err(_) => {
                append_job_line(
                    &bg_id,
                    "[queue] Another BSD installation is currently running — waiting safely for package lock...".to_string(),
                );
                INSTALL_PM_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
            }
        };

        if cancel_flag.load(Ordering::Relaxed) {
            finish_job(
                &bg_id,
                "cancelled",
                None,
                "[unimount-bsd] Cancelled before execution.",
            );
            return;
        }

        let bsd_envs = [
            ("ASSUME_ALWAYS_YES", "yes"),
            ("PAGER", "cat"),
            (
                "PATH",
                "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin",
            ),
            ("LC_ALL", "C.UTF-8"),
        ];

        let outcome: Result<String, (Option<i32>, String)> = match plan {
            BsdInstallPlan::InlineShell {
                script,
                success_msg,
                ..
            } => {
                append_job_line(
                    &bg_id,
                    "[exec] Starting BSD native source build via /bin/sh...".to_string(),
                );
                let args = vec!["-c".to_string(), script.to_string()];
                match run_streaming_step(&bg_id, &cancel_flag, "/bin/sh", &args, &bsd_envs) {
                    Ok(0) => Ok(success_msg),
                    Ok(code) => Err((
                        Some(code),
                        format!("Builder exited with code {}. Review logs above.", code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
            BsdInstallPlan::PackageManager {
                pm_bin,
                args,
                pkgs,
                ..
            } => {
                append_job_line(&bg_id, format!("[exec] {} {}", pm_bin, args.join(" ")));
                match run_streaming_step(&bg_id, &cancel_flag, pm_bin, &args, &bsd_envs) {
                    Ok(0) => Ok(format!(
                        "SUKSES: Installed '{}' via {}!",
                        bg_label, pm_bin
                    )),
                    Ok(code) if pkgs.len() > 1 && !cancel_flag.load(Ordering::Relaxed) => {
                        append_job_line(
                            &bg_id,
                            format!(
                                "[{}] Batch install exited with code {} — retrying packages individually...",
                                pm_bin, code
                            ),
                        );
                        let mut installed_ok = Vec::new();
                        let mut failed_pkgs = Vec::new();
                        for pkg in pkgs {
                            if cancel_flag.load(Ordering::Relaxed) {
                                break;
                            }
                            let single_args = match pm_bin {
                                "pkg_add" => vec!["-I".to_string(), pkg.clone()],
                                "pkgin" => vec!["-y".to_string(), "install".to_string(), pkg.clone()],
                                _ => vec!["install".to_string(), "-y".to_string(), pkg.clone()],
                            };
                            append_job_line(&bg_id, format!("[{}] Installing {}...", pm_bin, pkg));
                            if matches!(
                                run_streaming_step(&bg_id, &cancel_flag, pm_bin, &single_args, &bsd_envs),
                                Ok(0)
                            ) {
                                installed_ok.push(pkg);
                            } else {
                                failed_pkgs.push(pkg);
                            }
                        }
                        if cancel_flag.load(Ordering::Relaxed) {
                            Err((None, "Cancelled by user.".to_string()))
                        } else if !installed_ok.is_empty() {
                            let note = if failed_pkgs.is_empty() {
                                format!("SUKSES: Installed {} via {}!", installed_ok.join(", "), pm_bin)
                            } else {
                                format!(
                                    "SUKSES (partial): Installed [{}]. Unavailable/skipped: [{}].",
                                    installed_ok.join(", "),
                                    failed_pkgs.join(", ")
                                )
                            };
                            Ok(note)
                        } else {
                            Err((
                                Some(code),
                                format!("{} exited with code {}. Review logs above.", pm_bin, code),
                            ))
                        }
                    }
                    Ok(code) => Err((
                        Some(code),
                        format!("{} exited with code {}. Review logs above.", pm_bin, code),
                    )),
                    Err(e) => Err((None, e)),
                }
            }
        };

        match outcome {
            Ok(msg) => {
                log(
                    "INFO",
                    &format!("[INSTALLER] BSD job {} ({}) succeeded: {}", bg_id, bg_eng, msg),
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
                    &format!("[INSTALLER] BSD job {} ({}) {}: {}", bg_id, bg_eng, st, msg),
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
        "message": format!("Started 1-Click BSD installation for '{}' in background.", display_label)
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
    j.push_line("[unimount-bsd] Cancellation requested — terminating installer process tree...".to_string());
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
    fn test_bsd_strip_ansi_and_split_stream_lines() {
        let mut buf = b"\x1b[32mFetching fusefs-ntfs...\x1b[0m\r60%\nDone\nrem".to_vec();
        let lines = split_stream_lines(&mut buf);
        assert_eq!(lines.len(), 3);
        assert_eq!(strip_ansi_escapes(&lines[0]), "Fetching fusefs-ntfs...");
        assert_eq!(lines[1], "60%");
        assert_eq!(lines[2], "Done");
        assert_eq!(buf, b"rem");
    }

    #[test]
    fn test_bsd_rejects_unknown_engine() {
        let res = start_install_engine_job("bad; rm -rf /", "Bad");
        assert_eq!(res["success"].as_bool(), Some(false));
    }

    #[test]
    fn test_bsd_resolve_all_flavors() {
        assert!(resolve_bsd_install_plan("apfs-fuse", BsdFlavor::FreeBsd).is_ok());
        assert!(resolve_bsd_install_plan("ntfs-3g", BsdFlavor::OpenBsd).is_ok());
        assert!(resolve_bsd_install_plan("bindfs", BsdFlavor::NetBsd).is_ok());
        assert!(resolve_bsd_install_plan("install_system", BsdFlavor::FreeBsd).is_ok());
    }
}
