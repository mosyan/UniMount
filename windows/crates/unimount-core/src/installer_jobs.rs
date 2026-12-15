//! Async Background 1-Click Engine & Driver Installer with Live Stdout/Stderr Streaming
//! & Process-Tree Cancellation for Windows Native Edition (Strict Non-WSL).
//!
//! Solves synchronous HTTP blocking & silent PowerShell/WinGet/MSI installs on Windows:
//! - Returns immediately (< 5 ms) with a `job_id` so the UI opens a live streaming console modal.
//! - Serializes Windows driver/MSI/WinGet installations (`INSTALL_PM_MUTEX`) so concurrent clicks
//!   never collide on `msiexec` (`ERROR_INSTALL_ALREADY_RUNNING` / 1618).
//! - Streams merged `stdout` & `stderr` line-by-line (splitting `\n` AND `\r`) into a bounded
//!   2,500-line ring buffer per job.
//! - Works seamlessly in BOTH `UniMountService` (`LocalSystem` Session 0, zero interactive winget
//!   dependency via direct MS-signed GitHub Release MSI fallbacks) AND interactive Admin/non-Admin
//!   desktop sessions (live tailing an elevated UAC transcript log file when not already elevated).
//! - Cleanly terminates the entire installer process tree on Cancel via `taskkill /PID <pid> /T /F`.

use crate::engines::{
    invalidate_engine_caches, is_elevated, project_root, running_in_session_zero,
};
use crate::logging::log;
use crate::security::hidden_command;
use crate::win32_disk::invalidate_status_cache;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;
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
            if ch != '\u{FEFF}' && (ch >= ' ' || ch == '\t') {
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

fn set_job_status(job_id: &str, status: &str, pid: Option<u32>) {
    if let Ok(mut jobs) = INSTALL_JOBS.lock() {
        if let Some(j) = jobs.iter_mut().find(|j| j.id == job_id) {
            j.status = status.to_string();
            if pid.is_some() {
                j.pid = pid;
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
            j.finished_at = Some(Utc::now().to_rfc3339());
            j.finished_elapsed_secs = Some(j.started_instant.elapsed().as_secs());
            if !final_msg.is_empty() {
                j.push_line(final_msg.to_string());
            }
        }
    }
}

fn kill_windows_process_tree(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = hidden_command("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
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

fn run_streaming_ps_direct(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    ps_args: &[String],
) -> Result<i32, String> {
    if cancel_flag.load(Ordering::Relaxed) {
        return Err("Cancelled by user.".to_string());
    }

    let mut cmd = hidden_command("powershell.exe");
    cmd.args(ps_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning powershell.exe: {}", e))?;
    let pid = child.id();
    set_job_status(job_id, "running", Some(pid));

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
            kill_windows_process_tree(pid);
            let _ = child.kill();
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

#[cfg(windows)]
fn run_elevated_script_with_live_log(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    script_body: &str,
) -> Result<i32, String> {
    use std::ffi::OsStr;
    use std::fs;
    use std::io::{Seek, SeekFrom};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessId, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;

    let temp_dir = std::env::temp_dir();
    let script_file = temp_dir.join(format!("unimount_{}.ps1", job_id));
    let log_file = temp_dir.join(format!("unimount_{}.log", job_id));
    let wrapper_file = temp_dir.join(format!("unimount_{}_wrap.ps1", job_id));

    fs::write(&script_file, script_body)
        .map_err(|e| format!("Failed writing temp script: {}", e))?;
    let _ = fs::write(&log_file, "");

    let wrapper = format!(
        "$ErrorActionPreference = 'Continue'\r\n\
         $OutputEncoding = [System.Text.Encoding]::UTF8\r\n\
         [Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n\
         & '{}' *>&1 | ForEach-Object {{ ($_ | Out-String -Width 4096).TrimEnd() }} | Out-File -FilePath '{}' -Encoding utf8 -Append\r\n\
         if ($null -eq $LASTEXITCODE) {{ exit 0 }} else {{ exit $LASTEXITCODE }}\r\n",
        script_file.display().to_string().replace('\'', "''"),
        log_file.display().to_string().replace('\'', "''"),
    );
    fs::write(&wrapper_file, wrapper)
        .map_err(|e| format!("Failed writing UAC wrapper: {}", e))?;

    let args = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\"",
        wrapper_file.display()
    );

    let to_wide = |s: &str| -> Vec<u16> {
        let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    };
    let verb = to_wide("runas");
    let file = to_wide("powershell.exe");
    let params = to_wide(&args);
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = 0; // SW_HIDE — output streams cleanly into the UniMount Console Modal

    let started = unsafe { ShellExecuteExW(&mut sei) != 0 };
    if !started {
        let _ = fs::remove_file(&script_file);
        let _ = fs::remove_file(&wrapper_file);
        let _ = fs::remove_file(&log_file);
        return Err("UAC Administrator prompt was cancelled or denied.".to_string());
    }

    let pid = if !sei.hProcess.is_null() {
        unsafe { GetProcessId(sei.hProcess) }
    } else {
        0
    };
    set_job_status(job_id, "running", if pid > 0 { Some(pid) } else { None });

    let mut read_pos: u64 = 0;
    let mut partial = Vec::new();
    let drain_log = |read_pos: &mut u64, partial: &mut Vec<u8>| {
        if let Ok(mut f) = fs::File::open(&log_file) {
            if f.seek(SeekFrom::Start(*read_pos)).is_ok() {
                let mut chunk = Vec::new();
                if let Ok(n) = f.read_to_end(&mut chunk) {
                    if n > 0 {
                        *read_pos += n as u64;
                        partial.extend_from_slice(&chunk);
                        for line in split_stream_lines(partial) {
                            append_job_line(job_id, line);
                        }
                    }
                }
            }
        }
    };

    let mut exit_code: i32 = 0;
    if !sei.hProcess.is_null() {
        loop {
            drain_log(&mut read_pos, &mut partial);
            if cancel_flag.load(Ordering::Relaxed) {
                if pid > 0 {
                    kill_windows_process_tree(pid);
                }
                unsafe {
                    CloseHandle(sei.hProcess);
                }
                let _ = fs::remove_file(&script_file);
                let _ = fs::remove_file(&wrapper_file);
                let _ = fs::remove_file(&log_file);
                return Err("Cancelled by user.".to_string());
            }
            let wait_rc = unsafe { WaitForSingleObject(sei.hProcess, 200) };
            if wait_rc == WAIT_OBJECT_0 {
                let mut code: u32 = 1;
                unsafe {
                    let _ = GetExitCodeProcess(sei.hProcess, &mut code);
                    CloseHandle(sei.hProcess);
                }
                exit_code = code as i32;
                break;
            }
        }
    }
    drain_log(&mut read_pos, &mut partial);
    if !partial.is_empty() {
        append_job_line(job_id, String::from_utf8_lossy(&partial).to_string());
    }
    let _ = fs::remove_file(&script_file);
    let _ = fs::remove_file(&wrapper_file);
    let _ = fs::remove_file(&log_file);
    Ok(exit_code)
}

#[cfg(not(windows))]
fn run_elevated_script_with_live_log(
    _job_id: &str,
    _cancel_flag: &Arc<AtomicBool>,
    _script_body: &str,
) -> Result<i32, String> {
    Err("Windows elevated installer is only supported on Windows hosts.".to_string())
}

const PS_COMMON_HELPERS: &str = r#"
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
$CurrentUserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$RunningAsSystem = ($CurrentUserSid -eq 'S-1-5-18')
$winget = if (-not $RunningAsSystem) { Get-Command winget -ErrorAction SilentlyContinue } else { $null }

function Install-MsiFromUrl([string]$Url, [string]$Name, [string]$ExtraArgs = '/qn /norestart') {
    $tmp = Join-Path $env:TEMP ("unimount-drv-" + [Guid]::NewGuid().ToString('N').Substring(0,8) + ".msi")
    try {
        Write-Host "[download] Fetching $Name from $Url..."
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -ErrorAction Stop
        Write-Host "[msiexec] Installing $Name silently..."
        $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/i `"$tmp`" $ExtraArgs" -Wait -PassThru -NoNewWindow
        Write-Host "[msiexec] Exit code: $($p.ExitCode)"
        return ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010)
    } catch {
        Write-Host "[ERROR] Failed downloading/installing $Name : $_"
        return $false
    } finally {
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
    }
}

function Install-GitHubMsi([string]$Repo, [string]$Pattern, [string]$Label) {
    Write-Host "[github] Querying latest release for $Repo ($Label)..."
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'UniMount-Installer' } -TimeoutSec 25
    $asset = $rel.assets | Where-Object { $_.name -like $Pattern } | Select-Object -First 1
    if (-not $asset -or -not $asset.browser_download_url) {
        Write-Host "[ERROR] Could not locate matching asset '$Pattern' in $Repo latest release."
        return $false
    }
    return (Install-MsiFromUrl -Url $asset.browser_download_url -Name $asset.name)
}

function Install-WinGetPkg([string]$Id, [string]$Label) {
    if (-not $winget) { return $false }
    Write-Host "[winget] Installing $Label ($Id)..."
    & $winget install --id $Id --exact --silent --accept-package-agreements --accept-source-agreements
    return ($LASTEXITCODE -eq 0)
}
"#;

enum WinInstallPlan {
    DriverScript {
        script_path: PathBuf,
        include_optional: bool,
        display_cmd: String,
    },
    InlinePowerShell {
        script_body: String,
        display_cmd: String,
        success_msg: String,
    },
}

fn resolve_windows_install_plan(
    engine: &str,
    include_optional: bool,
) -> Result<WinInstallPlan, Value> {
    let eng = engine.trim().to_ascii_lowercase();
    match eng.as_str() {
        "install_system" | "install_drivers" | "optional_all" => {
            let opt = include_optional || eng == "optional_all";
            let candidates = [
                project_root().join("scripts").join("install-drivers.ps1"),
                project_root()
                    .join("windows")
                    .join("installer")
                    .join("scripts")
                    .join("install-drivers.ps1"),
            ];
            if let Some(script_path) = candidates.into_iter().find(|p| p.is_file()) {
                let display_cmd = format!(
                    "powershell.exe -File \"{}\"{}",
                    script_path.display(),
                    if opt { " -IncludeOptionalTools" } else { "" }
                );
                return Ok(WinInstallPlan::DriverScript {
                    script_path,
                    include_optional: opt,
                    display_cmd,
                });
            }
            // Fallback inline WinFsp + optional installer when script is not bundled beside binary
            let body = format!(
                "{}\r\n\
                 Write-Host '[1/2] Installing WinFsp (MS-Signed Non-WSL)...'\r\n\
                 $ok = (Install-WinGetPkg 'WinFsp.WinFsp' 'WinFsp') -or (Install-GitHubMsi 'winfsp/winfsp' 'winfsp-*.msi' 'WinFsp')\r\n\
                 {}\r\n\
                 if (-not $ok) {{ Write-Host '[ERROR] WinFsp installation failed.'; exit 1 }}\r\n\
                 Write-Host '[OK] WinFsp & Drivers setup completed!'\r\n\
                 exit 0\r\n",
                PS_COMMON_HELPERS,
                if opt {
                    "Write-Host '[2/2] Installing optional QEMU WHPX, 7-Zip, VeraCrypt & enabling WHPX...'\r\n\
                     $null = Install-WinGetPkg 'SoftwareFreedomConservancy.QEMU' 'QEMU'\r\n\
                     $null = Install-WinGetPkg '7zip.7zip' '7-Zip'\r\n\
                     $null = Install-WinGetPkg 'IDRIX.VeraCrypt' 'VeraCrypt'\r\n\
                     Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart -ErrorAction SilentlyContinue | Out-Null"
                } else {
                    "Write-Host '[2/2] Core WinFsp driver setup complete.'"
                }
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "powershell.exe (WinFsp & Non-WSL Driver Setup)".to_string(),
                success_msg: "SUKSES: WinFsp & Non-WSL Drivers installed!".to_string(),
            })
        }
        "winfsp" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing WinFsp (MS-Signed Non-WSL User-Mode FS Framework) ==='\r\n\
                 $ok = (Install-WinGetPkg 'WinFsp.WinFsp' 'WinFsp') -or (Install-GitHubMsi 'winfsp/winfsp' 'winfsp-*.msi' 'WinFsp')\r\n\
                 if ($ok) {{ Write-Host '[OK] WinFsp installed successfully!'; exit 0 }} else {{ exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "winget/msiexec install WinFsp.WinFsp".to_string(),
                success_msg: "SUKSES: WinFsp installed!".to_string(),
            })
        }
        "sshfs" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing SSHFS-Win (Win10/Win11 WHPX Drive Transport) ==='\r\n\
                 $ok = (Install-WinGetPkg 'SSHFS-Win.SSHFS-Win' 'SSHFS-Win') -or (Install-GitHubMsi 'winfsp/sshfs-win' 'sshfs-win-*-x64.msi' 'SSHFS-Win')\r\n\
                 if ($ok) {{ Write-Host '[OK] SSHFS-Win installed successfully!'; exit 0 }} else {{ exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "winget/msiexec install SSHFS-Win".to_string(),
                success_msg: "SUKSES: SSHFS-Win installed!".to_string(),
            })
        }
        "ext4" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing Non-WSL EXT2/3/4 Stack (WinFsp + QEMU WHPX + Ext2Fsd fallback) ==='\r\n\
                 $wf = (Test-Path 'C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll') -or (Test-Path 'C:\\Program Files\\WinFsp\\bin\\winfsp-x64.dll')\r\n\
                 if (-not $wf) {{\r\n\
                     $null = (Install-WinGetPkg 'WinFsp.WinFsp' 'WinFsp') -or (Install-GitHubMsi 'winfsp/winfsp' 'winfsp-*.msi' 'WinFsp')\r\n\
                 }}\r\n\
                 $q = Install-WinGetPkg 'SoftwareFreedomConservancy.QEMU' 'QEMU WHPX'\r\n\
                 Write-Host '[whpx] Enabling Windows Hypervisor Platform (WHPX)...'\r\n\
                 Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart -ErrorAction SilentlyContinue | Out-Null\r\n\
                 if ($wf -or $q -or (Test-Path 'C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll')) {{ Write-Host '[OK] EXT4 Non-WSL stack ready!'; exit 0 }} else {{ exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "Install WinFsp + QEMU WHPX EXT2/3/4 Engine".to_string(),
                success_msg: "SUKSES: Non-WSL EXT4 Engine stack installed!".to_string(),
            })
        }
        "btrfs" | "winbtrfs" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing WinBtrfs Signed Kernel Driver ==='\r\n\
                 if (Install-WinGetPkg 'maharmstone.winbtrfs' 'WinBtrfs') {{ Write-Host '[OK] WinBtrfs installed via WinGet!'; exit 0 }}\r\n\
                 Write-Host '[github] Fetching latest maharmstone/btrfs release...'\r\n\
                 $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/maharmstone/btrfs/releases/latest' -Headers @{{ 'User-Agent' = 'UniMount-Installer' }} -TimeoutSec 25\r\n\
                 $zipAsset = $rel.assets | Where-Object {{ $_.name -like 'btrfs-*.zip' }} | Select-Object -First 1\r\n\
                 if (-not $zipAsset) {{ Write-Host '[ERROR] WinBtrfs zip asset not found.'; exit 1 }}\r\n\
                 $tmpZip = Join-Path $env:TEMP 'unimount-winbtrfs.zip'\r\n\
                 $tmpDir = Join-Path $env:TEMP 'unimount-winbtrfs'\r\n\
                 Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue\r\n\
                 Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $tmpZip -UseBasicParsing -ErrorAction Stop\r\n\
                 Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force\r\n\
                 $inf = Get-ChildItem -Path $tmpDir -Recurse -Filter 'btrfs.inf' | Select-Object -First 1\r\n\
                 if (-not $inf) {{ Write-Host '[ERROR] btrfs.inf not found in archive.'; exit 1 }}\r\n\
                 Write-Host \"[pnputil] Installing signed driver $($inf.FullName)...\"\r\n\
                 & pnputil.exe /add-driver $inf.FullName /install\r\n\
                 $rc = $LASTEXITCODE\r\n\
                 Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue\r\n\
                 Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue\r\n\
                 if ($rc -eq 0 -or $rc -eq 3010) {{ Write-Host '[OK] WinBtrfs driver installed!'; exit 0 }} else {{ Write-Host \"[ERROR] pnputil exited with code $rc\"; exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "Install WinBtrfs signed kernel driver (pnputil)".to_string(),
                success_msg: "SUKSES: WinBtrfs driver installed!".to_string(),
            })
        }
        "zfs" | "openzfs" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing OpenZFS on Windows ==='\r\n\
                 $ok = (Install-GitHubMsi 'openzfsonwindows/openzfs' 'OpenZFSOnWindows-*.msi' 'OpenZFS on Windows') -or (Install-WinGetPkg 'OpenZFS.OpenZFS' 'OpenZFS')\r\n\
                 if ($ok) {{ Write-Host '[OK] OpenZFS on Windows installed!'; exit 0 }} else {{ exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "Install OpenZFS on Windows MSI".to_string(),
                success_msg: "SUKSES: OpenZFS on Windows installed!".to_string(),
            })
        }
        "qemu" | "crypto" | "whpx" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing QEMU WHPX, VeraCrypt & 7-Zip ==='\r\n\
                 $ok1 = Install-WinGetPkg 'SoftwareFreedomConservancy.QEMU' 'QEMU'\r\n\
                 $ok2 = Install-WinGetPkg 'IDRIX.VeraCrypt' 'VeraCrypt'\r\n\
                 $ok3 = Install-WinGetPkg '7zip.7zip' '7-Zip'\r\n\
                 Write-Host '[whpx] Enabling Windows Hypervisor Platform (HypervisorPlatform)...'\r\n\
                 Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart -ErrorAction SilentlyContinue | Out-Null\r\n\
                 if ($ok1 -or $ok2 -or $ok3) {{ Write-Host '[OK] Optional WHPX & Crypto tools installed!'; exit 0 }} else {{ Write-Host '[WARN] winget unavailable in Session 0; run from Admin terminal: winget install SoftwareFreedomConservancy.QEMU IDRIX.VeraCrypt 7zip.7zip'; exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "winget install QEMU + VeraCrypt + 7-Zip + Enable WHPX".to_string(),
                success_msg: "SUKSES: QEMU WHPX & Crypto engines installed!".to_string(),
            })
        }
        "veracrypt" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing VeraCrypt ==='\r\n\
                 if (Install-WinGetPkg 'IDRIX.VeraCrypt' 'VeraCrypt') {{ Write-Host '[OK] VeraCrypt installed!'; exit 0 }} else {{ exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "winget install IDRIX.VeraCrypt".to_string(),
                success_msg: "SUKSES: VeraCrypt installed!".to_string(),
            })
        }
        "7zip" | "images" => {
            let body = format!(
                "{}\r\n\
                 Write-Host '=== Installing 7-Zip (Archive & Disk Image Engine) ==='\r\n\
                 if (Install-WinGetPkg '7zip.7zip' '7-Zip') {{ Write-Host '[OK] 7-Zip installed!'; exit 0 }} else {{ exit 1 }}\r\n",
                PS_COMMON_HELPERS
            );
            Ok(WinInstallPlan::InlinePowerShell {
                script_body: body,
                display_cmd: "winget install 7zip.7zip".to_string(),
                success_msg: "SUKSES: 7-Zip installed!".to_string(),
            })
        }
        _ => Err(json!({
            "success": false,
            "message": format!("Unsupported or disallowed Windows engine identifier '{}'.", engine)
        })),
    }
}

/// Start an asynchronous background 1-Click Windows engine/driver installation job and return immediately with `job_id`.
pub fn start_install_engine_job(engine: &str, label: &str, include_optional: bool) -> Value {
    let eng = engine.trim().to_ascii_lowercase();
    if eng.is_empty() {
        return json!({ "success": false, "message": "Missing engine identifier." });
    }
    let display_label = if label.trim().is_empty() {
        eng.clone()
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

    let plan = match resolve_windows_install_plan(&eng, include_optional) {
        Ok(p) => p,
        Err(err_val) => return err_val,
    };

    let cmd_preview = match &plan {
        WinInstallPlan::DriverScript { display_cmd, .. } => display_cmd.clone(),
        WinInstallPlan::InlinePowerShell { display_cmd, .. } => display_cmd.clone(),
    };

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
        "[unimount-win] Queued 1-Click install for '{}' ({})",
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
            "[INSTALLER] Started Windows background job {} for '{}' ({})",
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
                    "[queue] Another Windows installer is running — waiting safely for MSI/WinGet lock...".to_string(),
                );
                INSTALL_PM_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
            }
        };

        if cancel_flag.load(Ordering::Relaxed) {
            finish_job(
                &bg_id,
                "cancelled",
                None,
                "[unimount-win] Cancelled before execution.",
            );
            return;
        }

        let need_uac = !is_elevated() && !running_in_session_zero() && cfg!(windows);
        let outcome: Result<String, (Option<i32>, String)> = match plan {
            WinInstallPlan::DriverScript {
                script_path,
                include_optional,
                ..
            } => {
                if need_uac {
                    append_job_line(
                        &bg_id,
                        "[uac] Opening Windows Administrator (UAC) prompt — streaming installer output..."
                            .to_string(),
                    );
                    let wrapper = format!(
                        "& '{}' {}\r\nexit $LASTEXITCODE\r\n",
                        script_path.display().to_string().replace('\'', "''"),
                        if include_optional { "-IncludeOptionalTools" } else { "" }
                    );
                    match run_elevated_script_with_live_log(&bg_id, &cancel_flag, &wrapper) {
                        Ok(0) => Ok(format!(
                            "SUKSES: {} completed successfully!",
                            bg_label
                        )),
                        Ok(code) => Err((
                            Some(code),
                            format!("Windows installer exited with code {}. Review logs above.", code),
                        )),
                        Err(e) => Err((None, e)),
                    }
                } else {
                    append_job_line(
                        &bg_id,
                        format!("[exec] Running {}", script_path.display()),
                    );
                    let mut args = vec![
                        "-NoProfile".to_string(),
                        "-ExecutionPolicy".to_string(),
                        "Bypass".to_string(),
                        "-File".to_string(),
                        script_path.to_string_lossy().to_string(),
                    ];
                    if include_optional {
                        args.push("-IncludeOptionalTools".to_string());
                    }
                    match run_streaming_ps_direct(&bg_id, &cancel_flag, &args) {
                        Ok(0) => Ok(format!(
                            "SUKSES: {} completed successfully!",
                            bg_label
                        )),
                        Ok(code) => Err((
                            Some(code),
                            format!("PowerShell installer exited with code {}. Review logs above.", code),
                        )),
                        Err(e) => Err((None, e)),
                    }
                }
            }
            WinInstallPlan::InlinePowerShell {
                script_body,
                success_msg,
                ..
            } => {
                if need_uac {
                    append_job_line(
                        &bg_id,
                        "[uac] Opening Windows Administrator (UAC) prompt — streaming installer output..."
                            .to_string(),
                    );
                    match run_elevated_script_with_live_log(&bg_id, &cancel_flag, &script_body) {
                        Ok(0) => Ok(success_msg),
                        Ok(code) => Err((
                            Some(code),
                            format!("Installer exited with code {}. Review logs above.", code),
                        )),
                        Err(e) => Err((None, e)),
                    }
                } else {
                    let temp_ps = std::env::temp_dir().join(format!("unimount_{}.ps1", bg_id));
                    if let Err(e) = std::fs::write(&temp_ps, &script_body) {
                        Err((None, format!("Failed writing temp PowerShell script: {}", e)))
                    } else {
                        append_job_line(
                            &bg_id,
                            format!("[exec] Running Windows PowerShell engine installer for '{}'...", bg_label),
                        );
                        let args = vec![
                            "-NoProfile".to_string(),
                            "-ExecutionPolicy".to_string(),
                            "Bypass".to_string(),
                            "-File".to_string(),
                            temp_ps.to_string_lossy().to_string(),
                        ];
                        let res = run_streaming_ps_direct(&bg_id, &cancel_flag, &args);
                        let _ = std::fs::remove_file(&temp_ps);
                        match res {
                            Ok(0) => Ok(success_msg),
                            Ok(code) => Err((
                                Some(code),
                                format!("Installer exited with code {}. Review logs above.", code),
                            )),
                            Err(e) => Err((None, e)),
                        }
                    }
                }
            }
        };

        invalidate_engine_caches();
        invalidate_status_cache();

        match outcome {
            Ok(msg) => {
                log(
                    "INFO",
                    &format!("[INSTALLER] Windows job {} ({}) succeeded: {}", bg_id, bg_eng, msg),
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
                    &format!("[INSTALLER] Windows job {} ({}) {}: {}", bg_id, bg_eng, st, msg),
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
        "message": format!("Started 1-Click Windows installation for '{}' in background.", display_label)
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
    j.push_line("[unimount-win] Cancellation requested — terminating installer process tree...".to_string());
    if let Some(pid) = j.pid {
        kill_windows_process_tree(pid);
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
    fn test_windows_strip_ansi_and_split_stream_lines() {
        let mut buf = b"\x1b[36mDownloading WinFsp...\x1b[0m\r80%\r\nInstalled OK\npart".to_vec();
        let lines = split_stream_lines(&mut buf);
        assert_eq!(lines.len(), 3);
        assert_eq!(strip_ansi_escapes(&lines[0]), "Downloading WinFsp...");
        assert_eq!(lines[1], "80%");
        assert_eq!(lines[2], "Installed OK");
        assert_eq!(buf, b"part");
    }

    #[test]
    fn test_windows_rejects_unknown_engine() {
        let res = start_install_engine_job("bad; calc.exe", "Bad", false);
        assert_eq!(res["success"].as_bool(), Some(false));
    }

    #[test]
    fn test_windows_resolve_known_engines() {
        for eng in ["winfsp", "sshfs", "ext4", "btrfs", "zfs", "qemu", "veracrypt", "7zip", "install_system"] {
            assert!(
                resolve_windows_install_plan(eng, false).is_ok(),
                "Engine '{}' should resolve cleanly",
                eng
            );
        }
    }
}
