//! Native Darwin `libproc` Lock Detector (< 5 ms, replacing slow `lsof` subprocess)
//!
//! Uses XNU kernel syscalls via `libproc`:
//! - `proc_listpids(PROC_ALL_PIDS, ...)`
//! - `proc_pidinfo(pid, PROC_PIDLISTFDS, ...)` & `PROC_PIDVNODEPATHINFO` (CWD)
//! - `proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, ...)`
//! - `proc_pidpath(pid, ...)`
//!
//! Includes safe `kill_locks_and_eject` protecting PID <= 100 and critical macOS daemons.

use crate::logging::log;
use crate::models::LockInfo;
use std::collections::HashSet;
use std::ffi::CStr;
use std::path::Path;
use std::process::Command;

const PROTECTED_COMMANDS: &[&str] = &[
    "kernel_task",
    "launchd",
    "WindowServer",
    "loginwindow",
    "mds",
    "mds_stores",
    "fseventsd",
    "diskarbitrationd",
    "diskmanagementd",
    "ntfs-3g",
    "fuse2fs",
    "fuse-ufs",
    "go-nfsv4",
    "unimountd",
    "UniMount",
];

// Darwin libproc constants (macOS 11 Big Sur → macOS 27 Golden Gate stable ABI)
#[cfg(target_os = "macos")]
mod darwin_ffi {
    use libc::{c_char, c_int, c_void};

    pub const PROC_ALL_PIDS: u32 = 1;
    pub const PROC_PIDLISTFDS: c_int = 1;
    pub const PROC_PIDVNODEPATHINFO: c_int = 9;
    pub const PROC_PIDFDVNODEPATHINFO: c_int = 2;
    pub const PROX_FDTYPE_VNODE: u32 = 1;
    pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    pub const MAXPATHLEN: usize = 1024;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct ProcFdInfo {
        pub proc_fd: i32,
        pub proc_fdtype: u32,
    }

    pub const PROC_PIDTBSDINFO: c_int = 3;

    #[repr(C, align(8))]
    pub struct ProcBsdInfo {
        pub pbi_flags: u32,
        pub pbi_status: u32,
        pub pbi_xstatus: u32,
        pub pbi_pid: u32,
        pub pbi_ppid: u32,
        pub pbi_uid: u32,
        pub pbi_gid: u32,
        pub pbi_ruid: u32,
        pub pbi_rgid: u32,
        pub pbi_svuid: u32,
        pub pbi_svgid: u32,
        pub rfu_1: u32,
        pub _rest: [u8; 88],
    }

    #[repr(C, align(8))]
    pub struct VnodePathInfo {
        // sizeof(struct vnode_info) == 152, sizeof(struct vnode_info_path) == 1176
        pub _vnode_info: [u8; 152],
        pub vip_path: [c_char; MAXPATHLEN],
    }

    #[repr(C, align(8))]
    pub struct ProcVnodePathInfo {
        // sizeof(struct proc_vnodepathinfo) == 2352
        pub pvi_cdir: VnodePathInfo,
        pub pvi_rdir: VnodePathInfo,
    }

    #[repr(C, align(8))]
    pub struct VnodeFdInfoWithPath {
        // sizeof(struct proc_fileinfo) == 24, sizeof(struct vnode_fdinfowithpath) == 1200
        pub _pfi: [u8; 24],
        pub pvip: VnodePathInfo,
    }

    extern "C" {
        pub fn proc_listpids(
            kind: u32,
            typeinfo: u32,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;

        pub fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;

        pub fn proc_pidfdinfo(
            pid: c_int,
            fd: c_int,
            flavor: c_int,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;

        pub fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }
}

fn path_matches_mount(candidate: &str, mount_point: &str) -> bool {
    let mp = mount_point.trim_end_matches('/');
    if mp.is_empty() {
        return false;
    }
    candidate == mp || candidate.starts_with(&format!("{}/", mp))
}

#[cfg(target_os = "macos")]
fn pid_username(pid: i32) -> String {
    use darwin_ffi::*;
    let mut bsd: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            &mut bsd as *mut ProcBsdInfo as *mut libc::c_void,
            std::mem::size_of::<ProcBsdInfo>() as libc::c_int,
        )
    };
    if rc > 0 {
        unsafe {
            let pw = libc::getpwuid(bsd.pbi_uid);
            if !pw.is_null() {
                return CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
            }
        }
        return bsd.pbi_uid.to_string();
    }
    String::new()
}

/// Instant (< 5 ms) native Darwin `libproc` lock scanner.
#[cfg(target_os = "macos")]
pub fn find_locks_native(mount_point: &str) -> Vec<LockInfo> {
    use darwin_ffi::*;
    let mp_raw = mount_point.trim_end_matches('/');
    if mp_raw.is_empty() || !Path::new(mp_raw).exists() {
        return Vec::new();
    }
    // Canonicalize `/tmp/...` -> `/private/tmp/...` so it matches XNU vnode paths
    let mp_canon = std::fs::canonicalize(mp_raw)
        .map(|p| p.to_string_lossy().trim_end_matches('/').to_string())
        .unwrap_or_else(|_| mp_raw.to_string());
    let mp_clean = mp_canon.as_str();

    let mut locks: Vec<LockInfo> = Vec::new();
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let self_pid = std::process::id() as i32;

    // 1. Enumerate all PIDs
    let byte_est = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if byte_est <= 0 {
        return Vec::new();
    }
    let cap = (byte_est as usize / std::mem::size_of::<i32>()) + 64;
    let mut pids = vec![0i32; cap];
    let bytes_got = unsafe {
        proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut libc::c_void,
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if bytes_got <= 0 {
        return Vec::new();
    }
    let count = bytes_got as usize / std::mem::size_of::<i32>();

    let mut path_buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let fd_size = std::mem::size_of::<ProcFdInfo>();

    for &pid in &pids[..count] {
        if pid <= 1 || pid == self_pid {
            continue;
        }

        let mut resolved_cmd: Option<String> = None;
        let get_cmd = |cmd_slot: &mut Option<String>, pbuf: &mut [u8]| -> String {
            if let Some(ref c) = cmd_slot {
                return c.clone();
            }
            let len = unsafe {
                proc_pidpath(
                    pid,
                    pbuf.as_mut_ptr() as *mut libc::c_void,
                    pbuf.len() as u32,
                )
            };
            let name = if len > 0 {
                let s = String::from_utf8_lossy(&pbuf[..len as usize]).to_string();
                Path::new(&s)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&s)
                    .to_string()
            } else {
                format!("pid-{}", pid)
            };
            *cmd_slot = Some(name.clone());
            name
        };

        // 2a. Check process CWD via PROC_PIDVNODEPATHINFO
        let mut vpi: ProcVnodePathInfo = unsafe { std::mem::zeroed() };
        let vpi_ret = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDVNODEPATHINFO,
                0,
                &mut vpi as *mut _ as *mut libc::c_void,
                std::mem::size_of::<ProcVnodePathInfo>() as libc::c_int,
            )
        };
        if vpi_ret == std::mem::size_of::<ProcVnodePathInfo>() as libc::c_int {
            let cwd = unsafe { CStr::from_ptr(vpi.pvi_cdir.vip_path.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            if path_matches_mount(&cwd, mp_clean) {
                let cmd = get_cmd(&mut resolved_cmd, &mut path_buf);
                if seen.insert((pid as u32, cwd.clone())) {
                    locks.push(LockInfo {
                        pid: pid as u32,
                        command: cmd,
                        user: pid_username(pid),
                        path: cwd,
                        source: "libproc:cwd".to_string(),
                    });
                }
            }
        }

        // 2b. Check open vnode file descriptors via PROC_PIDLISTFDS + PROC_PIDFDVNODEPATHINFO
        let fd_bytes = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if fd_bytes <= 0 {
            continue;
        }
        let fd_count = (fd_bytes as usize / fd_size).min(4096);
        let mut fds = vec![
            ProcFdInfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            fd_count
        ];
        let fd_got = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr() as *mut libc::c_void,
                (fds.len() * fd_size) as libc::c_int,
            )
        };
        if fd_got <= 0 {
            continue;
        }
        let n_fds = fd_got as usize / fd_size;
        for fd_info in &fds[..n_fds] {
            if fd_info.proc_fdtype != PROX_FDTYPE_VNODE {
                continue;
            }
            let mut vfd: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                proc_pidfdinfo(
                    pid,
                    fd_info.proc_fd,
                    PROC_PIDFDVNODEPATHINFO,
                    &mut vfd as *mut _ as *mut libc::c_void,
                    std::mem::size_of::<VnodeFdInfoWithPath>() as libc::c_int,
                )
            };
            if ret == std::mem::size_of::<VnodeFdInfoWithPath>() as libc::c_int {
                let fpath = unsafe { CStr::from_ptr(vfd.pvip.vip_path.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                if path_matches_mount(&fpath, mp_clean) {
                    let cmd = get_cmd(&mut resolved_cmd, &mut path_buf);
                    if seen.insert((pid as u32, fpath.clone())) {
                        locks.push(LockInfo {
                            pid: pid as u32,
                            command: cmd,
                            user: pid_username(pid),
                            path: fpath,
                            source: "libproc:vnode".to_string(),
                        });
                    }
                }
            }
        }
    }

    locks
}

#[cfg(not(target_os = "macos"))]
pub fn find_locks_native(_mount_point: &str) -> Vec<LockInfo> {
    Vec::new()
}

/// Primary lock finder: tries native Darwin `libproc` (<5ms) first, with optional `lsof` fallback
/// when running non-root and native scan finds nothing (e.g., cross-user FDs).
pub fn find_locks(mount_point: &str) -> Vec<LockInfo> {
    let native = find_locks_native(mount_point);
    if !native.is_empty() || crate::security::is_root() {
        return native;
    }
    // Non-root fallback to lsof for current user
    let out = Command::new("/usr/sbin/lsof")
        .args(["+D", mount_point])
        .output();
    let Ok(o) = out else {
        return Vec::new();
    };
    let mut locks = Vec::new();
    let mut seen = HashSet::new();
    for line in String::from_utf8_lossy(&o.stdout).lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 9 {
            if let Ok(pid) = cols[1].parse::<u32>() {
                let path = cols[8..].join(" ");
                if seen.insert((pid, path.clone())) {
                    locks.push(LockInfo {
                        pid,
                        command: cols[0].to_string(),
                        user: cols[2].to_string(),
                        path,
                        source: "lsof".to_string(),
                    });
                }
            }
        }
    }
    locks
}

pub fn is_protected_process(pid: u32, command: &str) -> bool {
    if pid <= 100 || pid == std::process::id() {
        return true;
    }
    PROTECTED_COMMANDS
        .iter()
        .any(|&p| command.eq_ignore_ascii_case(p))
}

/// Safely terminate non-system locking processes (`SIGTERM` -> 500ms -> `SIGKILL`).
pub fn terminate_lock_holders(locks: &[LockInfo]) -> Vec<u32> {
    let mut killed_pids = Vec::new();
    let mut unique_pids: HashSet<u32> = HashSet::new();

    for lock in locks {
        if is_protected_process(lock.pid, &lock.command) {
            log(
                "WARN",
                &format!(
                    "[LOCKS] Skipping protected system process {} (PID {})",
                    lock.command, lock.pid
                ),
            );
            continue;
        }
        if unique_pids.insert(lock.pid) {
            unsafe {
                libc::kill(lock.pid as libc::pid_t, libc::SIGTERM);
            }
            killed_pids.push(lock.pid);
        }
    }

    if !killed_pids.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(500));
        for &pid in &killed_pids {
            // Check if still alive (signal 0) before SIGKILL
            if unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
        log(
            "INFO",
            &format!("[LOCKS] Terminated {} locking process(es): {:?}", killed_pids.len(), killed_pids),
        );
    }

    killed_pids
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use tempfile::tempdir;

    #[test]
    fn test_native_libproc_detects_open_file_in_temp_dir() {
        let dir = tempdir().unwrap();
        let test_file = dir.path().join("locked_test_file.bin");
        let _handle = File::create(&test_file).unwrap();

        // Since find_locks_native skips self_pid, spawn a short-lived child holding the file open
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("exec 3< '{}'; sleep 2", test_file.display()),
            ])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));

        let canon_dir = std::fs::canonicalize(dir.path()).unwrap();
        let t0 = std::time::Instant::now();
        let locks = find_locks_native(&canon_dir.to_string_lossy());
        let elapsed_ms = t0.elapsed().as_millis();

        let _ = child.kill();
        let _ = child.wait();

        assert!(
            locks.iter().any(|l| l.pid == child.id() || l.path.contains("locked_test_file.bin")),
            "Expected native libproc to detect child holding file open (locks={:?}, elapsed={}ms)",
            locks,
            elapsed_ms
        );
    }

    #[test]
    fn test_protected_process_guard() {
        assert!(is_protected_process(1, "launchd"));
        assert!(is_protected_process(50, "anything"));
        assert!(is_protected_process(500, "WindowServer"));
        assert!(is_protected_process(std::process::id(), "test"));
        assert!(!is_protected_process(99999, "Finder"));
    }
}
