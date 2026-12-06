//! Native Linux Open-File Lock Scanner (`/proc/<pid>/fd` + `lsof`/`fuser`)
//! and Safe `kill-eject` Implementation

use crate::engines::find_binary;
use crate::logging::log;
use crate::models::LockInfo;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

const PROTECTED_PROCESSES: &[&str] = &[
    "systemd",
    "init",
    "dbus-daemon",
    "dbus-broker",
    "systemd-udevd",
    "systemd-journal",
    "systemd-journald",
    "systemd-logind",
    "udevd",
    "elogind",
    "polkitd",
    "xorg",
    "xwayland",
    "gnome-shell",
    "kwin_wayland",
    "kwin_x11",
    "sway",
    "hyprland",
    "weston",
    "sshd",
    "unimountd",
    "unimount",
    "unimount-gui",
];

fn lookup_uid_to_username() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(uid) = parts[2].parse::<u32>() {
                    map.insert(uid, parts[0].to_string());
                }
            }
        }
    }
    map
}

fn read_proc_comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{}/comm", pid))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("pid-{}", pid))
}

fn read_proc_uid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

/// Extract process start time (field 22 of `/proc/<pid>/stat`) to prevent PID-reuse kill races.
fn read_proc_starttime(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // Field 3 is index 0 after `)`, so field 22 (starttime) is index 19
    fields.get(19)?.parse::<u64>().ok()
}

fn is_under_mount(target: &Path, mount_point: &str) -> bool {
    let mp = mount_point.trim_end_matches('/');
    if mp.is_empty() {
        return false;
    }
    let s = target.to_string_lossy();
    s == mp || s.starts_with(&format!("{}/", mp))
}

/// Scan processes holding open files or working directories inside `mount_point`.
/// Uses direct `/proc/<pid>/{fd,cwd}` inspection first, supplemented by `lsof` if installed.
pub fn find_mount_locks(mount_point: &str) -> Vec<LockInfo> {
    let mp = mount_point.trim();
    if mp.is_empty() || mp == "/" {
        return Vec::new();
    }

    let self_pid = std::process::id();
    let uid_map = lookup_uid_to_username();
    let mut locks: Vec<LockInfo> = Vec::new();
    let mut seen: HashSet<(u32, String)> = HashSet::new();

    if let Ok(proc_entries) = fs::read_dir("/proc") {
        for entry in proc_entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid == self_pid || pid <= 1 {
                continue;
            }

            let mut matched_path: Option<String> = None;

            if let Ok(cwd) = fs::read_link(format!("/proc/{}/cwd", pid)) {
                if is_under_mount(&cwd, mp) {
                    matched_path = Some(cwd.to_string_lossy().to_string());
                }
            }

            if matched_path.is_none() {
                if let Ok(exe) = fs::read_link(format!("/proc/{}/exe", pid)) {
                    if is_under_mount(&exe, mp) {
                        matched_path = Some(exe.to_string_lossy().to_string());
                    }
                }
            }

            if matched_path.is_none() {
                if let Ok(fds) = fs::read_dir(format!("/proc/{}/fd", pid)) {
                    for fd_entry in fds.flatten() {
                        if let Ok(target) = fs::read_link(fd_entry.path()) {
                            if is_under_mount(&target, mp) {
                                matched_path = Some(target.to_string_lossy().to_string());
                                break;
                            }
                        }
                    }
                }
            }

            if matched_path.is_none() {
                if let Ok(maps) = fs::read_to_string(format!("/proc/{}/maps", pid)) {
                    for line in maps.lines() {
                        if let Some(path_part) = line.split_whitespace().nth(5) {
                            if path_part.starts_with('/') && is_under_mount(Path::new(path_part), mp) {
                                matched_path = Some(path_part.to_string());
                                break;
                            }
                        }
                    }
                }
            }

            if let Some(p) = matched_path {
                if seen.insert((pid, p.clone())) {
                    let comm = read_proc_comm(pid);
                    let user = read_proc_uid(pid)
                        .and_then(|u| uid_map.get(&u).cloned())
                        .unwrap_or_else(|| "unknown".to_string());
                    locks.push(LockInfo {
                        pid,
                        command: comm,
                        user,
                        path: p,
                    });
                }
            }
        }
    }

    // Always supplement with `lsof -b -F pcLn +c 0 +f -- <mp>` when installed
    // (-b avoids blocking on stale NFS/FUSE, L yields username, +c 0 yields untruncated command name)
    if let Some(lsof_bin) = find_binary("lsof") {
        if let Ok(out) = Command::new(lsof_bin)
            .args(["-b", "-F", "pcLn", "+c", "0", "+f", "--", mp])
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut cur_pid: u32 = 0;
            let mut cur_cmd = String::new();
            let mut cur_user = String::new();
            for line in stdout.lines() {
                if let Some(v) = line.strip_prefix('p') {
                    cur_pid = v.parse().unwrap_or(0);
                } else if let Some(v) = line.strip_prefix('c') {
                    cur_cmd = v.to_string();
                } else if let Some(v) = line.strip_prefix('L') {
                    cur_user = v.to_string();
                } else if let Some(v) = line.strip_prefix('n') {
                    if cur_pid > 1 && cur_pid != self_pid && seen.insert((cur_pid, v.to_string())) {
                        locks.push(LockInfo {
                            pid: cur_pid,
                            command: cur_cmd.clone(),
                            user: cur_user.clone(),
                            path: v.to_string(),
                        });
                    }
                }
            }
        }
    }

    locks
}

pub fn is_protected_pid(pid: u32, comm: &str) -> bool {
    if pid <= 100 || pid == std::process::id() {
        return true;
    }
    let low = comm.trim().to_lowercase();
    PROTECTED_PROCESSES.iter().any(|&p| low == p)
}

/// Safely terminate non-system processes locking `mount_point`:
/// SIGTERM -> wait 500ms -> verify starttime -> SIGKILL.
pub fn terminate_locking_processes(mount_point: &str) -> (Vec<u32>, Vec<u32>) {
    let locks = find_mount_locks(mount_point);
    let mut targets: Vec<(u32, Option<u64>, String)> = Vec::new();
    let mut skipped: Vec<u32> = Vec::new();
    let mut seen_pids: HashSet<u32> = HashSet::new();

    for lock in locks {
        if !seen_pids.insert(lock.pid) {
            continue;
        }
        if is_protected_pid(lock.pid, &lock.command) {
            log(
                "WARN",
                &format!(
                    "[KILL-EJECT] Skipped protected system process {} (PID {})",
                    lock.command, lock.pid
                ),
            );
            skipped.push(lock.pid);
            continue;
        }
        let st = read_proc_starttime(lock.pid);
        targets.push((lock.pid, st, lock.command));
    }

    let mut killed = Vec::new();
    for (pid, _, comm) in &targets {
        log(
            "INFO",
            &format!("[KILL-EJECT] Sending SIGTERM to {} (PID {})", comm, pid),
        );
        unsafe {
            libc::kill(*pid as i32, libc::SIGTERM);
        }
    }

    if !targets.is_empty() {
        thread::sleep(Duration::from_millis(500));
    }

    for (pid, orig_start, comm) in targets {
        let alive = unsafe { libc::kill(pid as i32, 0) == 0 };
        if alive {
            // Verify starttime to ensure PID was not recycled by another process
            let same_proc = match (orig_start, read_proc_starttime(pid)) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if same_proc {
                log(
                    "WARN",
                    &format!("[KILL-EJECT] Process {} (PID {}) survived SIGTERM, sending SIGKILL", comm, pid),
                );
                unsafe {
                    libc::kill(pid as i32, libc::SIGKILL);
                }
            }
        }
        killed.push(pid);
    }

    (killed, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_pid_rules() {
        assert!(is_protected_pid(1, "systemd"));
        assert!(is_protected_pid(50, "kworker"));
        assert!(is_protected_pid(std::process::id(), "test"));
        assert!(is_protected_pid(2500, "dbus-daemon"));
        assert!(is_protected_pid(3200, "unimountd"));
        assert!(!is_protected_pid(12345, "bash"));
        assert!(!is_protected_pid(22345, "vlc"));
    }

    #[test]
    fn test_is_under_mount() {
        assert!(is_under_mount(Path::new("/mnt/unimount/WIN11/file.txt"), "/mnt/unimount/WIN11"));
        assert!(is_under_mount(Path::new("/mnt/unimount/WIN11"), "/mnt/unimount/WIN11"));
        assert!(!is_under_mount(Path::new("/mnt/unimount/WIN11_other"), "/mnt/unimount/WIN11"));
    }
}
