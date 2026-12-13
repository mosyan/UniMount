//! Zero-`lsof` Lock Inspector for BSD Family (`fstat -f <mount_point>`)
//!
//! Uses `/usr/bin/fstat`, which is built into the base OS on FreeBSD, NetBSD,
//! OpenBSD, and DragonFly BSD (even on legacy/minimal installations).

use crate::engines::find_trusted_binary;
use crate::models::LockInfo;
use std::collections::HashSet;
use std::process::Command;

const PROTECTED_COMMANDS: &[&str] = &[
    "init",
    "kernel",
    "devd",
    "hotplugd",
    "unimountd",
    "sshd",
    "syslogd",
    "Xorg",
    "Xwayland",
    "dbus-daemon",
    "login",
    "getty",
];

pub fn is_protected_process(pid: u32, cmd: &str) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return true;
    }
    let base = cmd.rsplit('/').next().unwrap_or(cmd).trim();
    PROTECTED_COMMANDS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(base))
}

/// Parse BSD `fstat -f <mountpoint>` output:
/// `USER     CMD          PID   FD MOUNT      INUM MODE         SZ|DV R/W`
pub fn parse_fstat_output(raw: &str, mount_point: &str) -> Vec<LockInfo> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let user = cols[0].to_string();
        let command = cols[1].to_string();
        let Ok(pid) = cols[2].parse::<u32>() else {
            continue;
        };
        if !seen.insert(pid) {
            continue;
        }
        let path = cols.get(4).copied().unwrap_or(mount_point).to_string();
        out.push(LockInfo {
            pid,
            command,
            user,
            path,
        });
    }
    out
}

pub fn list_locks(mount_point: &str) -> Vec<LockInfo> {
    let Some(fstat) = find_trusted_binary("fstat") else {
        return Vec::new();
    };
    let Ok(out) = Command::new(fstat).args(["-f", mount_point]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_fstat_output(&String::from_utf8_lossy(&out.stdout), mount_point)
}

pub fn terminate_non_critical_locks(locks: &[LockInfo], force_sigkill: bool) -> Vec<u32> {
    let sig = if force_sigkill {
        libc::SIGKILL
    } else {
        libc::SIGTERM
    };
    let mut signaled = Vec::new();
    for lock in locks {
        if is_protected_process(lock.pid, &lock.command) {
            continue;
        }
        let rc = unsafe { libc::kill(lock.pid as libc::pid_t, sig) };
        if rc == 0 {
            signaled.push(lock.pid);
        }
    }
    signaled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fstat_parser_and_protected_guard() {
        let sample = "USER     CMD          PID   FD MOUNT      INUM MODE         SZ|DV R/W\nmosyans  bash        1234   wd /media/USB    2 drwxr-xr-x     512  r\nroot     devd         456    3 /media/USB    9 -rw-r--r--     128  r\n";
        let locks = parse_fstat_output(sample, "/media/USB");
        assert_eq!(locks.len(), 2);
        assert_eq!(locks[0].pid, 1234);
        assert!(!is_protected_process(locks[0].pid, &locks[0].command));
        assert!(is_protected_process(locks[1].pid, &locks[1].command));
        assert!(is_protected_process(1, "init"));
    }
}
