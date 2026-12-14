//! FreeBSD Capsicum (`cap_enter(2)`) Sandboxed Magic-Bytes & Image Header Inspector.
//!
//! When inspecting untrusted disk images or archives (`.qcow2`, `.vmdk`, `.e01`, `.tar.zst`, `.dmg`),
//! this module opens the target file descriptor first, forks an isolated worker child, invokes
//! `cap_enter(2)` to irrevocably drop all ambient filesystem/network syscalls, reads up to 64 KiB
//! from the pre-opened descriptor, classifies the format via `magic::detect_magic_bytes()`,
//! and streams the result back over an anonymous pipe.

use crate::magic::detect_magic_bytes;
use serde_json::{json, Value};
use std::fs::File;
#[cfg(not(target_os = "freebsd"))]
use std::io::Read;
#[cfg(target_os = "freebsd")]
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Inspect a file's magic-bytes header inside a FreeBSD Capsicum (`cap_enter(2)`) capability sandbox.
/// Falls back cleanly to direct read-only header inspection on non-FreeBSD BSDs (NetBSD/OpenBSD/DragonFly).
pub fn inspect_magic_sandboxed(path: &str) -> Value {
    let p = Path::new(path);
    if !p.exists() {
        return json!({
            "success": false,
            "sandboxed": false,
            "message": format!("File '{}' not found.", path)
        });
    }

    #[cfg(target_os = "freebsd")]
    {
        return inspect_via_capsicum_fork(path);
    }

    #[cfg(not(target_os = "freebsd"))]
    {
        match File::open(p) {
            Ok(mut f) => {
                let mut buf = vec![0u8; 65536];
                let n = f.read(&mut buf).unwrap_or(0);
                buf.truncate(n);
                let detected = detect_magic_bytes(&buf);
                json!({
                    "success": true,
                    "sandboxed": false,
                    "sandbox_engine": "non-freebsd-fallback",
                    "bytes_read": n,
                    "format": detected,
                })
            }
            Err(e) => json!({ "success": false, "sandboxed": false, "message": e.to_string() }),
        }
    }
}

#[cfg(target_os = "freebsd")]
fn inspect_via_capsicum_fork(path: &str) -> Value {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return json!({
                "success": false,
                "sandboxed": false,
                "message": format!("Failed opening '{}': {}", path, e)
            })
        }
    };
    let in_fd = file.as_raw_fd();

    let mut pipe_fds = [0i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return json!({ "success": false, "sandboxed": false, "message": "pipe() failed." });
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        return json!({ "success": false, "sandboxed": false, "message": "fork() failed." });
    }

    if pid == 0 {
        // Child process: close read end, enter FreeBSD Capsicum capability mode!
        unsafe {
            libc::close(pipe_fds[0]);
        }
        let cap_rc = unsafe { libc::cap_enter() };
        let sandbox_ok = cap_rc == 0;

        let mut buf = [0u8; 65536];
        let mut total = 0usize;
        while total < buf.len() {
            let n = unsafe {
                libc::read(
                    in_fd,
                    buf[total..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - total,
                )
            };
            if n <= 0 {
                break;
            }
            total += n as usize;
        }

        let detected = detect_magic_bytes(&buf[..total]);
        let payload = json!({
            "success": true,
            "sandboxed": sandbox_ok,
            "sandbox_engine": if sandbox_ok { "freebsd_capsicum_cap_enter" } else { "cap_enter_failed" },
            "bytes_read": total,
            "format": detected,
        })
        .to_string();

        let bytes = payload.as_bytes();
        let mut written = 0usize;
        while written < bytes.len() {
            let w = unsafe {
                libc::write(
                    pipe_fds[1],
                    bytes[written..].as_ptr() as *const libc::c_void,
                    bytes.len() - written,
                )
            };
            if w <= 0 {
                break;
            }
            written += w as usize;
        }
        unsafe {
            libc::close(pipe_fds[1]);
            libc::_exit(0);
        }
    }

    // Parent process: close write end, read JSON payload, reap child
    unsafe {
        libc::close(pipe_fds[1]);
    }
    let mut out_bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe {
            libc::read(
                pipe_fds[0],
                chunk.as_mut_ptr() as *mut libc::c_void,
                chunk.len(),
            )
        };
        if n <= 0 {
            break;
        }
        out_bytes.extend_from_slice(&chunk[..n as usize]);
    }
    unsafe {
        libc::close(pipe_fds[0]);
        let mut status = 0i32;
        libc::waitpid(pid, &mut status, 0);
    }

    serde_json::from_slice(&out_bytes).unwrap_or_else(|e| {
        json!({
            "success": false,
            "sandboxed": false,
            "message": format!("Capsicum worker decode error: {}", e)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_capsicum_sandboxed_magic_inspection_qcow2() {
        let tmp = std::env::temp_dir().join("unimount_capsicum_test.qcow2");
        {
            let mut f = File::create(&tmp).unwrap();
            let mut hdr = vec![0u8; 512];
            hdr[0..4].copy_from_slice(b"QFI\xfb");
            f.write_all(&hdr).unwrap();
        }
        let res = inspect_magic_sandboxed(tmp.to_str().unwrap());
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(res["success"], true);
        #[cfg(target_os = "freebsd")]
        assert_eq!(res["sandboxed"], true);
        assert!(res["format"].as_str().unwrap_or("").contains("qcow2"));
    }
}
