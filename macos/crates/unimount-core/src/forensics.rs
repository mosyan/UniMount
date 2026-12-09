//! Digital Forensics & Anti-Disaster Suite for macOS:
//! - Pure-Rust Streaming Chain-of-Custody Dual Hasher (`SHA-256` + `BLAKE3`)
//!   with Darwin `fcntl(fd, F_NOCACHE, 1)` direct block bypass & Write-Blocker verification
//! - `ddrescue` Bad-Sector Cloning Job Runner
//! - Foreign-OS Real-Time Mutation Audit Ring Buffer (FSEvents integration)

use crate::darwin_disk::find_partition;
use crate::logging::log;
use crate::macho_guard::find_trusted_binary;
use crate::models::{ForensicHashReport, FseventsMutationEntry};
use crate::security::{resolve_desktop_user, validate_user_output_path};
use chrono::Utc;
use once_cell::sync::Lazy;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Instant;

const MAX_MUTATION_RING: usize = 500;

static MUTATION_EVENTS: Lazy<Mutex<VecDeque<FseventsMutationEntry>>> =
    Lazy::new(|| Mutex::new(VecDeque::with_capacity(MAX_MUTATION_RING)));
static DDRESCUE_JOBS: Lazy<Mutex<Vec<Value>>> = Lazy::new(|| Mutex::new(Vec::new()));

pub fn record_mutation_event(mount_point: &str, path: &str, event_kind: &str) {
    if let Ok(mut ring) = MUTATION_EVENTS.lock() {
        if ring.len() >= MAX_MUTATION_RING {
            ring.pop_front();
        }
        ring.push_back(FseventsMutationEntry {
            timestamp: Utc::now().to_rfc3339(),
            mount_point: mount_point.to_string(),
            path: path.to_string(),
            event_kind: event_kind.to_string(),
        });
    }
}

pub fn list_mutation_events(limit: usize) -> Vec<FseventsMutationEntry> {
    let Ok(ring) = MUTATION_EVENTS.lock() else {
        return Vec::new();
    };
    let n = ring.len();
    let skip = n.saturating_sub(limit);
    ring.iter().skip(skip).cloned().collect()
}

pub fn clear_mutation_events() {
    if let Ok(mut ring) = MUTATION_EVENTS.lock() {
        ring.clear();
    }
}

/// Pure-Rust streaming 1 MB dual hasher (`SHA-256` + `BLAKE3`) using Darwin `F_NOCACHE`.
/// Enforces 0-Bit Write-Blocker when `require_write_blocker == true` (mapped to CLI exit code 4).
pub fn hash_target_dual(
    target: &str,
    require_write_blocker: bool,
    export_report_path: Option<&str>,
    max_bytes: Option<u64>,
) -> Value {
    let cfg = crate::config::load_config();
    let mut wb_verified = cfg.global_settings.mount_profile == "forensic";
    let resolved_path: PathBuf;

    if let Some(part) = find_partition(target) {
        if part.rule.write_blocker || cfg.global_settings.mount_profile == "forensic" {
            wb_verified = true;
        }
        if require_write_blocker && !wb_verified {
            return json!({
                "success": false,
                "write_blocked": true,
                "blkroset_required": true,
                "message": format!(
                    "FORENSIC GUARD: Partition {} is NOT under 0-Bit Write-Blocker or Forensic profile. Enable write-blocker first or pass --allow-unlocked.",
                    part.bsd_name
                )
            });
        }
        if part.mounted && part.read_write && require_write_blocker {
            return json!({
                "success": false,
                "write_blocked": true,
                "blkroset_required": true,
                "message": format!(
                    "FORENSIC GUARD: Partition {} is mounted Read-Write; unmount or remount R/O before Chain-of-Custody hashing.",
                    part.bsd_name
                )
            });
        }
        resolved_path = PathBuf::from(&part.raw_device_node);
    } else {
        let p = PathBuf::from(target.trim());
        if !p.exists() {
            return json!({
                "success": false,
                "message": format!("Target '{}' not found.", target)
            });
        }
        // Regular image file: verify read-only if requested
        if let Ok(meta) = fs::metadata(&p) {
            if meta.permissions().readonly() {
                wb_verified = true;
            }
        }
        resolved_path = p;
    }

    if let Some(out_str) = export_report_path {
        let out_p = Path::new(out_str);
        if let Err(e) = validate_user_output_path(out_p) {
            return json!({ "success": false, "message": e });
        }
    }

    let mut f = match File::open(&resolved_path) {
        Ok(file) => file,
        Err(e) => {
            return json!({
                "success": false,
                "message": format!("Failed opening {} for hashing: {}", resolved_path.display(), e)
            });
        }
    };

    let mut nocache_direct = false;
    #[cfg(target_os = "macos")]
    unsafe {
        if libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1) == 0 {
            nocache_direct = true;
        }
    }

    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total: u64 = 0;
    let t0 = Instant::now();

    loop {
        let to_read = match max_bytes {
            Some(lim) => {
                let rem = lim.saturating_sub(total);
                if rem == 0 {
                    break;
                }
                (rem as usize).min(buf.len())
            }
            None => buf.len(),
        };
        match f.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                sha.update(&buf[..n]);
                b3.update(&buf[..n]);
                total += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return json!({
                    "success": false,
                    "message": format!("I/O error while hashing {}: {}", resolved_path.display(), e)
                });
            }
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let sec = (elapsed_ms as f64 / 1000.0).max(0.001);
    let mbps = ((total as f64 / (1024.0 * 1024.0)) / sec * 10.0).round() / 10.0;

    let sha_hex = format!("{:x}", sha.finalize());
    let b3_hex = b3.finalize().to_hex().to_string();

    let mut saved_report: Option<String> = None;
    if let Some(out_str) = export_report_path {
        let report_obj = ForensicHashReport {
            target: resolved_path.to_string_lossy().to_string(),
            bytes_hashed: total,
            sha256: sha_hex.clone(),
            blake3: b3_hex.clone(),
            elapsed_ms,
            throughput_mbps: mbps,
            nocache_direct,
            write_blocker_verified: wb_verified,
            timestamp_utc: Utc::now().to_rfc3339(),
            report_path: Some(out_str.to_string()),
        };
        if let Ok(pretty) = serde_json::to_string_pretty(&report_obj) {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let open_res = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o644)
                .open(out_str);
            if let Ok(mut rf) = open_res {
                if rf.write_all(pretty.as_bytes()).is_ok() {
                    if crate::security::is_root() {
                        let (uid, gid, _, _) = resolve_desktop_user();
                        unsafe {
                            libc::fchown(rf.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t);
                        }
                    }
                    saved_report = Some(out_str.to_string());
                }
            }
        }
    }

    log(
        "INFO",
        &format!(
            "[FORENSICS] Hashed {} ({} bytes, {:.1} MB/s, F_NOCACHE={}) | BLAKE3={} | SHA256={}",
            resolved_path.display(),
            total,
            mbps,
            nocache_direct,
            &b3_hex[..16],
            &sha_hex[..16]
        ),
    );

    json!({
        "success": true,
        "target": resolved_path.to_string_lossy(),
        "bytes_hashed": total,
        "sha256": sha_hex,
        "blake3": b3_hex,
        "elapsed_ms": elapsed_ms,
        "throughput_mbps": mbps,
        "nocache_direct": nocache_direct,
        "write_blocker_verified": wb_verified,
        "report_path": saved_report,
        "message": format!("Dual Chain-of-Custody Hash complete ({:.1} MB/s).", mbps)
    })
}

/// Start a bad-sector resilient `ddrescue` clone job (blocks live RW mounted sources).
pub fn start_ddrescue_clone(source: &str, dest_image: &str, mapfile: Option<&str>) -> Value {
    let Some(ddrescue) = find_trusted_binary("ddrescue") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "GNU ddrescue not found. Install via `brew install ddrescue`."
        });
    };

    let dst_p = Path::new(dest_image.trim());
    if let Err(e) = validate_user_output_path(dst_p) {
        return json!({ "success": false, "message": e });
    }

    let src_path = if let Some(part) = find_partition(source) {
        if part.mounted && part.read_write {
            return json!({
                "success": false,
                "message": format!("SAFETY BLOCK: Partition {} is currently mounted Read-Write. Unmount before ddrescue cloning.", part.bsd_name)
            });
        }
        part.raw_device_node
    } else {
        source.trim().to_string()
    };

    let map_path = mapfile
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}.mapfile", dest_image.trim()));
    if let Err(e) = validate_user_output_path(Path::new(&map_path)) {
        return json!({ "success": false, "message": e });
    }

    // Note: Darwin does not support Linux `O_DIRECT` (`ddrescue -d`); `/dev/rdisk*` is already unbuffered.
    let out = Command::new(&ddrescue)
        .args(["-r3", &src_path, dest_image.trim(), &map_path])
        .output();

    match out {
        Ok(o) if o.status.success() => {
            let entry = json!({
                "source": src_path,
                "dest": dest_image.trim(),
                "mapfile": map_path,
                "status": "completed",
                "finished_at": Utc::now().to_rfc3339()
            });
            if let Ok(mut jobs) = DDRESCUE_JOBS.lock() {
                jobs.push(entry.clone());
            }
            json!({
                "success": true,
                "job": entry,
                "message": format!("ddrescue clone completed cleanly to {}.", dest_image.trim())
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("ddrescue exited with error: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": format!("Failed running ddrescue: {}", e) }),
    }
}

pub fn list_ddrescue_jobs() -> Vec<Value> {
    DDRESCUE_JOBS
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_dual_chain_of_custody_hash_sha256_and_blake3() {
        let dir = tempdir().unwrap();
        let img = dir.path().join("evidence.raw");
        let rep = dir.path().join("custody.json");
        let payload = b"UniMount macOS Forensic Chain-of-Custody Payload 2026!";
        fs::write(&img, payload).unwrap();

        let res = hash_target_dual(img.to_str().unwrap(), false, Some(rep.to_str().unwrap()), None);
        assert_eq!(res["success"], true);
        assert_eq!(res["bytes_hashed"], payload.len() as u64);
        assert_eq!(res["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(res["blake3"].as_str().unwrap().len(), 64);
        assert!(rep.is_file());
    }
}

