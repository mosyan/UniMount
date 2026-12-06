//! Linux Digital Forensics & Anti-Disaster Suite:
//! - Live Chain-of-Custody Dual Hasher (`SHA-256` + `BLAKE3`, pure Rust, BLKROSET verified)
//! - `mdadm` Software RAID Forensic Read-Only Reassembler (`--assemble --scan --readonly`)
//! - `ddrescue` Bad-Sector Cloning & Live Mount-RO Job Runner
//! - Kernel `/dev/kmsg` Storage Panic Alert Classifier & Ring Buffer

use crate::engines::find_binary;
use crate::images::mount_image;
use crate::linux_disk::{invalidate_partition_cache, resolve_partition};
use crate::logging::log;
use crate::mount::get_block_device_readonly;
use crate::naming::sanitize_volume_name;
use crate::security::{is_root, resolve_desktop_user, validate_user_output_path};
use chrono::{Local, Utc};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::Instant;

const HASH_CHUNK_BYTES: usize = 1024 * 1024; // 1 MB streaming buffer
const MAX_STORAGE_ALERTS: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageAlert {
    pub timestamp: String,
    pub severity: String, // "critical" | "warn"
    pub category: String, // "fs_error" | "io_error" | "usb_uas" | "nvme_reset"
    pub summary: String,
    pub advice: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdadmArrayInfo {
    pub name: String,
    pub device_node: String,
    pub state: String,
    pub level: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneJobInfo {
    pub id: String,
    pub source_device: String,
    pub output_path: String,
    pub mapfile_path: String,
    pub status: String, // "running" | "completed" | "failed"
    pub auto_mount_ro: bool,
    pub mount_point: Option<String>,
    pub message: String,
    pub started_at: String,
}

static STORAGE_ALERTS: Lazy<Mutex<VecDeque<StorageAlert>>> =
    Lazy::new(|| Mutex::new(VecDeque::with_capacity(MAX_STORAGE_ALERTS)));
static CLONE_JOBS: Lazy<Mutex<Vec<CloneJobInfo>>> = Lazy::new(|| Mutex::new(Vec::new()));

pub fn record_storage_alert(alert: StorageAlert) {
    if let Ok(mut q) = STORAGE_ALERTS.lock() {
        // Avoid spamming identical consecutive raw lines
        if q.back().map(|a| a.raw_line == alert.raw_line).unwrap_or(false) {
            return;
        }
        if q.len() >= MAX_STORAGE_ALERTS {
            q.pop_front();
        }
        q.push_back(alert);
    }
}

pub fn list_storage_alerts() -> Vec<StorageAlert> {
    STORAGE_ALERTS
        .lock()
        .map(|q| q.iter().cloned().collect())
        .unwrap_or_default()
}

/// Classify a raw Linux `/dev/kmsg` or `dmesg` line into a human-readable storage alert.
pub fn parse_kmsg_storage_line(raw: &str) -> Option<StorageAlert> {
    // Strip `/dev/kmsg` metadata prefix `<prio>,<seq>,<ts>,...;message`
    let msg = raw.split_once(';').map(|(_, m)| m).unwrap_or(raw).trim();
    if msg.is_empty() {
        return None;
    }
    let low = msg.to_lowercase();

    let (severity, category, summary, advice) =
        if low.contains("ext4-fs error") || low.contains("btrfs error") || low.contains("xfs") && low.contains("corruption") {
            (
                "critical",
                "fs_error",
                "Kernel reported filesystem metadata corruption on a mounted volume.",
                "Unmount immediately and run Read-Only health check or ddrescue clone before repairing.",
            )
        } else if low.contains("uas_eh_abort_handler")
            || (low.contains("usb") && (low.contains("reset high-speed") || low.contains("reset super-speed") || low.contains("device descriptor read")))
        {
            (
                "warn",
                "usb_uas",
                "USB storage reset / UAS controller conflict detected by Linux kernel.",
                "Check USB cable/port power or add `usb-storage.quirks=<vid>:<pid>:u` if enclosure is unstable.",
            )
        } else if low.contains("i/o error, dev ") || low.contains("blk_update_request: i/o error") || low.contains("medium error") {
            (
                "critical",
                "io_error",
                "Hardware I/O or bad-sector read/write error detected on block device.",
                "Disk may be failing! Use `unimount clone <id> --out <safe.img> --mount-ro` (ddrescue) immediately.",
            )
        } else if low.contains("nvme") && (low.contains("resetting controller") || low.contains("i/o") && low.contains("timeout")) {
            (
                "critical",
                "nvme_reset",
                "NVMe controller timeout or hardware reset detected.",
                "Inspect NVMe temperature & S.M.A.R.T. health; avoid heavy writes until verified.",
            )
        } else {
            return None;
        };

    Some(StorageAlert {
        timestamp: Utc::now().to_rfc3339(),
        severity: severity.to_string(),
        category: category.to_string(),
        summary: summary.to_string(),
        advice: advice.to_string(),
        raw_line: msg.chars().take(240).collect(),
    })
}

/// Stream any `Read` source simultaneously through pure-Rust `SHA-256` and `BLAKE3`.
pub fn hash_reader_dual<R: Read>(reader: &mut R) -> std::io::Result<(u64, String, String)> {
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        total += n as u64;
    }

    let sha_bytes = sha.finalize();
    let mut sha_hex = String::with_capacity(64);
    for b in sha_bytes {
        sha_hex.push_str(&format!("{:02x}", b));
    }
    let b3_hex = b3.finalize().to_hex().to_string();
    Ok((total, sha_hex, b3_hex))
}

/// Live Chain-of-Custody Hasher (`SHA-256` + `BLAKE3`) directly on a raw block device or disk image.
/// Enforces `ioctl(BLKROGET) == 1` by default on block devices for strict DFIR evidence integrity.
pub fn hash_block_device(target: &str, require_blkroset: bool, save_report: bool) -> Value {
    let (dev_path, label, gpt_uuid, is_block) = if let Some(part) = resolve_partition(target) {
        (part.device_node, part.resolved_name, part.gpt_uuid, true)
    } else if Path::new(target).exists() {
        use std::os::unix::fs::FileTypeExt;
        let Ok(meta) = fs::metadata(target) else {
            return json!({ "success": false, "message": format!("Cannot inspect target '{}'.", target) });
        };
        if meta.is_dir() {
            return json!({ "success": false, "message": format!("Target '{}' is a directory, not a file or block device.", target) });
        }
        let is_blk = meta.file_type().is_block_device();
        let canon = fs::canonicalize(target).unwrap_or_else(|_| std::path::PathBuf::from(target));
        let name = canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("target")
            .to_string();
        (canon.to_string_lossy().to_string(), name, String::new(), is_blk)
    } else {
        return json!({ "success": false, "message": format!("Target '{}' not found.", target) });
    };

    let blkroset_verified = if is_block {
        get_block_device_readonly(&dev_path).unwrap_or(false)
    } else {
        false
    };

    if is_block && require_blkroset && !blkroset_verified {
        return json!({
            "success": false,
            "write_blocked": false,
            "blkroset_required": true,
            "message": format!(
                "FORENSIC GUARD: Kernel BLKROSET is NOT active on {}. Enable Write-Blocker (`unimount write-blocker {} on`) first, or pass --allow-unlocked.",
                dev_path, target
            )
        });
    }

    let started_at = Utc::now().to_rfc3339();
    let t0 = Instant::now();
    let Ok(mut f) = File::open(&dev_path) else {
        return json!({
            "success": false,
            "requires_root": !is_root(),
            "message": format!("Cannot open '{}' for raw hashing (root privileges required for block devices).", dev_path)
        });
    };

    let (bytes_hashed, sha256, blake3) = match hash_reader_dual(&mut f) {
        Ok(r) => r,
        Err(e) => {
            return json!({ "success": false, "message": format!("I/O error while hashing {}: {}", dev_path, e) });
        }
    };

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let mbps = (bytes_hashed as f64 / (1024.0 * 1024.0)) / elapsed;
    let completed_at = Utc::now().to_rfc3339();

    let report = json!({
        "schema": "unimount-chain-of-custody/v1",
        "tool_version": crate::VERSION,
        "device": dev_path,
        "resolved_name": label,
        "gpt_uuid": gpt_uuid,
        "blkroset_verified": blkroset_verified,
        "bytes_hashed": bytes_hashed,
        "sha256": sha256,
        "blake3": blake3,
        "started_at": started_at,
        "completed_at": completed_at,
        "elapsed_secs": (elapsed * 100.0).round() / 100.0,
        "throughput_mbps": (mbps * 10.0).round() / 10.0
    });

    let mut report_path_str: Option<String> = None;
    if save_report {
        let (desktop_uid, desktop_gid, _, home_dir) = resolve_desktop_user();
        let desktop = home_dir.join("Desktop");
        let out_dir = if desktop.is_dir() { desktop } else { home_dir };
        let ts = Local::now().format("%Y%m%d_%H%M%S");
        let out_path = out_dir.join(format!(
            "UniMount-ChainOfCustody-{}-{}_{}.json",
            sanitize_volume_name(&label),
            ts,
            rand::random::<u16>()
        ));
        if let Ok(mut out_f) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&out_path)
        {
            let pretty = serde_json::to_string_pretty(&report).unwrap_or_default();
            if out_f.write_all(pretty.as_bytes()).is_ok() {
                let _ = out_f.sync_all();
                if is_root() && desktop_uid >= 1000 {
                    use std::os::unix::io::AsRawFd;
                    // fchown on the open O_NOFOLLOW FD prevents TOCTOU symlink-swap attacks
                    unsafe {
                        libc::fchown(out_f.as_raw_fd(), desktop_uid, desktop_gid);
                    }
                }
                report_path_str = Some(out_path.to_string_lossy().to_string());
            }
        }
    }

    log(
        "INFO",
        &format!(
            "[FORENSICS] Hashed {} ({} bytes, BLKROSET={}) | SHA256={} | BLAKE3={}",
            dev_path, bytes_hashed, blkroset_verified, sha256, blake3
        ),
    );

    json!({
        "success": true,
        "device": dev_path,
        "bytes_hashed": bytes_hashed,
        "throughput_mbps": (mbps * 10.0).round() / 10.0,
        "report": report,
        "report_path": report_path_str,
        "sha256": sha256,
        "blake3": blake3,
        "blkroset_verified": blkroset_verified,
        "message": format!(
            "SUKSES: Hashed {} ({:.1} MB @ {:.1} MB/s, BLKROSET={})",
            label,
            bytes_hashed as f64 / (1024.0 * 1024.0),
            mbps,
            blkroset_verified
        )
    })
}

/// Parse `/proc/mdstat` for active Linux software RAID arrays (zero subprocesses).
pub fn parse_mdstat(content: &str) -> Vec<MdadmArrayInfo> {
    let mut arrays = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if !t.starts_with("md") || !t.contains(':') {
            continue;
        }
        let Some((name, rest)) = t.split_once(':') else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let state = tokens[0].to_string();
        let mut level = String::new();
        let mut members = Vec::new();
        for tok in &tokens[1..] {
            if tok.starts_with("raid") || *tok == "linear" || *tok == "multipath" {
                level = tok.to_string();
            } else if tok.contains('[') {
                if let Some((dev, _)) = tok.split_once('[') {
                    members.push(format!("/dev/{}", dev));
                }
            }
        }
        let clean_name = name.trim().to_string();
        arrays.push(MdadmArrayInfo {
            device_node: format!("/dev/{}", clean_name),
            name: clean_name,
            state,
            level,
            members,
        });
    }
    arrays
}

pub fn list_mdadm_arrays() -> Vec<MdadmArrayInfo> {
    fs::read_to_string("/proc/mdstat")
        .map(|s| parse_mdstat(&s))
        .unwrap_or_default()
}

/// Forensic Read-Only Software RAID Reassembler (`mdadm --assemble --scan --readonly`).
/// Never writes to member superblocks and never triggers destructive RAID resync!
pub fn assemble_raid_forensic_ro() -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for mdadm forensic assembly." });
    }
    let Some(mdadm) = find_binary("mdadm") else {
        return json!({ "success": false, "missing_engine": true, "message": "`mdadm` is not installed." });
    };
    match Command::new(mdadm)
        .args(["--assemble", "--scan", "--readonly"])
        .output()
    {
        Ok(o) if o.status.success() => {
            invalidate_partition_cache();
            let arrays = list_mdadm_arrays();
            log("INFO", &format!("[RAID] Assembled mdadm array(s) strictly Read-Only ({} active)", arrays.len()));
            json!({
                "success": true,
                "arrays": arrays,
                "output": String::from_utf8_lossy(&o.stderr).trim(),
                "message": format!("SUKSES: Forensic R/O RAID assembly complete ({} active md array(s), zero resync).", arrays.len())
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("mdadm --assemble --scan --readonly failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

pub fn stop_raid_array(md_dev: &str) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required to stop mdadm array." });
    }
    let clean = md_dev.trim();
    let suffix = clean
        .strip_prefix("/dev/")
        .unwrap_or(clean);
    let full = if suffix.starts_with("md")
        && suffix.len() >= 3
        && suffix.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        format!("/dev/{}", suffix)
    } else {
        return json!({ "success": false, "message": "Invalid mdadm array device (expected /dev/mdX)." });
    };
    let Some(mdadm) = find_binary("mdadm") else {
        return json!({ "success": false, "missing_engine": true, "message": "`mdadm` is not installed." });
    };
    match Command::new(mdadm).args(["--stop", &full]).output() {
        Ok(o) if o.status.success() => {
            invalidate_partition_cache();
            log("INFO", &format!("[RAID] Stopped mdadm array {}", full));
            json!({ "success": true, "message": format!("SUKSES: Stopped RAID array {}.", full) })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("mdadm --stop {} failed: {}", full, String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

pub fn list_clone_jobs() -> Vec<CloneJobInfo> {
    CLONE_JOBS
        .lock()
        .map(|v| v.clone())
        .unwrap_or_default()
}

/// Launch a background `ddrescue -f -n` bad-sector cloning job into a validated output `.img`
/// and optionally auto-mount the recovered image strictly Read-Only on completion!
pub fn start_ddrescue_clone(id: &str, output_path: &str, auto_mount_ro: bool) -> Value {
    if !is_root() {
        return json!({ "success": false, "requires_root": true, "message": "Root privileges required for raw block ddrescue cloning." });
    }
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.is_host_os_drive {
        return json!({ "success": false, "message": "PROTECTED: Refused live cloning of running Host OS partition." });
    }
    if part.mounted && part.read_write {
        return json!({
            "success": false,
            "message": format!("{} is currently mounted Read-Write. Unmount or switch to Read-Only before ddrescue cloning to guarantee a consistent image.", part.resolved_name)
        });
    }
    let out_p = Path::new(output_path.trim());
    if let Err(reason) = validate_user_output_path(out_p) {
        return json!({ "success": false, "message": reason });
    }
    let mapfile = format!("{}.mapfile", output_path.trim());
    if let Err(reason) = validate_user_output_path(Path::new(&mapfile)) {
        return json!({ "success": false, "message": reason });
    }
    let Some(ddrescue) = find_binary("ddrescue") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`ddrescue` (`gddrescue`) is not installed. Install `gddrescue` for bad-sector recovery cloning."
        });
    };

    let job_id = format!("clone_{}_{}", sanitize_volume_name(&part.resolved_name), rand::random::<u16>());
    let job = CloneJobInfo {
        id: job_id.clone(),
        source_device: part.device_node.clone(),
        output_path: output_path.trim().to_string(),
        mapfile_path: mapfile.clone(),
        status: "running".to_string(),
        auto_mount_ro,
        mount_point: None,
        message: "Cloning bad-sector drive via GNU ddrescue...".to_string(),
        started_at: Utc::now().to_rfc3339(),
    };
    if let Ok(mut jobs) = CLONE_JOBS.lock() {
        jobs.push(job.clone());
    }

    let src = part.device_node.clone();
    let dst = output_path.trim().to_string();
    let jid = job_id.clone();
    let (desktop_uid, desktop_gid, _, _) = resolve_desktop_user();

    std::thread::spawn(move || {
        log("INFO", &format!("[DDRESCUE] Starting job {} ({} -> {})", jid, src, dst));
        let out = Command::new(&ddrescue)
            .args(["-f", "-n", &src, &dst, &mapfile])
            .output();

        let (status, msg, mounted_mp) = match out {
            Ok(o) if o.status.success() => {
                if desktop_uid >= 1000 {
                    for p in [&dst, &mapfile] {
                        if let Ok(cp) = std::ffi::CString::new(p.as_bytes()) {
                            unsafe {
                                // lchown never follows symlinks
                                libc::lchown(cp.as_ptr(), desktop_uid, desktop_gid);
                            }
                        }
                    }
                }
                let mp = if auto_mount_ro {
                    let mres = mount_image(&dst, "ro");
                    if let Some(img_id) = mres["id"].as_str() {
                        if let Some(mounted) = crate::config::load_mounted_images_raw()
                            .into_iter()
                            .find(|i| i.id == img_id)
                        {
                            if let Some(dev_node) = mounted.dev_node.as_deref() {
                                let _ = crate::mount::set_block_device_readonly(dev_node, true);
                            }
                        }
                    }
                    mres["mount_point"].as_str().map(|s| s.to_string())
                } else {
                    None
                };
                log("INFO", &format!("[DDRESCUE] Job {} completed -> {}", jid, dst));
                (
                    "completed".to_string(),
                    format!("Clone complete: {}", dst),
                    mp,
                )
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                log("ERROR", &format!("[DDRESCUE] Job {} failed: {}", jid, err));
                ("failed".to_string(), format!("ddrescue failed: {}", err), None)
            }
            Err(e) => ("failed".to_string(), e.to_string(), None),
        };

        if let Ok(mut jobs) = CLONE_JOBS.lock() {
            if let Some(j) = jobs.iter_mut().find(|x| x.id == jid) {
                j.status = status;
                j.message = msg;
                j.mount_point = mounted_mp;
            }
        }
    });

    json!({
        "success": true,
        "job": job,
        "message": format!("SUKSES: Started ddrescue bad-sector clone job '{}' ({} -> {}).", job_id, part.device_node, output_path.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_dual_hash_sha256_and_blake3() {
        let mut cursor = Cursor::new(b"UniMount-Forensic-Test".to_vec());
        let (len, sha, b3) = hash_reader_dual(&mut cursor).unwrap();
        assert_eq!(len, 22);
        assert_eq!(sha.len(), 64);
        assert_eq!(b3.len(), 64);
        // Verify deterministic against blake3::hash directly
        assert_eq!(b3, blake3::hash(b"UniMount-Forensic-Test").to_hex().as_str());
    }

    #[test]
    fn test_parse_mdstat_and_kmsg_alerts() {
        let md = "Personalities : [raid1]\nmd0 : active raid1 sdb1[0] sdc1[1]\n      1048576 blocks\n";
        let arr = parse_mdstat(md);
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].name, "md0");
        assert_eq!(arr[0].level, "raid1");
        assert_eq!(arr[0].members, vec!["/dev/sdb1", "/dev/sdc1"]);

        let a1 = parse_kmsg_storage_line("3,412,912345,-;EXT4-fs error (device sda4): ext4_find_entry: reading directory").unwrap();
        assert_eq!(a1.severity, "critical");
        assert_eq!(a1.category, "fs_error");

        let a2 = parse_kmsg_storage_line("4,413,912999,-;sd 2:0:0:0: [sdb] tag#0 uas_eh_abort_handler 0").unwrap();
        assert_eq!(a2.category, "usb_uas");

        assert!(parse_kmsg_storage_line("6,100,1000,-;systemd[1]: Started unimountd.service").is_none());
    }
}
