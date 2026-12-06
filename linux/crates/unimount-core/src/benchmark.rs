//! Quick I/O Benchmark (64 MB Sequential RW with `fsync` or 16 MB Zero-Write Raw RO Read)

use crate::config::load_config;
use crate::linux_disk::resolve_partition;
use crate::logging::log;
use crate::models::BenchmarkResult;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::Instant;

fn drop_page_cache(f: &File) {
    unsafe {
        libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
}

const RW_BENCH_BYTES: usize = 64 * 1024 * 1024; // 64 MB
const RO_BENCH_BYTES: usize = 16 * 1024 * 1024; // 16 MB
const CHUNK_SIZE: usize = 1024 * 1024; // 1 MB buffer

pub fn benchmark_partition(id: &str) -> Value {
    let Some(part) = resolve_partition(id) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };

    let cfg = load_config();
    let ro_only = cfg.global_settings.mount_profile == "forensic"
        || part.rule.write_blocker
        || part.is_host_os_drive
        || !part.mounted
        || !part.read_write;

    if ro_only {
        // Strict 0-bit write read-only sequential read directly from raw block device
        let res = run_raw_ro_benchmark(&part.device_node, &part.bsd_name, &part.mount_point);
        return serde_json::to_value(res).unwrap_or_else(|_| json!({ "success": false }));
    }

    let tmp_path = Path::new(&part.mount_point).join(format!(
        ".unimount_bench_{}_{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut pattern = vec![0u8; CHUNK_SIZE];
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in pattern.chunks_exact_mut(4) {
        chunk.copy_from_slice(&0x55AA_5AA5u32.to_le_bytes());
    }

    // Open exclusively with O_CREAT | O_EXCL | O_NOFOLLOW (prevents root symlink overwrite LPE!)
    let mut bench_file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(e) => {
            return json!({
                "success": false,
                "message": format!("Failed creating benchmark file on {}: {}", part.mount_point, e)
            });
        }
    };

    // 1. Sequential Write (64 MB + fsync)
    let w_start = Instant::now();
    let write_res: std::io::Result<()> = (|| {
        let mut written = 0usize;
        while written < RW_BENCH_BYTES {
            bench_file.write_all(&pattern)?;
            written += CHUNK_SIZE;
        }
        bench_file.sync_all()?;
        drop_page_cache(&bench_file);
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(bench_file);
        let _ = fs::remove_file(&tmp_path);
        return json!({
            "success": false,
            "message": format!("Sequential write benchmark failed on {}: {}", part.mount_point, e)
        });
    }
    let w_secs = w_start.elapsed().as_secs_f64().max(0.001);
    let write_mbps = (RW_BENCH_BYTES as f64 / (1024.0 * 1024.0)) / w_secs;

    // 2. Sequential Read (64 MB) reusing the same O_NOFOLLOW FD (zero TOCTOU!)
    let r_start = Instant::now();
    let mut read_buf = vec![0u8; CHUNK_SIZE];
    let mut read_total = 0usize;
    let read_res: std::io::Result<()> = (|| {
        bench_file.seek(SeekFrom::Start(0))?;
        drop_page_cache(&bench_file);
        loop {
            let n = bench_file.read(&mut read_buf)?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        Ok(())
    })();

    // Always clean up temp benchmark file
    drop(bench_file);
    let _ = fs::remove_file(&tmp_path);

    if let Err(e) = read_res {
        return json!({
            "success": false,
            "message": format!("Sequential read benchmark failed: {}", e)
        });
    }

    let r_secs = r_start.elapsed().as_secs_f64().max(0.001);
    let read_mbps = (read_total as f64 / (1024.0 * 1024.0)) / r_secs;

    log(
        "INFO",
        &format!(
            "[BENCH] {} ({}): Write {:.1} MB/s, Read {:.1} MB/s",
            part.resolved_name, part.mount_point, write_mbps, read_mbps
        ),
    );

    let res = BenchmarkResult {
        success: true,
        bsd_name: part.bsd_name,
        mount_point: part.mount_point,
        seq_write_mbps: Some((write_mbps * 10.0).round() / 10.0),
        seq_read_mbps: Some((read_mbps * 10.0).round() / 10.0),
        read_only_test: false,
        message: format!(
            "64 MB Sequential I/O complete: Write {:.1} MB/s | Read {:.1} MB/s",
            write_mbps, read_mbps
        ),
    };
    serde_json::to_value(res).unwrap_or_else(|_| json!({ "success": false }))
}

fn run_raw_ro_benchmark(device_node: &str, bsd_name: &str, mount_point: &str) -> BenchmarkResult {
    let start = Instant::now();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut total = 0usize;
    match File::open(device_node) {
        Ok(mut f) => {
            drop_page_cache(&f);
            while total < RO_BENCH_BYTES {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) => {
                        return BenchmarkResult {
                            success: false,
                            bsd_name: bsd_name.to_string(),
                            mount_point: mount_point.to_string(),
                            seq_write_mbps: None,
                            seq_read_mbps: None,
                            read_only_test: true,
                            message: format!("Raw RO read failed on {}: {}", device_node, e),
                        };
                    }
                }
            }
            let secs = start.elapsed().as_secs_f64().max(0.001);
            let mbps = (total as f64 / (1024.0 * 1024.0)) / secs;
            BenchmarkResult {
                success: true,
                bsd_name: bsd_name.to_string(),
                mount_point: if mount_point.is_empty() {
                    device_node.to_string()
                } else {
                    mount_point.to_string()
                },
                seq_write_mbps: None,
                seq_read_mbps: Some((mbps * 10.0).round() / 10.0),
                read_only_test: true,
                message: format!(
                    "16 MB Strict Read-Only Benchmark (0-bit write): Read {:.1} MB/s",
                    mbps
                ),
            }
        }
        Err(e) => BenchmarkResult {
            success: false,
            bsd_name: bsd_name.to_string(),
            mount_point: mount_point.to_string(),
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: true,
            message: format!("Cannot open {} for read-only benchmark (root required): {}", device_node, e),
        },
    }
}
