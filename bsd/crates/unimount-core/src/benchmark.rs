//! Safe Sequential I/O Benchmark for Mounted BSD Partitions

use crate::config::load_config;
use crate::models::BenchmarkResult;
use crate::mount::find_partition;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

pub fn benchmark_partition(query: &str) -> BenchmarkResult {
    let Some(part) = find_partition(query) else {
        return BenchmarkResult {
            success: false,
            bsd_name: query.to_string(),
            mount_point: String::new(),
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: true,
            message: format!("Partition '{}' not found.", query),
        };
    };
    if !part.mounted {
        return BenchmarkResult {
            success: false,
            bsd_name: part.bsd_name,
            mount_point: String::new(),
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: true,
            message: "Partition must be mounted before benchmarking.".to_string(),
        };
    }

    let cfg = load_config();
    let ro_only = part.read_only
        || part.is_host_os_drive
        || cfg.global_settings.mount_profile == "forensic"
        || part.rule.write_blocker;

    if ro_only {
        return BenchmarkResult {
            success: true,
            bsd_name: part.bsd_name,
            mount_point: part.mount_point,
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: true,
            message: "Write benchmark skipped (Read-Only / Forensic / Host OS Guard active).".to_string(),
        };
    }

    let probe_path = Path::new(&part.mount_point).join(format!(".unimount_bench_{}.tmp", std::process::id()));
    let block = vec![0xA5u8; 1024 * 1024]; // 1 MiB
    let blocks = 16usize;

    let t0 = Instant::now();
    let write_ok = File::create(&probe_path).and_then(|mut f| {
        for _ in 0..blocks {
            f.write_all(&block)?;
        }
        f.sync_all()
    });
    let w_secs = t0.elapsed().as_secs_f64().max(0.001);
    if let Err(e) = write_ok {
        let _ = fs::remove_file(&probe_path);
        return BenchmarkResult {
            success: false,
            bsd_name: part.bsd_name,
            mount_point: part.mount_point,
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: false,
            message: format!("Write benchmark failed: {}", e),
        };
    }
    let write_mbps = (blocks as f64) / w_secs;

    let t1 = Instant::now();
    let mut rbuf = vec![0u8; 1024 * 1024];
    let mut rbytes = 0usize;
    if let Ok(mut f) = File::open(&probe_path) {
        while let Ok(n) = f.read(&mut rbuf) {
            if n == 0 {
                break;
            }
            rbytes += n;
        }
    }
    let r_secs = t1.elapsed().as_secs_f64().max(0.001);
    let _ = fs::remove_file(&probe_path);
    let read_mbps = (rbytes as f64 / (1024.0 * 1024.0)) / r_secs;

    BenchmarkResult {
        success: true,
        bsd_name: part.bsd_name,
        mount_point: part.mount_point,
        seq_write_mbps: Some((write_mbps * 10.0).round() / 10.0),
        seq_read_mbps: Some((read_mbps * 10.0).round() / 10.0),
        read_only_test: false,
        message: format!("Write: {:.1} MB/s, Read: {:.1} MB/s", write_mbps, read_mbps),
    }
}
