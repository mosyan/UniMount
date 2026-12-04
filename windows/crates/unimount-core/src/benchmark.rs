//! Built-in Quick I/O Speed Benchmark (64 MB Sequential Write & Read)
//! Respects Write-Blocker & Read-Only mounts (skips write test automatically).

use crate::logging::log;
use crate::win32_disk::find_partition;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

pub fn benchmark_partition(identifier: &str) -> Value {
    let Some(part) = find_partition(identifier, false) else {
        return json!({ "success": false, "message": format!("Partisi '{}' tidak ditemukan.", identifier) });
    };
    if !part.mounted || part.mount_point.is_empty() || !Path::new(&part.mount_point).exists() {
        return json!({
            "success": false,
            "message": "Partisi belum ter-mount. Mount dulu sebelum menjalankan Quick I/O Benchmark."
        });
    }

    let forensic_profile = crate::config::load_config()
        .global_settings
        .mount_profile
        .eq_ignore_ascii_case("forensic");
    let writable = part.read_write
        && !part.is_host_os_drive
        && !part.is_system_partition
        && !part.rule.write_blocker
        && !forensic_profile;
    let size_mb: usize = 64;
    let chunk: Vec<u8> = [0x55u8, 0xAA, 0x5A, 0xA5].repeat(256 * 1024); // 1 MB deterministic pattern
    let mut rnd = [0u8; 8];
    crate::security::csprng_fill(&mut rnd);
    let rand_hex: String = rnd.iter().map(|b| format!("{:02x}", b)).collect();
    let bench_file = Path::new(&part.mount_point).join(format!(".unimount_bench_{}.tmp", rand_hex));

    let mut seq_write_mbps: Option<f64> = None;
    let seq_read_mbps: f64;

    if writable {
        let t0 = Instant::now();
        let write_res = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .read(true)
                .create_new(true)
                .open(&bench_file)?;
            for _ in 0..size_mb {
                f.write_all(&chunk)?;
            }
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&bench_file);
            return json!({ "success": false, "message": format!("Benchmark write gagal: {}", e) });
        }
        let dt_w = t0.elapsed().as_secs_f64().max(0.001);
        seq_write_mbps = Some(((size_mb as f64 / dt_w) * 10.0).round() / 10.0);

        let t1 = Instant::now();
        let mut buf = vec![0u8; 1_048_576];
        let read_res = (|| -> std::io::Result<()> {
            let mut f = File::open(&bench_file)?;
            while f.read(&mut buf)? > 0 {}
            Ok(())
        })();
        let _ = fs::remove_file(&bench_file);
        if let Err(e) = read_res {
            return json!({ "success": false, "message": format!("Benchmark read gagal: {}", e) });
        }
        let dt_r = t1.elapsed().as_secs_f64().max(0.001);
        seq_read_mbps = ((size_mb as f64 / dt_r) * 10.0).round() / 10.0;
    } else {
        // Read-Only safe 16 MB raw sample directly from partition object (never PhysicalDrive sector 0!)
        let t1 = Instant::now();
        let mut buf = vec![0u8; 1_048_576];
        let mut total_bytes: u64 = 0;
        let raw_target = if !part.volume_guid_path.trim().is_empty() {
            part.volume_guid_path.trim().trim_end_matches('\\').to_string()
        } else {
            format!(r"\\.\Harddisk{}Partition{}", part.disk_number, part.partition_number)
        };
        let sample_res = (|| -> std::io::Result<()> {
            let mut f = File::open(&raw_target)?;
            for _ in 0..16 {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total_bytes += n as u64;
            }
            Ok(())
        })();
        if let Err(e) = sample_res {
            return json!({ "success": false, "message": format!("Benchmark RO gagal: {}", e) });
        }
        let dt_r = t1.elapsed().as_secs_f64().max(0.001);
        let mb = (total_bytes as f64) / (1024.0 * 1024.0);
        seq_read_mbps = ((mb / dt_r) * 10.0).round() / 10.0;
    }

    let msg = match seq_write_mbps {
        Some(w) => format!(
            "{} ({}): Write {:.1} MB/s | Read {:.1} MB/s",
            part.resolved_name, part.bsd_name, w, seq_read_mbps
        ),
        None => format!(
            "{} ({} - RO): Read {:.1} MB/s",
            part.resolved_name, part.bsd_name, seq_read_mbps
        ),
    };
    log("INFO", &format!("[BENCHMARK] {}", msg));

    json!({
        "success": true,
        "bsd_name": part.bsd_name,
        "mount_point": part.mount_point,
        "seq_write_mbps": seq_write_mbps,
        "seq_read_mbps": seq_read_mbps,
        "read_only_test": !writable,
        "message": msg
    })
}

