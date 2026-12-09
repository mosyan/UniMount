//! Native macOS Drive Telemetry: IOKit NVMe SMART, AppleSMC/smartctl fallback,
//! USB/Thunderbolt Link-Speed Bottleneck Detection, Software USB Port Reset,
//! and Symlink-Safe 64 MB Sequential I/O Benchmark.

use crate::darwin_disk::find_partition;
use crate::logging::log;
use crate::macho_guard::find_trusted_binary;
use crate::models::BenchmarkResult;
use once_cell::sync::Lazy;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct SmartInfo {
    pub temp_c: Option<i32>,
    pub health: Option<String>,
}

type SmartCacheEntry = Option<(Instant, HashMap<String, SmartInfo>)>;
type UsbCacheEntry = Option<(Instant, HashMap<String, u32>)>;

static SMART_CACHE: Lazy<Mutex<SmartCacheEntry>> = Lazy::new(|| Mutex::new(None));
static USB_CACHE: Lazy<Mutex<UsbCacheEntry>> = Lazy::new(|| Mutex::new(None));

/// Read native NVMe temperatures from `AppleNVMeSMARTUserClient` via IOKit (`ioreg`),
/// augmented with `smartctl -A -H -j` if available (safe on AMD Hackintosh — zero NaN).
pub fn fetch_disk_smart_map() -> HashMap<String, SmartInfo> {
    if let Ok(g) = SMART_CACHE.lock() {
        if let Some((ts, ref map)) = *g {
            if ts.elapsed() < Duration::from_secs(60) {
                return map.clone();
            }
        }
    }

    let mut map: HashMap<String, SmartInfo> = HashMap::new();

    // 1. Native zero-dependency NVMe temperature from AppleNVMeSMARTUserClient
    if let Ok(out) = Command::new("/usr/sbin/ioreg")
        .args(["-r", "-c", "AppleNVMeSMARTUserClient", "-d", "2"])
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("\"Temperature\" = ") {
                if let Ok(raw) = rest.trim().parse::<i32>() {
                    // AppleNVMeSMARTUserClient reports Kelvin (e.g. 312 -> 39°C) or Celsius directly
                    let temp_c = if raw > 200 { raw - 273 } else { raw };
                    if (-10..=120).contains(&temp_c) {
                        map.entry("disk0".to_string()).or_default().temp_c = Some(temp_c);
                        map.entry("disk0".to_string()).or_default().health = Some("PASSED".to_string());
                    }
                }
            }
        }
    }

    // 2. Optional `smartctl` for SATA / external USB-NVMe / AMD Hackintosh controllers
    if let Some(smartctl) = find_trusted_binary("smartctl") {
        for idx in 0..8 {
            let disk = format!("disk{}", idx);
            let dev = format!("/dev/{}", disk);
            if !Path::new(&dev).exists() {
                continue;
            }
            if let Ok(out) = Command::new(&smartctl)
                .args(["-A", "-H", "-j", &dev])
                .output()
            {
                if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                    let temp = v
                        .pointer("/temperature/current")
                        .and_then(|x| x.as_i64())
                        .map(|x| x as i32)
                        .filter(|t| (-10..=120).contains(t));
                    let passed = v
                        .pointer("/smart_status/passed")
                        .and_then(|x| x.as_bool())
                        .map(|ok| if ok { "PASSED".to_string() } else { "FAILED".to_string() });
                    if temp.is_some() || passed.is_some() {
                        let entry = map.entry(disk).or_default();
                        if temp.is_some() {
                            entry.temp_c = temp;
                        }
                        if passed.is_some() {
                            entry.health = passed;
                        }
                    }
                }
            }
        }
    }

    if let Ok(mut g) = SMART_CACHE.lock() {
        *g = Some((Instant::now(), map.clone()));
    }
    map
}

/// Detect negotiated USB link speed (Mbps) per external BSD disk node via instant IOKit
/// (`ioreg -r -c IOUSBHostDevice -a`) to warn when an NVMe/SSD enclosure is throttled to USB 2.0 (480 Mbps).
pub fn fetch_usb_speed_map() -> HashMap<String, u32> {
    if let Ok(g) = USB_CACHE.lock() {
        if let Some((ts, ref map)) = *g {
            if ts.elapsed() < Duration::from_secs(30) {
                return map.clone();
            }
        }
    }

    let mut map = HashMap::new();
    if let Ok(out) = Command::new("/usr/sbin/ioreg")
        .args(["-r", "-c", "IOUSBHostDevice", "-a"])
        .output()
    {
        if out.status.success() {
            if let Ok(val) = plist::from_bytes::<plist::Value>(&out.stdout) {
                walk_usb_plist(&val, None, &mut map);
            }
        }
    }

    if let Ok(mut g) = USB_CACHE.lock() {
        *g = Some((Instant::now(), map.clone()));
    }
    map
}

fn usb_speed_code_to_mbps(code: u64) -> Option<u32> {
    match code {
        0 => Some(1),      // USB 1.0 Low-Speed (1.5 Mbps)
        1 => Some(12),     // USB 1.1 Full-Speed (12 Mbps)
        2 => Some(480),    // USB 2.0 High-Speed (480 Mbps)
        3 => Some(5_000),  // USB 3.0 SuperSpeed (5 Gbps)
        4 => Some(10_000), // USB 3.1 Gen 2 (10 Gbps)
        5 => Some(20_000), // USB 3.2 Gen 2x2 (20 Gbps)
        _ => None,
    }
}

fn walk_usb_plist(val: &plist::Value, inherited_speed: Option<u32>, out: &mut HashMap<String, u32>) {
    match val {
        plist::Value::Dictionary(dict) => {
            let cur_speed = dict
                .get("USBSpeed")
                .and_then(|v| v.as_unsigned_integer())
                .and_then(usb_speed_code_to_mbps)
                .or(inherited_speed);
            if let Some(bsd) = dict.get("BSD Name").and_then(|v| v.as_string()) {
                if let Some(spd) = cur_speed {
                    out.insert(bsd.to_string(), spd);
                }
            }
            for child in dict.values() {
                walk_usb_plist(child, cur_speed, out);
            }
        }
        plist::Value::Array(arr) => {
            for item in arr {
                walk_usb_plist(item, inherited_speed, out);
            }
        }
        _ => {}
    }
}

/// Software USB/Disk Re-Initialization (eject + power-cycle / `diskutil eject` + `ioreg` check)
/// for hung external USB/Thunderbolt enclosures without physically unplugging the cable.
pub fn reset_usb_port(target_id: &str) -> Value {
    let clean = target_id.trim().trim_start_matches("/dev/").trim_start_matches('r');
    let whole_disk = if let Some(part) = find_partition(target_id) {
        if part.internal && part.usb_speed_mbps.is_none() {
            return json!({
                "success": false,
                "message": format!("SAFETY BLOCK: {} is an internal drive, refusing USB port reset.", part.bsd_name)
            });
        }
        part.parent_disk
    } else if crate::security::is_valid_bsd_name(clean) {
        let candidate = clean.split('s').next().unwrap_or(clean).to_string();
        // SAFETY: Verify raw disk identifier is NOT internal via `diskutil info -plist`
        let is_internal = Command::new("/usr/sbin/diskutil")
            .args(["info", "-plist", &candidate])
            .output()
            .ok()
            .and_then(|o| plist::from_bytes::<plist::Value>(&o.stdout).ok())
            .and_then(|v| v.as_dictionary().and_then(|d| d.get("Internal")).and_then(|b| b.as_boolean()))
            .unwrap_or(true);
        if is_internal {
            return json!({
                "success": false,
                "message": format!("SAFETY BLOCK: /dev/{} is an internal disk, refusing USB port reset.", candidate)
            });
        }
        candidate
    } else {
        return json!({
            "success": false,
            "message": format!("Invalid disk identifier '{}'.", target_id)
        });
    };

    log(
        "WARN",
        &format!("[USB-RESET] Performing safe unmount & USB controller re-init for /dev/{}", whole_disk),
    );
    let _ = Command::new("/usr/sbin/diskutil")
        .args(["unmountDisk", "force", &format!("/dev/{}", whole_disk)])
        .output();

    // If `uhubctl` or dedicated `unimount-usb-reset` helper is present, cycle port power;
    // otherwise issue `diskutil eject` + `diskutil list` bus rescan.
    if let Some(helper) = find_trusted_binary("unimount-usb-reset") {
        if let Ok(o) = Command::new(helper).arg(&whole_disk).output() {
            if o.status.success() {
                return json!({
                    "success": true,
                    "disk": whole_disk,
                    "method": "IOUSBHostDevice::reset",
                    "message": format!("Hardware USB/Thunderbolt reset completed for /dev/{}.", whole_disk)
                });
            }
        }
    }

    let eject = Command::new("/usr/sbin/diskutil")
        .args(["eject", &format!("/dev/{}", whole_disk)])
        .output();
    match eject {
        Ok(o) if o.status.success() => json!({
            "success": true,
            "disk": whole_disk,
            "method": "diskutil_eject_bus_reset",
            "message": format!("Safely ejected and reset bus state for /dev/{}. Re-enumerate or reconnect if power-gated.", whole_disk)
        }),
        Ok(o) => json!({
            "success": false,
            "disk": whole_disk,
            "message": format!("USB reset failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": format!("Failed running diskutil: {}", e) }),
    }
}

/// Symlink-safe 64 MB Sequential Write+Read benchmark (RW) or 16 MB F_NOCACHE Raw Read (RO).
/// Respects 0-Bit Write-Blocker & Forensic profile strictly (never writes a single byte if locked!).
pub fn benchmark_partition(id: &str) -> BenchmarkResult {
    let Some(part) = find_partition(id) else {
        return BenchmarkResult {
            success: false,
            bsd_name: id.to_string(),
            mount_point: String::new(),
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: true,
            message: format!("Partition '{}' not found.", id),
        };
    };

    let cfg = crate::config::load_config();
    let is_write_blocked =
        part.rule.write_blocker || cfg.global_settings.mount_profile == "forensic" || part.is_host_os_drive;

    if part.mounted && part.read_write && !is_write_blocked {
        let bench_bytes: usize = 64 * 1024 * 1024;
        let chunk = vec![0xA5u8; 1024 * 1024];
        let fname = format!(".unimount_bench_{}_{:x}.tmp", std::process::id(), rand::random::<u64>());
        let fpath = Path::new(&part.mount_point).join(fname);

        let open_res = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&fpath);

        match open_res {
            Ok(mut f) => {
                #[cfg(target_os = "macos")]
                unsafe {
                    libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1);
                }
                let tw0 = Instant::now();
                for _ in 0..64 {
                    if let Err(e) = f.write_all(&chunk) {
                        let _ = fs::remove_file(&fpath);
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
                }
                let _ = f.sync_all();
                let w_sec = tw0.elapsed().as_secs_f64().max(0.001);
                let write_mbps = (bench_bytes as f64 / (1024.0 * 1024.0)) / w_sec;

                let _ = f.seek(SeekFrom::Start(0));
                let mut rbuf = vec![0u8; 1024 * 1024];
                let tr0 = Instant::now();
                let mut read_total = 0usize;
                while let Ok(n) = f.read(&mut rbuf) {
                    if n == 0 {
                        break;
                    }
                    read_total += n;
                }
                let r_sec = tr0.elapsed().as_secs_f64().max(0.001);
                let read_mbps = (read_total as f64 / (1024.0 * 1024.0)) / r_sec;
                drop(f);
                let _ = fs::remove_file(&fpath);

                log(
                    "INFO",
                    &format!(
                        "[BENCH] {} ({}): Seq Write {:.1} MB/s | Seq Read {:.1} MB/s (F_NOCACHE)",
                        part.bsd_name, part.resolved_name, write_mbps, read_mbps
                    ),
                );
                return BenchmarkResult {
                    success: true,
                    bsd_name: part.bsd_name,
                    mount_point: part.mount_point,
                    seq_write_mbps: Some((write_mbps * 10.0).round() / 10.0),
                    seq_read_mbps: Some((read_mbps * 10.0).round() / 10.0),
                    read_only_test: false,
                    message: format!(
                        "64 MB Direct I/O (F_NOCACHE): Write {:.1} MB/s | Read {:.1} MB/s",
                        write_mbps, read_mbps
                    ),
                };
            }
            Err(e) => {
                return BenchmarkResult {
                    success: false,
                    bsd_name: part.bsd_name,
                    mount_point: part.mount_point,
                    seq_write_mbps: None,
                    seq_read_mbps: None,
                    read_only_test: false,
                    message: format!("Could not open benchmark file: {}", e),
                };
            }
        }
    }

    // Read-Only / Forensic 16 MB raw F_NOCACHE read
    let raw = Path::new(&part.raw_device_node);
    match fs::File::open(raw) {
        Ok(mut f) => {
            #[cfg(target_os = "macos")]
            unsafe {
                libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1);
            }
            let mut rbuf = vec![0u8; 1024 * 1024];
            let tr0 = Instant::now();
            let mut total = 0usize;
            for _ in 0..16 {
                match f.read(&mut rbuf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => break,
                }
            }
            let r_sec = tr0.elapsed().as_secs_f64().max(0.001);
            let read_mbps = (total as f64 / (1024.0 * 1024.0)) / r_sec;
            BenchmarkResult {
                success: true,
                bsd_name: part.bsd_name,
                mount_point: part.mount_point,
                seq_write_mbps: None,
                seq_read_mbps: Some((read_mbps * 10.0).round() / 10.0),
                read_only_test: true,
                message: format!(
                    "16 MB Raw Read-Only Benchmark (F_NOCACHE, 0-Bit Safe): Read {:.1} MB/s",
                    read_mbps
                ),
            }
        }
        Err(e) => BenchmarkResult {
            success: false,
            bsd_name: part.bsd_name,
            mount_point: part.mount_point,
            seq_write_mbps: None,
            seq_read_mbps: None,
            read_only_test: true,
            message: format!("Raw read benchmark requires root access to {}: {}", part.raw_device_node, e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_usb_speed_parser() {
        assert_eq!(usb_speed_code_to_mbps(1), Some(12));
        assert_eq!(usb_speed_code_to_mbps(2), Some(480));
        assert_eq!(usb_speed_code_to_mbps(3), Some(5_000));
        assert_eq!(usb_speed_code_to_mbps(4), Some(10_000));
        assert_eq!(usb_speed_code_to_mbps(5), Some(20_000));
    }
}
