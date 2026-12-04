//! Windows Native Disk, GPT Partition, S.M.A.R.T., and Raw Superblock Scanner
//!
//! Uses Windows Storage CIM/WMI (`Get-Disk`, `Get-Partition`, `Get-Volume`,
//! `Get-StorageReliabilityCounter`) + direct Win32 raw device superblock reading
//! (`\\.\PhysicalDriveN` at partition StartingOffset) so even partitions unrecognized
//! by Windows (EXT2/3/4, Btrfs, XFS, F2FS, FreeBSD UFS2, Haiku BFS, APFS, LUKS2)
//! are accurately classified and bound to their permanent GPT Partition GUID.

use crate::config::load_config;
use crate::engines::{detect_engines, find_bin, is_elevated};
use crate::logging::log;
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::{
    classify_gpt_type_guid, is_ignored_gpt_kind, is_system_partition, pick_available_drive_letter,
    resolve_engine_badge, resolve_volume_name, GptPartitionKind, MIN_LISTABLE_SIZE_BYTES,
};
use crate::superblock::{inspect_superblock_reader, SuperblockInfo};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static PARTITIONS_CACHE: Lazy<Mutex<Option<(Instant, Vec<PartitionInfo>)>>> =
    Lazy::new(|| Mutex::new(None));
static SMART_CACHE: Lazy<Mutex<Option<(Instant, HashMap<u32, SmartTelemetry>)>>> =
    Lazy::new(|| Mutex::new(None));
static RAW_SB_CACHE: Lazy<Mutex<HashMap<String, (Instant, Option<SuperblockInfo>)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, Default)]
pub struct SmartTelemetry {
    pub temp_c: Option<i32>,
    pub health: Option<String>,
}

pub fn invalidate_status_cache() {
    if let Ok(mut c) = PARTITIONS_CACHE.lock() {
        *c = None;
    }
}

#[derive(Debug, Deserialize)]
struct PsPartitionRow {
    #[serde(rename = "DiskNumber")]
    disk_number: u32,
    #[serde(rename = "PartitionNumber")]
    partition_number: u32,
    #[serde(rename = "Offset")]
    offset: Option<u64>,
    #[serde(rename = "Size")]
    size: Option<u64>,
    #[serde(rename = "Guid")]
    guid: Option<String>,
    #[serde(rename = "GptType")]
    gpt_type: Option<String>,
    #[serde(rename = "Type")]
    part_type: Option<String>,
    #[serde(rename = "DriveLetter")]
    drive_letter: Option<String>,
    #[serde(rename = "AccessPaths")]
    access_paths: Option<Vec<String>>,
    #[serde(rename = "IsReadOnly")]
    is_read_only: Option<bool>,
    #[serde(rename = "FileSystem")]
    file_system: Option<String>,
    #[serde(rename = "FileSystemLabel")]
    fs_label: Option<String>,
    #[serde(rename = "SizeRemaining")]
    size_remaining: Option<u64>,
    #[serde(rename = "BusType")]
    bus_type: Option<String>,
    #[serde(rename = "VolumeGuid")]
    volume_guid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PsSmartRow {
    #[serde(rename = "DeviceId")]
    device_id: Option<String>,
    #[serde(rename = "Temperature")]
    temperature: Option<i32>,
    #[serde(rename = "HealthStatus")]
    health_status: Option<String>,
}

fn run_powershell_json(script: &str) -> Option<String> {
    #[cfg(windows)]
    {
        let out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = script;
        None
    }
}

/// Probe raw superblock on `\\.\PhysicalDriveN` at exact partition byte offset (requires Admin/SYSTEM)
pub fn inspect_raw_superblock_at_offset(disk_number: u32, byte_offset: u64) -> Option<SuperblockInfo> {
    if !cfg!(windows) || !is_elevated() {
        return None;
    }

    let cache_key = format!("disk{}@{}", disk_number, byte_offset);
    if let Ok(guard) = RAW_SB_CACHE.lock() {
        if let Some((at, data)) = guard.get(&cache_key) {
            if at.elapsed() < Duration::from_secs(300) {
                return data.clone();
            }
        }
    }

    let path = format!(r"\\.\PhysicalDrive{}", disk_number);
    let result = (|| -> Option<SuperblockInfo> {
        let mut f = OpenOptions::new().read(true).open(&path).ok()?;
        f.seek(SeekFrom::Start(byte_offset)).ok()?;
        // Wrap offset so inspect_superblock_reader seeks relative to partition start
        let mut slice_reader = OffsetReader {
            inner: f,
            base: byte_offset,
            pos: 0,
        };
        inspect_superblock_reader(&mut slice_reader)
    })();

    if let Ok(mut guard) = RAW_SB_CACHE.lock() {
        guard.insert(cache_key, (Instant::now(), result.clone()));
    }
    result
}

struct OffsetReader<F> {
    inner: F,
    base: u64,
    pos: u64,
}

impl<F: std::io::Read + Seek> std::io::Read for OffsetReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<F: Seek> Seek for OffsetReader<F> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::Current(delta) => {
                if delta >= 0 {
                    self.pos.saturating_add(delta as u64)
                } else {
                    self.pos.saturating_sub((-delta) as u64)
                }
            }
            SeekFrom::End(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "SeekFrom::End unsupported on raw physical disk slice",
                ))
            }
        };
        self.inner.seek(SeekFrom::Start(self.base + target))?;
        self.pos = target;
        Ok(self.pos)
    }
}

/// Native Windows S.M.A.R.T. temperature & health probe via `MSFT_StorageReliabilityCounter`
/// with optional `smartctl.exe` fallback (zero dependency required for NVMe/SATA SSDs).
pub fn fetch_smart_telemetry() -> HashMap<u32, SmartTelemetry> {
    if let Ok(guard) = SMART_CACHE.lock() {
        if let Some((at, map)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(60) {
                return map.clone();
            }
        }
    }

    let mut map: HashMap<u32, SmartTelemetry> = HashMap::new();

    let ps = r#"
$res = @()
Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
  $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
  $res += [PSCustomObject]@{
    DeviceId = [string]$_.DeviceId
    Temperature = if ($rel -and $rel.Temperature -gt 0 -and $rel.Temperature -lt 120) { [int]$rel.Temperature } else { $null }
    HealthStatus = [string]$_.HealthStatus
  }
}
if ($res.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($res) -Compress }
"#;

    if let Some(json_str) = run_powershell_json(ps) {
        if let Ok(rows) = serde_json::from_str::<Vec<PsSmartRow>>(&json_str) {
            for r in rows {
                if let Some(id_str) = r.device_id {
                    if let Ok(disk_num) = id_str.trim().parse::<u32>() {
                        map.insert(
                            disk_num,
                            SmartTelemetry {
                                temp_c: r.temperature,
                                health: r.health_status.filter(|s| !s.is_empty()),
                            },
                        );
                    }
                }
            }
        }
    }

    // Optional smartctl.exe fallback if WMI returned no temperature
    if let Some(smartctl) = find_bin(&["smartctl.exe"], &[r"C:\Program Files\smartmontools\bin"]) {
        for (disk_num, entry) in map.iter_mut() {
            if entry.temp_c.is_none() {
                if let Ok(out) = Command::new(&smartctl)
                    .args(["-A", "-H", "-j", &format!("/dev/pd{}", disk_num)])
                    .output()
                {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                        if let Some(t) = v.pointer("/temperature/current").and_then(|x| x.as_i64()) {
                            if t > 0 && t < 120 {
                                entry.temp_c = Some(t as i32);
                            }
                        }
                        if entry.health.is_none() {
                            if let Some(passed) = v.pointer("/smart_status/passed").and_then(|x| x.as_bool()) {
                                entry.health = Some(if passed { "Healthy" } else { "Warning" }.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(mut guard) = SMART_CACHE.lock() {
        *guard = Some((Instant::now(), map.clone()));
    }
    map
}

pub fn used_drive_letters() -> Vec<char> {
    let mut used = Vec::new();
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if (mask & (1 << i)) != 0 {
                used.push((b'A' + i as u8) as char);
            }
        }
    }
    used
}

pub fn scan_partitions(force_refresh: bool) -> Vec<PartitionInfo> {
    if !force_refresh {
        if let Ok(guard) = PARTITIONS_CACHE.lock() {
            if let Some((at, list)) = guard.as_ref() {
                if at.elapsed() < Duration::from_secs(5) {
                    return list.clone();
                }
            }
        }
    }

    let cfg = load_config();
    let smart_map = fetch_smart_telemetry();
    let engines = detect_engines(false);
    let whpx_active = engines
        .pointer("/hvf_bridge_engine/whpx_available")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let used_letters = used_drive_letters();

    let ps = r#"
$diskMap = @{}
Get-Disk -ErrorAction SilentlyContinue | ForEach-Object { $diskMap[$_.Number] = [string]$_.BusType }
$rows = @()
Get-Partition -ErrorAction SilentlyContinue | ForEach-Object {
  $p = $_
  $vol = $null
  try { $vol = $p | Get-Volume -ErrorAction SilentlyContinue } catch {}
  $dl = if ($p.DriveLetter -and [int][char]$p.DriveLetter -gt 0) { [string]$p.DriveLetter } else { $null }
  $vguid = ''
  if ($p.AccessPaths) {
    foreach ($ap in $p.AccessPaths) {
      if ($ap -like '\\?\Volume*') { $vguid = $ap; break }
    }
  }
  $rows += [PSCustomObject]@{
    DiskNumber = [int]$p.DiskNumber
    PartitionNumber = [int]$p.PartitionNumber
    Offset = [uint64]$p.Offset
    Size = [uint64]$p.Size
    Guid = if ($p.Guid) { [string]$p.Guid } else { $null }
    GptType = if ($p.GptType) { [string]$p.GptType } else { $null }
    Type = [string]$p.Type
    DriveLetter = $dl
    AccessPaths = @($p.AccessPaths)
    IsReadOnly = [bool]$p.IsReadOnly
    FileSystem = if ($vol -and $vol.FileSystemType) { [string]$vol.FileSystemType } else { $null }
    FileSystemLabel = if ($vol -and $vol.FileSystemLabel) { [string]$vol.FileSystemLabel } else { $null }
    SizeRemaining = if ($vol -and $vol.SizeRemaining -ne $null) { [uint64]$vol.SizeRemaining } else { 0 }
    BusType = if ($diskMap.ContainsKey($p.DiskNumber)) { $diskMap[$p.DiskNumber] } else { 'Unknown' }
    VolumeGuid = $vguid
  }
}
if ($rows.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($rows) -Compress }
"#;

    let raw_rows: Vec<PsPartitionRow> = run_powershell_json(ps)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut partitions = Vec::new();

    for row in raw_rows {
        let bsd_name = format!("disk{}p{}", row.disk_number, row.partition_number);
        let gpt_type_str = row.gpt_type.clone().unwrap_or_default();
        let gpt_kind = classify_gpt_type_guid(&gpt_type_str);

        if is_ignored_gpt_kind(gpt_kind) {
            continue;
        }

        let size_bytes = row.size.unwrap_or(0);
        let drive_letter_mount = row
            .drive_letter
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|l| format!("{}:\\", l.trim().to_uppercase()));
        let folder_mount = row
            .access_paths
            .as_ref()
            .and_then(|aps| {
                aps.iter()
                    .find(|p| !p.starts_with(r"\\?\") && p.len() > 3)
                    .cloned()
            });
        let mount_point = drive_letter_mount
            .clone()
            .or(folder_mount)
            .unwrap_or_default();
        let is_mounted = !mount_point.is_empty();

        // Filter out tiny firmware/MSR slices (<2GB) unless currently mounted
        if size_bytes < MIN_LISTABLE_SIZE_BYTES && !is_mounted {
            continue;
        }

        let raw_sb = row
            .offset
            .and_then(|off| inspect_raw_superblock_at_offset(row.disk_number, off));

        let fs_from_win = row
            .file_system
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase();

        let detected_fs = if let Some(ref sb) = raw_sb {
            sb.fs.clone()
        } else if !fs_from_win.is_empty() && fs_from_win != "unknown" && fs_from_win != "raw" {
            fs_from_win
        } else {
            match gpt_kind {
                GptPartitionKind::LinuxFs
                | GptPartitionKind::LinuxRootX86
                | GptPartitionKind::LinuxRootX8664
                | GptPartitionKind::LinuxHome => "ext4".to_string(),
                GptPartitionKind::Zfs | GptPartitionKind::ZfsFreeBsd => "zfs".to_string(),
                GptPartitionKind::UfsFreeBsd => "ufs".to_string(),
                GptPartitionKind::BfsHaiku => "bfs".to_string(),
                GptPartitionKind::Apfs => "apfs".to_string(),
                GptPartitionKind::HfsPlus => "hfs+".to_string(),
                GptPartitionKind::MsBasicData => "ntfs".to_string(),
                _ => row
                    .part_type
                    .as_deref()
                    .unwrap_or("unknown")
                    .to_lowercase(),
            }
        };

        let gpt_uuid = row
            .guid
            .as_deref()
            .map(|g| g.trim().trim_start_matches('{').trim_end_matches('}').to_uppercase())
            .filter(|g| !g.is_empty())
            .unwrap_or_else(|| bsd_name.clone());

        let fs_label = raw_sb
            .as_ref()
            .and_then(|s| s.label.clone())
            .or_else(|| row.fs_label.clone())
            .unwrap_or_default();
        let content_type = row.part_type.clone().unwrap_or_default();
        let gpt_name = content_type.clone();

        let rule = cfg
            .partition_rules
            .get(&gpt_uuid)
            .cloned()
            .unwrap_or_else(|| PartitionRule::default_for(&gpt_uuid, &detected_fs));

        let naming = resolve_volume_name(&fs_label, &gpt_name, &detected_fs, &bsd_name, Some(&rule));
        let is_ro = row.is_read_only.unwrap_or(false) || rule.write_blocker;
        let is_rw = is_mounted && !is_ro;
        let driver_used = if is_mounted {
            Some(
                if matches!(detected_fs.as_str(), "ntfs" | "exfat" | "fat32" | "refs") {
                    "native".to_string()
                } else if detected_fs == "btrfs" {
                    "winbtrfs".to_string()
                } else if detected_fs == "zfs" {
                    "zfs".to_string()
                } else {
                    "winfsp".to_string()
                },
            )
        } else {
            None
        };

        let target_mp = if !mount_point.is_empty() {
            mount_point.clone()
        } else {
            pick_available_drive_letter(&used_letters, rule.drive_letter.as_deref())
        };

        let smart = smart_map.get(&row.disk_number).cloned().unwrap_or_default();
        let encrypted = raw_sb.as_ref().map(|s| s.encrypted).unwrap_or(false)
            || matches!(detected_fs.as_str(), "bitlocker" | "luks" | "luks2" | "veracrypt");
        let encryption_type = raw_sb
            .as_ref()
            .and_then(|s| s.encryption_type.clone())
            .or_else(|| {
                if encrypted {
                    Some(detected_fs.clone())
                } else {
                    None
                }
            });

        let bus = row.bus_type.as_deref().unwrap_or("").to_lowercase();
        let internal = !matches!(bus.as_str(), "usb" | "sd" | "mmc");

        partitions.push(PartitionInfo {
            bsd_name: bsd_name.clone(),
            device_node: format!(r"\\.\PhysicalDrive{}", row.disk_number),
            disk_number: row.disk_number,
            partition_number: row.partition_number,
            volume_guid_path: row.volume_guid.unwrap_or_default(),
            gpt_uuid: gpt_uuid.clone(),
            volume_uuid: gpt_uuid,
            engine_label: resolve_engine_badge(&detected_fs, driver_used.as_deref(), whpx_active),
            filesystem: detected_fs,
            fs_label: fs_label.clone(),
            gpt_name: gpt_name.clone(),
            content_type: content_type.clone(),
            size_bytes,
            free_bytes: row.size_remaining.unwrap_or(0),
            internal,
            mounted: is_mounted,
            mount_point,
            read_write: is_rw,
            read_only: is_mounted && !is_rw,
            driver: driver_used,
            smart_temp_c: smart.temp_c,
            smart_health: smart.health,
            is_system_partition: is_system_partition(gpt_kind, &content_type, &gpt_name, &fs_label),
            apple_ro_trap: false,
            superblock_state: raw_sb
                .as_ref()
                .map(|s| s.state.clone())
                .unwrap_or_else(|| "clean".to_string()),
            encrypted,
            encryption_type,
            resolved_name: naming.resolved_name,
            target_mount_point: target_mp,
            naming_source: naming.source,
            rule,
        });
    }

    if let Ok(mut guard) = PARTITIONS_CACHE.lock() {
        *guard = Some((Instant::now(), partitions.clone()));
    }
    partitions
}

pub fn find_partition(query: &str, force_refresh: bool) -> Option<PartitionInfo> {
    let q = query
        .trim()
        .trim_start_matches(r"\\.\")
        .trim_end_matches('\\');
    if q.is_empty() {
        return None;
    }
    let parts = scan_partitions(force_refresh);
    parts.into_iter().find(|p| {
        p.gpt_uuid.eq_ignore_ascii_case(q)
            || p.bsd_name.eq_ignore_ascii_case(q)
            || p.resolved_name.eq_ignore_ascii_case(q)
            || p.fs_label.eq_ignore_ascii_case(q)
            || p.mount_point.trim_end_matches('\\').eq_ignore_ascii_case(q)
    })
}

/// Set or clear Windows Kernel Read-Only Attribute on a partition/volume (Forensic 0-Bit Write-Blocker)
pub fn set_partition_readonly_attr(part: &PartitionInfo, readonly: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }
    let attr_val = if readonly { "$true" } else { "$false" };
    let ps = format!(
        "Set-Partition -DiskNumber {} -PartitionNumber {} -IsReadOnly {} -ErrorAction Stop",
        part.disk_number, part.partition_number, attr_val
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
        .map_err(|e| format!("Failed invoking Set-Partition: {}", e))?;

    if out.status.success() {
        log(
            "INFO",
            &format!(
                "[WRITE-BLOCKER] Kernel Read-Only attribute on {} set to {}",
                part.bsd_name, readonly
            ),
        );
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("Gagal mengubah atribut Read-Only kernel Windows: {}", err))
    }
}

