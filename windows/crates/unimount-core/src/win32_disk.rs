//! Windows Native Disk, GPT/MBR Partition, S.M.A.R.T., and Raw Superblock Scanner
//!
//! Fast-path: Direct Win32 `DeviceIoControl` (`IOCTL_DISK_GET_DRIVE_LAYOUT_EX` +
//! `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` + `FindFirstVolumeW` + `GetDiskFreeSpaceExW`)
//! for <15ms scanning on both 32-bit x86 and 64-bit x64 (GPT & MBR disks!).
//! Fallback: PowerShell Storage CIM when running unprivileged (non-Admin).

use crate::config::load_config;
use crate::engines::{detect_engines, find_bin, is_elevated, is_process_running_pid};
use crate::logging::{log, system_data_dir};
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::{
    classify_gpt_type_guid, is_ignored_gpt_kind, is_ignored_mbr_type, is_system_partition,
    pick_available_drive_letter, resolve_engine_badge, resolve_volume_name,
    should_exclude_partition_from_index, GptPartitionKind, MIN_LISTABLE_SIZE_BYTES,
};
use crate::security::{extract_drive_root_letter, hidden_command};
use crate::superblock::{inspect_superblock_reader, SuperblockInfo};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::process::Stdio;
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
    if let Ok(mut c) = RAW_SB_CACHE.lock() {
        c.clear();
    }
}

#[derive(Debug, Clone)]
struct RawPartitionRow {
    disk_number: u32,
    partition_number: u32,
    offset: Option<u64>,
    size: u64,
    guid: Option<String>,
    gpt_type: Option<String>,
    part_type: String,
    drive_letter: Option<String>,
    access_paths: Vec<String>,
    is_read_only: bool,
    file_system: Option<String>,
    fs_label: Option<String>,
    size_remaining: u64,
    bus_type: String,
    volume_guid: String,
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
        let out = hidden_command("powershell.exe")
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

/// Fast Native Win32 IOCTL Scanner (GPT + MBR, Multi-Extent Dynamic Disks, BusType, 32-bit & 64-bit)
#[cfg(windows)]
fn scan_rows_via_win32_ioctl() -> Option<Vec<RawPartitionRow>> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
        GetDriveTypeW, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{SetThreadErrorMode, SEM_FAILCRITICALERRORS};
    use windows_sys::Win32::System::Ioctl::{
        DRIVE_LAYOUT_INFORMATION_EX, IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
        IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX, PARTITION_STYLE_GPT,
        PARTITION_STYLE_MBR, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
        VOLUME_DISK_EXTENTS,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // Immutable Win32 ABI constants (winnt.h / winioctl.h)
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    #[derive(Clone, Default)]
    struct VolMeta {
        volume_guid: String,
        mount_paths: Vec<String>,
        drive_letter: Option<String>,
        fs_name: Option<String>,
        label: Option<String>,
        free_bytes: u64,
        total_bytes: u64,
        extent_length: u64,
        bus_type: String,
        read_only: bool,
    }

    // 1. Enumerate all Windows Volumes and map every extent (DiskNumber, StartingOffset) -> VolMeta
    let mut vol_by_extent: HashMap<(u32, u64), VolMeta> = HashMap::new();
    unsafe {
        let mut old_err_mode: u32 = 0;
        let _ = SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut old_err_mode);

        let mut vol_buf = [0u16; 512];
        let h_find = FindFirstVolumeW(vol_buf.as_mut_ptr(), vol_buf.len() as u32);
        if h_find != INVALID_HANDLE_VALUE {
            loop {
                let len = vol_buf.iter().position(|&c| c == 0).unwrap_or(0);
                let vol_guid = String::from_utf16_lossy(&vol_buf[..len]);
                let vol_no_slash = vol_guid.trim_end_matches('\\');
                let mut open_w: Vec<u16> = OsStr::new(vol_no_slash).encode_wide().collect();
                open_w.push(0);

                let h_vol = CreateFileW(
                    open_w.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if h_vol != INVALID_HANDLE_VALUE {
                    // 8-byte aligned buffer supporting up to 32 extents (Dynamic Disks / Storage Spaces)
                    let mut ext_buf = vec![0u64; 128];
                    let mut returned: u32 = 0;
                    let ok_ext = DeviceIoControl(
                        h_vol,
                        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                        std::ptr::null(),
                        0,
                        ext_buf.as_mut_ptr() as *mut _,
                        (ext_buf.len() * std::mem::size_of::<u64>()) as u32,
                        &mut returned,
                        std::ptr::null_mut(),
                    );
                    CloseHandle(h_vol);

                    if ok_ext != 0 && (returned as usize) >= std::mem::size_of::<VOLUME_DISK_EXTENTS>() {
                        let extents = &*(ext_buf.as_ptr() as *const VOLUME_DISK_EXTENTS);
                        let ext_count = (extents.NumberOfDiskExtents as usize).min(32);
                        if ext_count >= 1 {
                            let mut paths_buf = vec![0u16; 1024];
                            let mut paths_len: u32 = 0;
                            let mut mount_paths = Vec::new();
                            let mut drive_letter = None;
                            if GetVolumePathNamesForVolumeNameW(
                                vol_buf.as_ptr(),
                                paths_buf.as_mut_ptr(),
                                paths_buf.len() as u32,
                                &mut paths_len,
                            ) != 0
                            {
                                let mut idx = 0;
                                while idx < paths_buf.len() && paths_buf[idx] != 0 {
                                    let end = paths_buf[idx..]
                                        .iter()
                                        .position(|&c| c == 0)
                                        .map(|p| idx + p)
                                        .unwrap_or(paths_buf.len());
                                    let mp = String::from_utf16_lossy(&paths_buf[idx..end]);
                                    if let Some(ch) = extract_drive_root_letter(&mp) {
                                        drive_letter = Some(ch.to_string());
                                    }
                                    mount_paths.push(mp);
                                    idx = end + 1;
                                }
                            }

                            let mut label_buf = [0u16; 256];
                            let mut fs_buf = [0u16; 64];
                            let mut fs_flags: u32 = 0;
                            let mut fs_name = None;
                            let mut label = None;
                            let mut read_only = false;
                            if GetVolumeInformationW(
                                vol_buf.as_ptr(),
                                label_buf.as_mut_ptr(),
                                label_buf.len() as u32,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                &mut fs_flags,
                                fs_buf.as_mut_ptr(),
                                fs_buf.len() as u32,
                            ) != 0
                            {
                                let l_end = label_buf.iter().position(|&c| c == 0).unwrap_or(0);
                                let f_end = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
                                let l_s = String::from_utf16_lossy(&label_buf[..l_end]);
                                let f_s = String::from_utf16_lossy(&fs_buf[..f_end]);
                                if !l_s.is_empty() {
                                    label = Some(l_s);
                                }
                                if !f_s.is_empty() {
                                    fs_name = Some(f_s);
                                }
                                read_only = (fs_flags & FILE_READ_ONLY_VOLUME) != 0;
                            }

                            let mut free_avail: u64 = 0;
                            let mut total_bytes: u64 = 0;
                            let mut total_free: u64 = 0;
                            let _ = GetDiskFreeSpaceExW(
                                vol_buf.as_ptr(),
                                &mut free_avail,
                                &mut total_bytes,
                                &mut total_free,
                            );

                            let bus_type = match GetDriveTypeW(vol_buf.as_ptr()) {
                                2 => "USB".to_string(),
                                5 => "Optical".to_string(),
                                4 => "Network".to_string(),
                                _ => "Internal".to_string(),
                            };

                            let ext_ptr = extents.Extents.as_ptr();
                            for ei in 0..ext_count {
                                let ext = &*ext_ptr.add(ei);
                                let meta = VolMeta {
                                    volume_guid: vol_guid.clone(),
                                    mount_paths: mount_paths.clone(),
                                    drive_letter: drive_letter.clone(),
                                    fs_name: fs_name.clone(),
                                    label: label.clone(),
                                    free_bytes: total_free,
                                    total_bytes,
                                    extent_length: ext.ExtentLength.max(0) as u64,
                                    bus_type: bus_type.clone(),
                                    read_only,
                                };
                                vol_by_extent
                                    .insert((ext.DiskNumber, ext.StartingOffset as u64), meta);
                            }
                        }
                    }
                }

                if FindNextVolumeW(h_find, vol_buf.as_mut_ptr(), vol_buf.len() as u32) == 0 {
                    break;
                }
            }
            FindVolumeClose(h_find);
        }

        let _ = SetThreadErrorMode(old_err_mode, std::ptr::null_mut());
    }

    // 2. Scan PhysicalDrive0..PhysicalDrive31 using IOCTL_DISK_GET_DRIVE_LAYOUT_EX + BusType (requires elevation)
    let mut rows = Vec::new();
    let mut found_any_disk = false;

    if is_elevated() {
        for disk_num in 0..32u32 {
        let dev_str = format!(r"\\.\PhysicalDrive{}", disk_num);
        let mut dev_w: Vec<u16> = OsStr::new(&dev_str).encode_wide().collect();
        dev_w.push(0);

        unsafe {
            let h_disk = CreateFileW(
                dev_w.as_ptr(),
                0x8000_0000, // GENERIC_READ
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h_disk == INVALID_HANDLE_VALUE {
                continue;
            }
            found_any_disk = true;

            // Detect real Storage BusType (USB, SD, NVMe, SATA, etc.)
            let mut bus_type_str = "Internal".to_string();
            let query = STORAGE_PROPERTY_QUERY {
                PropertyId: 0, // StorageDeviceProperty
                QueryType: 0,  // PropertyStandardQuery
                AdditionalParameters: [0],
            };
            let mut desc_buf = [0u8; 512];
            let mut desc_ret: u32 = 0;
            if DeviceIoControl(
                h_disk,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const _,
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                desc_buf.as_mut_ptr() as *mut _,
                desc_buf.len() as u32,
                &mut desc_ret,
                std::ptr::null_mut(),
            ) != 0
                && (desc_ret as usize) >= std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>()
            {
                let desc = &*(desc_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR);
                bus_type_str = match desc.BusType {
                    7 => "USB".to_string(),
                    12 | 13 => "SD".to_string(),
                    17 => "NVMe".to_string(),
                    11 => "SATA".to_string(),
                    10 => "SAS".to_string(),
                    9 => "iSCSI".to_string(),
                    8 => "RAID".to_string(),
                    _ => "Internal".to_string(),
                };
            }

            // 8-byte aligned buffer large enough for 128 GPT partitions (32 KB, safe on x86/x64/ARM64!)
            let mut raw_buf = vec![0u64; 4096];
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                h_disk,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                std::ptr::null(),
                0,
                raw_buf.as_mut_ptr() as *mut _,
                (raw_buf.len() * std::mem::size_of::<u64>()) as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            CloseHandle(h_disk);

            if ok == 0 || (returned as usize) < std::mem::size_of::<DRIVE_LAYOUT_INFORMATION_EX>() {
                continue;
            }

            let layout = &*(raw_buf.as_ptr() as *const DRIVE_LAYOUT_INFORMATION_EX);
            let count = (layout.PartitionCount as usize).min(128);
            let entries_ptr = layout.PartitionEntry.as_ptr();

            for i in 0..count {
                let pe: &PARTITION_INFORMATION_EX = &*entries_ptr.add(i);
                if pe.PartitionNumber == 0 || pe.PartitionLength <= 0 {
                    continue;
                }
                let start_off = pe.StartingOffset as u64;
                let size_bytes = pe.PartitionLength as u64;
                let vol = vol_by_extent.get(&(disk_num, start_off)).cloned().unwrap_or_default();

                let (guid, gpt_type, part_type, gpt_ro) = if pe.PartitionStyle == PARTITION_STYLE_GPT {
                    let gpt = &pe.Anonymous.Gpt;
                    let pid = format_win_guid(&gpt.PartitionId);
                    let ptype = format_win_guid(&gpt.PartitionType);
                    let name_end = gpt.Name.iter().position(|&c| c == 0).unwrap_or(gpt.Name.len());
                    let pname = String::from_utf16_lossy(&gpt.Name[..name_end]);
                    // GPT Attribute bit 60 = GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY
                    let is_ro = (gpt.Attributes & (1u64 << 60)) != 0;
                    (Some(pid), Some(ptype), pname, is_ro)
                } else if pe.PartitionStyle == PARTITION_STYLE_MBR {
                    let mbr = &pe.Anonymous.Mbr;
                    // Skip empty entries, MBR Extended/Protective containers, EFI, Recovery/Reserved, and Swap
                    if is_ignored_mbr_type(mbr.PartitionType) {
                        continue;
                    }
                    let synthetic_id =
                        format!("MBR-D{:02}-P{:02}-{:012X}", disk_num, pe.PartitionNumber, start_off);
                    (Some(synthetic_id), None, format!("MBR_0x{:02X}", mbr.PartitionType), false)
                } else {
                    continue;
                };

                rows.push(RawPartitionRow {
                    disk_number: disk_num,
                    partition_number: pe.PartitionNumber,
                    offset: Some(start_off),
                    size: size_bytes,
                    guid,
                    gpt_type,
                    part_type,
                    drive_letter: vol.drive_letter,
                    access_paths: vol.mount_paths,
                    is_read_only: gpt_ro || vol.read_only,
                    file_system: vol.fs_name,
                    fs_label: vol.label,
                    size_remaining: vol.free_bytes,
                    bus_type: bus_type_str.clone(),
                    volume_guid: vol.volume_guid,
                });
            }
        }
    }
    }

    if found_any_disk {
        return Some(rows);
    }

    // 3. Non-elevated portable fallback: synthesize mounted partitions from Win32 volume extents
    if vol_by_extent.is_empty() {
        return None;
    }
    let mut sorted_vols: Vec<_> = vol_by_extent.into_iter().collect();
    sorted_vols.sort_by_key(|((disk_num, off), _)| (*disk_num, *off));
    let mut part_counters: HashMap<u32, u32> = HashMap::new();

    for ((disk_num, start_off), meta) in sorted_vols {
        let size = meta.extent_length.max(meta.total_bytes);
        if size == 0 && meta.drive_letter.is_none() && meta.mount_paths.is_empty() {
            continue;
        }
        let counter = part_counters.entry(disk_num).or_insert(0);
        *counter += 1;
        let pnum = *counter;

        let trimmed_guid = meta
            .volume_guid
            .trim_start_matches(r"\\?\Volume{")
            .trim_end_matches(r"}\")
            .trim_end_matches('}')
            .to_uppercase();
        let guid = if trimmed_guid.len() >= 32 {
            trimmed_guid
        } else {
            format!("WINVOL-D{:02}-P{:02}-{:012X}", disk_num, pnum, start_off)
        };

        rows.push(RawPartitionRow {
            disk_number: disk_num,
            partition_number: pnum,
            offset: Some(start_off),
            size,
            guid: Some(guid),
            gpt_type: None,
            part_type: String::new(),
            drive_letter: meta.drive_letter,
            access_paths: meta.mount_paths,
            is_read_only: meta.read_only,
            file_system: meta.fs_name,
            fs_label: meta.label,
            size_remaining: meta.free_bytes,
            bus_type: if meta.bus_type.is_empty() {
                "Internal".to_string()
            } else {
                meta.bus_type
            },
            volume_guid: meta.volume_guid,
        });
    }

    Some(rows)
}

#[cfg(windows)]
fn format_win_guid(g: &windows_sys::core::GUID) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

#[cfg(not(windows))]
fn scan_rows_via_win32_ioctl() -> Option<Vec<RawPartitionRow>> {
    None
}

fn scan_rows_via_powershell() -> Vec<RawPartitionRow> {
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

    let ps_rows: Vec<PsPartitionRow> = run_powershell_json(ps)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    ps_rows
        .into_iter()
        .map(|r| RawPartitionRow {
            disk_number: r.disk_number,
            partition_number: r.partition_number,
            offset: r.offset,
            size: r.size.unwrap_or(0),
            guid: r.guid,
            gpt_type: r.gpt_type,
            part_type: r.part_type.unwrap_or_default(),
            drive_letter: r.drive_letter,
            access_paths: r.access_paths.unwrap_or_default(),
            is_read_only: r.is_read_only.unwrap_or(false),
            file_system: r.file_system,
            fs_label: r.fs_label,
            size_remaining: r.size_remaining.unwrap_or(0),
            bus_type: r.bus_type.unwrap_or_else(|| "Unknown".to_string()),
            volume_guid: r.volume_guid.unwrap_or_default(),
        })
        .collect()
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

/// Fast (<2ms) Native Win32 S.M.A.R.T. temperature probe via `IOCTL_STORAGE_QUERY_PROPERTY`
/// (`StorageDeviceTemperatureProperty`, ID 14) with non-blocking optional `smartctl.exe` cache.
pub fn fetch_smart_telemetry() -> HashMap<u32, SmartTelemetry> {
    if let Ok(guard) = SMART_CACHE.lock() {
        if let Some((at, map)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(60) {
                return map.clone();
            }
        }
    }

    let mut map: HashMap<u32, SmartTelemetry> = HashMap::new();

    #[cfg(windows)]
    if is_elevated() {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        use windows_sys::Win32::System::Ioctl::{
            IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY, STORAGE_TEMPERATURE_DATA_DESCRIPTOR,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;

        for disk_num in 0..16u32 {
            let dev_str = format!(r"\\.\PhysicalDrive{}", disk_num);
            let dev_w: Vec<u16> = OsStr::new(&dev_str).encode_wide().chain(std::iter::once(0)).collect();
            unsafe {
                let h = CreateFileW(
                    dev_w.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if h == INVALID_HANDLE_VALUE {
                    continue;
                }
                let query = STORAGE_PROPERTY_QUERY {
                    PropertyId: 14, // StorageDeviceTemperatureProperty
                    QueryType: 0,   // PropertyStandardQuery
                    AdditionalParameters: [0],
                };
                let mut temp_buf = [0u8; 256];
                let mut ret: u32 = 0;
                if DeviceIoControl(
                    h,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    &query as *const _ as *const _,
                    std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                    temp_buf.as_mut_ptr() as *mut _,
                    temp_buf.len() as u32,
                    &mut ret,
                    std::ptr::null_mut(),
                ) != 0
                    && (ret as usize) >= std::mem::size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>()
                {
                    let desc = &*(temp_buf.as_ptr() as *const STORAGE_TEMPERATURE_DATA_DESCRIPTOR);
                    let temp = desc.TemperatureInfo[0].Temperature as i32;
                    let crit = desc.CriticalTemperature as i32;
                    if temp > 0 && temp < 120 {
                        let health = if crit > 0 && temp >= crit {
                            Some("Warning".to_string())
                        } else {
                            Some("Healthy".to_string())
                        };
                        map.insert(disk_num, SmartTelemetry { temp_c: Some(temp), health });
                    }
                }
                CloseHandle(h);
            }
        }
    }

    if map.is_empty() && !is_elevated() {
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
    }

    if let Some(smartctl) = find_bin(&["smartctl.exe"], &[]) {
        for (disk_num, entry) in map.iter_mut() {
            if entry.temp_c.is_none() {
                if let Ok(out) = hidden_command(&smartctl)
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
                            if let Some(passed) =
                                v.pointer("/smart_status/passed").and_then(|x| x.as_bool())
                            {
                                entry.health =
                                    Some(if passed { "Healthy" } else { "Warning" }.to_string());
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

pub fn host_system_drive_prefix() -> String {
    std::env::var("SystemDrive")
        .ok()
        .map(|s| s.trim().trim_end_matches('\\').to_uppercase())
        .filter(|s| s.len() >= 2 && s.as_bytes()[1] == b':')
        .unwrap_or_else(|| "C:".to_string())
}

pub fn host_system_drive_letter() -> char {
    host_system_drive_prefix()
        .chars()
        .next()
        .unwrap_or('C')
        .to_ascii_uppercase()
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

/// Check if a physical disk is currently marked Offline in Windows (`IOCTL_DISK_GET_DISK_ATTRIBUTES`).
pub fn is_disk_offline(disk_number: u32) -> bool {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;

        #[repr(C)]
        struct GetDiskAttributes {
            version: u32,
            reserved1: u32,
            attributes: u64,
        }
        const IOCTL_DISK_GET_DISK_ATTRIBUTES: u32 = 0x0007_00F0;
        const DISK_ATTRIBUTE_OFFLINE: u64 = 0x0000_0000_0000_0001;

        let dev_str = format!(r"\\.\PhysicalDrive{}", disk_number);
        let mut dev_w: Vec<u16> = OsStr::new(&dev_str).encode_wide().collect();
        dev_w.push(0);
        unsafe {
            let h = CreateFileW(
                dev_w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut attrs = GetDiskAttributes {
                version: std::mem::size_of::<GetDiskAttributes>() as u32,
                reserved1: 0,
                attributes: 0,
            };
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                h,
                IOCTL_DISK_GET_DISK_ATTRIBUTES,
                std::ptr::null(),
                0,
                &mut attrs as *mut _ as *mut _,
                std::mem::size_of::<GetDiskAttributes>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            CloseHandle(h);
            return ok != 0 && (attrs.attributes & DISK_ATTRIBUTE_OFFLINE) != 0;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = disk_number;
        false
    }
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

    // Fast Win32 IOCTL path first (<15ms, GPT & MBR, 32-bit & 64-bit), fallback to PowerShell CIM
    let raw_rows = scan_rows_via_win32_ioctl().unwrap_or_else(scan_rows_via_powershell);
    let mut partitions = Vec::new();

    for row in raw_rows {
        let bsd_name = format!("disk{}p{}", row.disk_number, row.partition_number);
        let gpt_type_str = row.gpt_type.clone().unwrap_or_default();
        let gpt_kind = classify_gpt_type_guid(&gpt_type_str);

        if is_ignored_gpt_kind(gpt_kind) {
            continue;
        }

        let size_bytes = row.size;
        let drive_letter_mount = row
            .drive_letter
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|l| format!("{}:\\", l.trim().to_uppercase()));
        let folder_mount = row
            .access_paths
            .iter()
            .find(|p| !p.starts_with(r"\\?\") && p.len() > 3)
            .cloned();
        let mount_point = drive_letter_mount
            .clone()
            .or(folder_mount)
            .unwrap_or_default();
        let is_mounted = !mount_point.is_empty();
        let sys_letter = host_system_drive_letter();
        let is_host_os = is_mounted && extract_drive_root_letter(&mount_point) == Some(sys_letter);

        if size_bytes < MIN_LISTABLE_SIZE_BYTES && !is_host_os {
            continue;
        }

        let mbr_type_byte = row
            .part_type
            .strip_prefix("MBR_0x")
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());

        let raw_sb = row
            .offset
            .and_then(|off| inspect_raw_superblock_at_offset(row.disk_number, off));

        let fs_from_win = row
            .file_system
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let win_recognizes_native = matches!(
            fs_from_win.as_str(),
            "ntfs" | "refs" | "exfat" | "fat32" | "fat16" | "fat" | "cdfs" | "udf"
        );

        let detected_fs = if let Some(ref sb) = raw_sb {
            // If Windows already unlocked & mounted BitLocker (e.g. Win11 C:\ Device Encryption),
            // preserve the real filesystem ("ntfs") instead of misclassifying as locked "bitlocker"!
            if sb.fs == "bitlocker" && win_recognizes_native {
                if fs_from_win == "fat" {
                    "fat16".to_string()
                } else {
                    fs_from_win.clone()
                }
            } else {
                sb.fs.clone()
            }
        } else if !fs_from_win.is_empty() && fs_from_win != "unknown" && fs_from_win != "raw" {
            fs_from_win.clone()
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
                _ => {
                    let pt = row.part_type.to_lowercase();
                    if pt == "mbr_0x83" {
                        "ext4".to_string()
                    } else if pt == "mbr_0x07" {
                        "ntfs".to_string()
                    } else if pt == "mbr_0x0b" || pt == "mbr_0x0c" {
                        "fat32".to_string()
                    } else if pt == "mbr_0xa5" {
                        "ufs".to_string()
                    } else {
                        pt
                    }
                }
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
        let content_type = row.part_type.clone();
        // Do not treat synthetic MBR type tags (`MBR_0x07`) as a GPT partition name
        let gpt_name = if content_type.starts_with("MBR_") {
            String::new()
        } else {
            content_type.clone()
        };

        if should_exclude_partition_from_index(
            size_bytes,
            is_host_os,
            gpt_kind,
            mbr_type_byte,
            &content_type,
            &gpt_name,
            &fs_label,
            &detected_fs,
        ) {
            continue;
        }

        let rule = cfg
            .partition_rules
            .get(&gpt_uuid)
            .cloned()
            .unwrap_or_else(|| PartitionRule::default_for(&gpt_uuid, &detected_fs));

        let naming = resolve_volume_name(&fs_label, &gpt_name, &detected_fs, &bsd_name, Some(&rule));
        let is_ro = row.is_read_only || rule.write_blocker;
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
        let still_locked_crypto = matches!(
            detected_fs.as_str(),
            "bitlocker" | "luks" | "luks2" | "veracrypt" | "filevault"
        );
        let encrypted = still_locked_crypto;
        let encryption_type = if still_locked_crypto {
            raw_sb
                .as_ref()
                .and_then(|s| s.encryption_type.clone())
                .or_else(|| Some(detected_fs.clone()))
        } else {
            raw_sb.as_ref().and_then(|s| s.encryption_type.clone())
        };

        let bus = row.bus_type.to_lowercase();
        let internal = !matches!(bus.as_str(), "usb" | "sd" | "mmc");
        let sys_drive = host_system_drive_prefix();
        let display_name = if is_host_os && fs_label.is_empty() && rule.custom_name.is_empty() {
            format!("Windows_OS ({})", sys_drive)
        } else {
            naming.resolved_name
        };

        partitions.push(PartitionInfo {
            bsd_name: bsd_name.clone(),
            device_node: format!(r"\\.\PhysicalDrive{}", row.disk_number),
            disk_number: row.disk_number,
            partition_number: row.partition_number,
            volume_guid_path: row.volume_guid,
            gpt_uuid: gpt_uuid.clone(),
            volume_uuid: gpt_uuid,
            engine_label: resolve_engine_badge(&detected_fs, driver_used.as_deref(), whpx_active),
            filesystem: detected_fs,
            fs_label: fs_label.clone(),
            gpt_name: gpt_name.clone(),
            content_type: content_type.clone(),
            size_bytes,
            free_bytes: row.size_remaining,
            internal,
            mounted: is_mounted,
            mount_point,
            read_write: is_rw,
            read_only: is_mounted && !is_rw,
            driver: driver_used,
            smart_temp_c: smart.temp_c,
            smart_health: smart.health,
            is_system_partition: is_system_partition(gpt_kind, &content_type, &gpt_name, &fs_label),
            is_host_os_drive: is_host_os,
            apple_ro_trap: false,
            superblock_state: raw_sb
                .as_ref()
                .map(|s| s.state.clone())
                .unwrap_or_else(|| "clean".to_string()),
            encrypted,
            encryption_type,
            resolved_name: display_name,
            target_mount_point: target_mp,
            naming_source: if is_host_os {
                "Windows Active System Drive".to_string()
            } else {
                naming.source
            },
            rule,
        });
    }

    // Merge active WinFsp user-mode & WHPX Micro-Linux Bridge tracked mounts so they report
    // `mounted = true`, accurate `mount_point`, and can be cleanly unmounted via UI/CLI!
    merge_user_mode_and_whpx_mounts(&mut partitions);

    if let Ok(mut guard) = PARTITIONS_CACHE.lock() {
        *guard = Some((Instant::now(), partitions.clone()));
    }
    partitions
}

fn merge_user_mode_and_whpx_mounts(partitions: &mut [PartitionInfo]) {
    #[derive(Deserialize)]
    struct WinFspRec {
        gpt_uuid: String,
        bsd_name: String,
        drive_letter: String,
        pid: u32,
        engine: String,
        #[serde(default)]
        mode: Option<String>,
    }

    #[derive(Deserialize)]
    struct WhpxRec {
        #[serde(default)]
        device: String,
        #[serde(default)]
        partition: u32,
        #[serde(default, alias = "drive_letter")]
        mount_point: String,
        #[serde(default)]
        mode: String,
        #[serde(default)]
        qemu_pid: u32,
    }

    let winfsp_path = system_data_dir().join("winfsp_mounts.json");
    if let Ok(raw) = std::fs::read_to_string(&winfsp_path) {
        if let Ok(recs) = serde_json::from_str::<Vec<WinFspRec>>(&raw) {
            for r in recs {
                if r.pid > 0 && !is_process_running_pid(r.pid) {
                    continue;
                }
                if let Some(p) = partitions.iter_mut().find(|p| {
                    !p.is_host_os_drive
                        && (p.gpt_uuid.eq_ignore_ascii_case(&r.gpt_uuid)
                            || p.bsd_name.eq_ignore_ascii_case(&r.bsd_name))
                }) {
                    let is_ro = r.mode.as_deref() != Some("rw") || p.rule.write_blocker;
                    p.mounted = true;
                    p.mount_point = r.drive_letter.clone();
                    p.read_only = is_ro;
                    p.read_write = !is_ro;
                    p.driver = Some(r.engine.clone());
                    p.engine_label = resolve_engine_badge(&p.filesystem, Some(&r.engine), false);
                }
            }
        }
    }

    let whpx_path = system_data_dir().join("whpx_mounts.json");
    if let Ok(raw) = std::fs::read_to_string(&whpx_path) {
        if let Ok(recs) = serde_json::from_str::<Vec<WhpxRec>>(&raw) {
            for r in recs {
                if r.qemu_pid > 0 && !is_process_running_pid(r.qemu_pid) {
                    continue;
                }
                if r.mount_point.trim().is_empty() {
                    continue;
                }
                if let Some(p) = partitions.iter_mut().find(|p| {
                    !p.is_host_os_drive
                        && p.device_node.eq_ignore_ascii_case(&r.device)
                        && (r.partition == 0 || p.partition_number == r.partition)
                }) {
                    let is_ro = !r.mode.eq_ignore_ascii_case("rw") || p.rule.write_blocker;
                    p.mounted = true;
                    p.mount_point = r.mount_point.clone();
                    p.read_only = is_ro;
                    p.read_write = !is_ro;
                    p.driver = Some("whpx_bridge".to_string());
                    p.engine_label = "WHPX-VM".to_string();
                }
            }
        }
    }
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

/// Set or clear Windows Kernel Read-Only Attribute on BOTH GPT and MBR partitions/volumes
pub fn set_partition_readonly_attr(part: &PartitionInfo, readonly: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }
    if part.is_host_os_drive
        || extract_drive_root_letter(&part.mount_point) == Some(host_system_drive_letter())
    {
        return Err("DILINDUNGI: Atribut Read-Only tidak boleh diubah pada drive sistem Windows.".to_string());
    }
    let attr_val = if readonly { "$true" } else { "$false" };
    let ps = format!(
        "Set-Partition -DiskNumber {} -PartitionNumber {} -IsReadOnly {} -ErrorAction Stop",
        part.disk_number, part.partition_number, attr_val
    );
    if let Ok(out) = hidden_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
    {
        if out.status.success() {
            log(
                "INFO",
                &format!(
                    "[WRITE-BLOCKER] Kernel Read-Only attribute on {} set to {}",
                    part.bsd_name, readonly
                ),
            );
            return Ok(());
        }
    }

    // Fallback for MBR partitions / volumes via diskpart attributes volume (ONLY root drive letter or Volume GUID!)
    let dp_target = if let Some(letter) = extract_drive_root_letter(&part.mount_point) {
        Some(letter.to_string())
    } else if !part.volume_guid_path.trim().is_empty() {
        Some(part.volume_guid_path.trim().to_string())
    } else {
        None
    };

    if let Some(target_vol) = dp_target {
        let verb = if readonly { "set" } else { "clear" };
        let script = format!(
            "select volume {}\nattributes volume {} readonly\nexit\n",
            target_vol, verb
        );
        if let Ok(mut child) = hidden_command("diskpart.exe")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(script.as_bytes());
            }
            if child.wait().map(|s| s.success()).unwrap_or(false) {
                log(
                    "INFO",
                    &format!(
                        "[WRITE-BLOCKER] MBR Volume Read-Only on {} set to {} via diskpart",
                        part.bsd_name, readonly
                    ),
                );
                return Ok(());
            }
        }
    }

    Err(format!(
        "Gagal mengubah atribut Read-Only kernel Windows pada {}",
        part.bsd_name
    ))
}
