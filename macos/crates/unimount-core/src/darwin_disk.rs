//! Native Darwin Disk & Partition Discovery
//!
//! Uses `diskutil list -plist` parsed directly in Rust via the `plist` crate (zero `plutil`
//! subprocesses!), `ioreg -c IOMedia -r` for GPT Partition UUID/Type/Name metadata,
//! `/sbin/mount` + `df -k` for live mount points and free bytes, raw `F_NOCACHE` superblock
//! inspection, and `telemetry` SMART + USB link speed bottleneck detection.
//!
//! Fixes the Ruby v1.0 bug that blindly skipped `disk1s*` — instead inspects `APFSPhysicalStores`
//! and `Content` flags accurately so secondary physical drives on `disk1` are always discovered.

use crate::config::load_config;
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::{
    apple_boot_protection_reason, classify_gpt_type_guid, is_system_partition,
    resolve_collision_safe_mount_point, resolve_engine_badge, resolve_volume_name,
    should_exclude_partition_from_index, GptPartitionKind,
};
use crate::platform_probe::get_platform_capabilities;
use crate::superblock::{inspect_block_device, SuperblockInfo};
use crate::telemetry::{fetch_disk_smart_map, fetch_usb_speed_map};
use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ActiveMount {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default)]
struct IoMediaMeta {
    gpt_uuid: String,
    gpt_name: String,
    content_guid: String,
    internal: bool,
}

type PartCacheEntry = Option<(Instant, Vec<PartitionInfo>)>;
type SbCacheMap = HashMap<String, (Instant, Option<SuperblockInfo>)>;

static PART_CACHE: Lazy<Mutex<PartCacheEntry>> = Lazy::new(|| Mutex::new(None));
static SB_CACHE: Lazy<Mutex<SbCacheMap>> = Lazy::new(|| Mutex::new(HashMap::new()));

pub fn invalidate_partition_cache() {
    if let Ok(mut g) = PART_CACHE.lock() {
        *g = None;
    }
    if let Ok(mut sb) = SB_CACHE.lock() {
        sb.clear();
    }
}

pub fn fetch_active_mounts() -> HashMap<String, ActiveMount> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("/sbin/mount").output() else {
        return map;
    };
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines() {
        // Format: `/dev/disk0s5 on /Volumes/KALI (fuse2fs, local, ...)`
        // or `ntfs://disk2s1 on /Volumes/WIN (macfuse, ...)`
        // or `localhost:/... on /Volumes/EXT (nfs, ...)` (FUSE-T)
        let Some((dev_part, rest)) = line.split_once(" on ") else {
            continue;
        };
        let Some((mp_part, opts_part)) = rest.rsplit_once(" (") else {
            continue;
        };
        let opts_clean = opts_part.trim_end_matches(')');
        let mut opts = opts_clean.split(',').map(|s| s.trim());
        let fs_type = opts.next().unwrap_or("").to_lowercase();
        let read_only = opts_clean
            .split(',')
            .any(|o| o.trim().eq_ignore_ascii_case("read-only"));

        let dev = dev_part.trim().to_string();
        let mp = mp_part.trim().to_string();
        // Normalize `/dev/disk2s1`, `ntfs://disk2s1`, `fuse2fs://disk2s1`, `fuse-ufs://disk2s1`
        let bsd = dev
            .trim_start_matches("/dev/")
            .trim_start_matches("ntfs://")
            .trim_start_matches("fuse2fs://")
            .trim_start_matches("fuse-ufs://")
            .to_string();
        let entry = ActiveMount {
            device: dev.clone(),
            mount_point: mp.clone(),
            fs_type,
            read_only,
        };
        map.insert(bsd, entry.clone());
        map.insert(dev, entry.clone());
        if !mp.is_empty() {
            map.insert(format!("mp:{}", mp), entry);
        }
    }
    map
}

/// Direct Darwin `statvfs(2)` query for available bytes on a mount point (immune to spaces in `df`).
fn free_bytes_for_mount_point(mp: &str) -> u64 {
    if mp.is_empty() {
        return 0;
    }
    let Ok(cpath) = std::ffi::CString::new(mp) else {
        return 0;
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc == 0 {
        (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
    } else {
        0
    }
}

fn fetch_df_free_bytes() -> HashMap<String, u64> {
    HashMap::new()
}

fn fetch_iomedia_metadata() -> HashMap<String, IoMediaMeta> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("/usr/sbin/ioreg")
        .args(["-c", "IOMedia", "-r", "-a"])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    if let Ok(val) = plist::from_bytes::<plist::Value>(&out.stdout) {
        walk_iomedia_plist(&val, &mut map);
    }
    map
}

fn walk_iomedia_plist(val: &plist::Value, out: &mut HashMap<String, IoMediaMeta>) {
    match val {
        plist::Value::Dictionary(dict) => {
            if let Some(bsd) = dict.get("BSD Name").and_then(|v| v.as_string()) {
                let uuid = dict
                    .get("UUID")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string();
                let name = dict
                    .get("IORegistryEntryName")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string();
                let content = dict
                    .get("Content")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .to_string();
                let removable = dict
                    .get("Removable")
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false);
                out.insert(
                    bsd.to_string(),
                    IoMediaMeta {
                        gpt_uuid: uuid,
                        gpt_name: name,
                        content_guid: content,
                        internal: !removable,
                    },
                );
            }
            for child in dict.values() {
                walk_iomedia_plist(child, out);
            }
        }
        plist::Value::Array(arr) => {
            for item in arr {
                walk_iomedia_plist(item, out);
            }
        }
        _ => {}
    }
}

fn cached_superblock(bsd: &str) -> Option<SuperblockInfo> {
    if let Ok(g) = SB_CACHE.lock() {
        if let Some((ts, ref sb)) = g.get(bsd) {
            if ts.elapsed() < Duration::from_secs(300) {
                return sb.clone();
            }
        }
    }
    let raw_dev = format!("/dev/r{}", bsd);
    let sb = inspect_block_device(Path::new(&raw_dev));
    if let Ok(mut g) = SB_CACHE.lock() {
        g.insert(bsd.to_string(), (Instant::now(), sb.clone()));
    }
    sb
}

fn parse_disk_and_part_nums(bsd: &str) -> (u32, u32, String) {
    let clean = bsd.trim_start_matches("disk");
    if let Some((d, p)) = clean.split_once('s') {
        let dn = d.parse::<u32>().unwrap_or(0);
        let pn = p.split('s').next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
        (dn, pn, format!("disk{}", dn))
    } else {
        let dn = clean.parse::<u32>().unwrap_or(0);
        (dn, 0, format!("disk{}", dn))
    }
}

pub fn list_partitions(force_refresh: bool) -> Vec<PartitionInfo> {
    if !force_refresh {
        if let Ok(g) = PART_CACHE.lock() {
            if let Some((ts, ref cached)) = *g {
                if ts.elapsed() < Duration::from_secs(5) {
                    return cached.clone();
                }
            }
        }
    }

    let cfg = load_config();
    let caps = get_platform_capabilities(false);
    let active_mounts = fetch_active_mounts();
    let df_free = fetch_df_free_bytes();
    let io_meta = fetch_iomedia_metadata();
    let smart_map = fetch_disk_smart_map();
    let usb_map = fetch_usb_speed_map();

    let mut occupied_mounts: HashSet<String> = active_mounts
        .values()
        .map(|m| m.mount_point.clone())
        .collect();

    let mut parts = Vec::new();
    let Ok(out) = Command::new("/usr/sbin/diskutil")
        .args(["list", "-plist"])
        .output()
    else {
        return parts;
    };
    let Ok(plist_val) = plist::from_bytes::<plist::Value>(&out.stdout) else {
        return parts;
    };
    let Some(root_dict) = plist_val.as_dictionary() else {
        return parts;
    };
    let Some(all_disks) = root_dict
        .get("AllDisksAndPartitions")
        .and_then(|v| v.as_array())
    else {
        return parts;
    };

    for disk_val in all_disks {
        let Some(disk_dict) = disk_val.as_dictionary() else {
            continue;
        };
        // Skip synthesized APFS container virtual disks accurately (fixes Ruby `disk1s*` bug!)
        if disk_dict.contains_key("APFSPhysicalStores") || disk_dict.contains_key("APFSVolumes") {
            continue;
        }
        let whole_bsd = disk_dict
            .get("DeviceIdentifier")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        let Some(partitions_arr) = disk_dict.get("Partitions").and_then(|v| v.as_array()) else {
            continue;
        };

        for p_val in partitions_arr {
            let Some(p_dict) = p_val.as_dictionary() else {
                continue;
            };
            let bsd = p_dict
                .get("DeviceIdentifier")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            if bsd.is_empty() {
                continue;
            }
            let content_type = p_dict
                .get("Content")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let size_bytes = p_dict
                .get("Size")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0);
            let vol_name = p_dict
                .get("VolumeName")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let vol_uuid = p_dict
                .get("VolumeUUID")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let disk_uuid = p_dict
                .get("DiskUUID")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();

            let iom = io_meta.get(&bsd);
            let gpt_uuid = if !disk_uuid.is_empty() {
                disk_uuid
            } else if let Some(m) = iom {
                if !m.gpt_uuid.is_empty() {
                    m.gpt_uuid.clone()
                } else {
                    bsd.clone()
                }
            } else {
                bsd.clone()
            };
            let gpt_name = iom.map(|m| m.gpt_name.clone()).unwrap_or_default();
            let content_guid = iom
                .map(|m| m.content_guid.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&content_type);
            let gpt_kind = classify_gpt_type_guid(content_guid);

            let plist_mp = p_dict
                .get("MountPoint")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let active = active_mounts.get(&bsd).or_else(|| {
                if !plist_mp.is_empty() {
                    active_mounts.get(&format!("mp:{}", plist_mp))
                } else {
                    None
                }
            });
            let mounted = active.is_some();
            let mount_point = active
                .map(|a| a.mount_point.clone())
                .or_else(|| (!plist_mp.is_empty()).then(|| plist_mp.to_string()))
                .unwrap_or_default();

            let is_host_os = mount_point == "/" || mount_point.starts_with("/System/Volumes/");
            let protection_reason = apple_boot_protection_reason(
                gpt_kind,
                &content_type,
                &gpt_name,
                &vol_name,
            )
            .map(|s| s.to_string())
            .or_else(|| {
                if is_host_os {
                    Some("Active macOS System Volume".to_string())
                } else if caps.is_opencore && (gpt_kind == GptPartitionKind::Efi || content_type == "EFI") {
                    Some("OpenCore Hackintosh EFI/OC Guard".to_string())
                } else {
                    None
                }
            });

            // Raw superblock probe (cached 300s) for non-APFS/non-EFI candidates
            let sb = if !matches!(gpt_kind, GptPartitionKind::Efi | GptPartitionKind::Apfs | GptPartitionKind::ApfsIsc) {
                cached_superblock(&bsd)
            } else {
                None
            };

            let detected_fs = if let Some(ref s) = sb {
                s.fs.clone()
            } else if let Some(a) = active {
                match a.fs_type.as_str() {
                    "ntfs" | "ntfs-3g" => "ntfs".to_string(),
                    "lifs" => {
                        // macOS 14+ UserFS (`lifs`) serves exFAT, FAT32, and NTFS; check content type
                        let ct_low = content_type.to_lowercase();
                        if ct_low.contains("exfat") {
                            "exfat".to_string()
                        } else if ct_low.contains("fat") || ct_low.contains("dos") {
                            "fat32".to_string()
                        } else {
                            "ntfs".to_string()
                        }
                    }
                    "msdos" => "fat32".to_string(),
                    "exfat" => "exfat".to_string(),
                    "hfs" => "hfs+".to_string(),
                    "apfs" => "apfs".to_string(),
                    other => other.to_string(),
                }
            } else {
                match gpt_kind {
                    GptPartitionKind::LinuxFs
                    | GptPartitionKind::LinuxRootX86
                    | GptPartitionKind::LinuxRootX8664
                    | GptPartitionKind::LinuxRootArm64
                    | GptPartitionKind::LinuxHome => "ext4".to_string(),
                    GptPartitionKind::MsBasicData => "ntfs".to_string(),
                    GptPartitionKind::UfsFreeBsd => "ufs".to_string(),
                    GptPartitionKind::Zfs | GptPartitionKind::ZfsFreeBsd => "zfs".to_string(),
                    GptPartitionKind::BfsHaiku => "bfs".to_string(),
                    GptPartitionKind::HfsPlus => "hfs+".to_string(),
                    GptPartitionKind::Apfs => "apfs".to_string(),
                    _ => content_type.to_lowercase(),
                }
            };

            if should_exclude_partition_from_index(
                size_bytes,
                mounted,
                is_host_os,
                gpt_kind,
                &content_type,
                &gpt_name,
                &vol_name,
                &detected_fs,
            ) {
                continue;
            }

            let fs_label = sb
                .as_ref()
                .and_then(|s| s.label.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| vol_name.clone());

            let rule = cfg
                .partition_rules
                .get(&gpt_uuid)
                .cloned()
                .unwrap_or_else(|| PartitionRule::default_for(&gpt_uuid, &detected_fs));

            let resolved = resolve_volume_name(&fs_label, &gpt_name, &detected_fs, &bsd, Some(&rule));
            let target_mp = if mounted && !mount_point.is_empty() {
                Path::new(&mount_point).to_path_buf()
            } else {
                let mp = resolve_collision_safe_mount_point(
                    Path::new("/Volumes"),
                    &resolved.resolved_name,
                    &bsd,
                    &occupied_mounts,
                );
                occupied_mounts.insert(mp.to_string_lossy().to_string());
                mp
            };

            let (disk_num, part_num, parent_disk) = parse_disk_and_part_nums(&bsd);
            let parent_key = if !whole_bsd.is_empty() {
                whole_bsd.to_string()
            } else {
                parent_disk.clone()
            };

            let driver = active.map(|a| a.fs_type.clone());
            let read_only = active.map(|a| a.read_only).unwrap_or(false);
            let read_write = mounted && !read_only;
            let apple_ro_trap = mounted
                && read_only
                && detected_fs == "ntfs"
                && driver.as_deref().map(|d| d == "lifs" || d == "ntfs").unwrap_or(false);

            let smart = smart_map.get(&parent_key);
            let usb_spd = usb_map.get(&parent_key).or_else(|| usb_map.get(&bsd)).copied();
            let usb_bottleneck = usb_spd
                .map(|spd| spd <= 480 && size_bytes >= 64 * 1024 * 1024 * 1024)
                .unwrap_or(false);
            let free_bytes = if mounted {
                free_bytes_for_mount_point(&mount_point)
            } else {
                0
            };
            let _ = &df_free;

            let is_sys = is_system_partition(gpt_kind, &content_type, &gpt_name, &fs_label);
            let internal = if usb_spd.is_some() {
                false
            } else {
                iom.map(|m| m.internal).unwrap_or(true)
            };

            let encrypted = sb.as_ref().map(|s| s.encrypted).unwrap_or(false)
                || matches!(detected_fs.as_str(), "luks" | "luks2" | "bitlocker" | "veracrypt");
            let encryption_type = sb
                .as_ref()
                .and_then(|s| s.encryption_type.clone())
                .or_else(|| encrypted.then(|| detected_fs.clone()));

            let sb_state = sb
                .as_ref()
                .map(|s| s.state.clone())
                .unwrap_or_else(|| "unknown".to_string());

            let sibling_os_root = if !is_host_os && mounted && !mount_point.is_empty() {
                crate::ufs2::detect_sibling_os_root(&mount_point).map(|s| s.to_string())
            } else {
                None
            };
            parts.push(PartitionInfo {
                bsd_name: bsd.clone(),
                device_node: format!("/dev/{}", bsd),
                raw_device_node: format!("/dev/r{}", bsd),
                parent_disk: parent_key,
                disk_number: disk_num,
                partition_number: part_num,
                gpt_uuid,
                volume_uuid: vol_uuid,
                filesystem: detected_fs.clone(),
                fs_label,
                gpt_name,
                content_type,
                size_bytes,
                free_bytes,
                internal,
                mounted,
                mount_point,
                read_write,
                read_only,
                driver: driver.clone(),
                engine_label: resolve_engine_badge(&detected_fs, driver.as_deref()),
                smart_temp_c: smart.and_then(|s| s.temp_c),
                smart_health: smart.and_then(|s| s.health.clone()),
                usb_speed_mbps: usb_spd,
                usb_bottleneck,
                is_system_partition: is_sys,
                is_host_os_drive: is_host_os || protection_reason.is_some(),
                sibling_os_root,
                protection_reason,
                apple_ro_trap,
                superblock_state: sb_state,
                encrypted,
                encryption_type,
                resolved_name: resolved.resolved_name,
                target_mount_point: target_mp.to_string_lossy().to_string(),
                naming_source: resolved.source,
                rule,
            });
        }
    }

    if let Ok(mut g) = PART_CACHE.lock() {
        *g = Some((Instant::now(), parts.clone()));
    }
    parts
}

/// Resolve a partition by GPT UUID, BSD name (`disk0s5` or `/dev/disk0s5`),
/// mount point (`/Volumes/KALI`), resolved name, or filesystem label.
pub fn find_partition(query: &str) -> Option<PartitionInfo> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    let clean_dev = q.trim_start_matches("/dev/").trim_start_matches('r');
    let clean_vol = q.trim_start_matches("/Volumes/");
    let parts = list_partitions(false);
    parts.into_iter().find(|p| {
        p.gpt_uuid.eq_ignore_ascii_case(q)
            || p.bsd_name.eq_ignore_ascii_case(clean_dev)
            || p.device_node.eq_ignore_ascii_case(q)
            || (!p.mount_point.is_empty() && p.mount_point == q)
            || p.resolved_name.eq_ignore_ascii_case(clean_vol)
            || (!p.fs_label.is_empty() && p.fs_label.eq_ignore_ascii_case(clean_vol))
    })
}
