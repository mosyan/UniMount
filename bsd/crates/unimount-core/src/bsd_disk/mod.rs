//! Multi-BSD Block Device & Partition Discovery
//!
//! Supports FreeBSD (and derivatives: GhostBSD, NomadBSD, HardenedBSD, MidnightBSD),
//! NetBSD (`dkctl` wedges + `gpt` + `disklabel`), OpenBSD (`disklabel` DUID + `bioctl`),
//! and DragonFly BSD (`kern.disks` + `disklabel64` + `HAMMER2`).

pub mod dragonfly;
pub mod freebsd;
pub mod netbsd;
pub mod openbsd;

use crate::config::load_config;
use crate::models::{PartitionInfo, PartitionRule};
use crate::naming::{
    allocate_mount_point, classify_gpt_type_guid, engine_badge_for, is_ignored_gpt_kind,
    resolve_volume_name, GptPartitionKind, MIN_LISTABLE_SIZE_BYTES,
};
use crate::superblock::inspect_superblock;
use crate::{detect_bsd_flavor, BsdFlavor};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;

#[derive(Debug, Clone)]
pub struct ActiveMount {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: String,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct RawBsdPart {
    pub bsd_name: String,
    pub device_node: String,
    pub parent_disk: String,
    pub disk_number: u32,
    pub partition_number: u32,
    pub volume_guid_path: String,
    pub gpt_uuid: String,
    pub gpt_type_guid: String,
    pub gpt_name: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub internal: bool,
    pub duid: Option<String>,
    pub geom_class: Option<String>,
    pub wedge_name: Option<String>,
}

/// Query free bytes on a mounted filesystem via POSIX `statvfs(2)`.
pub fn statvfs_free_bytes(mount_point: &str) -> u64 {
    let Ok(c_path) = CString::new(mount_point) else {
        return 0;
    };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut st) == 0 {
            (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
        } else {
            0
        }
    }
}

/// Parse `/sbin/mount -p` or `mount` output into active mount records.
/// Handles mount points containing spaces (e.g. `/media/WINDOWS 11`, `/media/HAIKU OS`).
pub fn parse_mount_output(raw: &str) -> HashMap<String, ActiveMount> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Standard BSD `mount` format (OpenBSD/NetBSD): `<dev> on <mp> type <fstype> (<opts>)`
        if let Some((dev_part, rest)) = trimmed.split_once(" on ") {
            if let Some((mp_part, type_part)) = rest.split_once(" type ") {
                let (fs_type, opts) = if let Some((fs_s, opt_s)) = type_part.split_once(" (") {
                    (fs_s.trim().to_string(), opt_s.trim_end_matches(')').to_string())
                } else {
                    (type_part.trim().to_string(), String::new())
                };
                let ro = opts.split(',').any(|o| o.trim() == "read-only" || o.trim() == "ro");
                let dev = dev_part.trim().to_string();
                let rec = ActiveMount {
                    device: dev.clone(),
                    mount_point: mp_part.trim().to_string(),
                    fs_type,
                    options: opts,
                    read_only: ro,
                };
                map.insert(dev, rec);
                continue;
            }
        }
        // `mount -p` format (FreeBSD/DragonFly): `<dev>\t<mp (may contain spaces)>\t<fstype>\t<opts>\t<dump>\t<pass>`
        // Parse from ends so spaces inside `<mp>` are preserved intact!
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() >= 6 {
            let dev = tokens[0].to_string();
            let opts = tokens[tokens.len() - 3].to_string();
            let fs_type = tokens[tokens.len() - 4].to_string();
            // Reconstruct mount point between `dev` and `fs_type`
            let after_dev = trimmed[dev.len()..].trim_start();
            let tail_pat = format!("{}\t{}", fs_type, opts);
            let mp = if let Some(idx) = after_dev.rfind(&tail_pat) {
                after_dev[..idx].trim().to_string()
            } else {
                tokens[1..tokens.len() - 4].join(" ")
            };
            let ro = opts.split(',').any(|o| o.trim() == "ro");
            let rec = ActiveMount {
                device: dev.clone(),
                mount_point: mp,
                fs_type,
                options: opts,
                read_only: ro,
            };
            // Store by device AND (for `/dev/fuse`) also by `fuse:<mount_point>` so multiple FUSE mounts don't overwrite each other!
            if dev == "/dev/fuse" {
                map.insert(format!("fuse:{}", rec.mount_point), rec);
            } else {
                map.insert(dev, rec);
            }
        }
    }
    map
}

pub fn get_active_mounts() -> HashMap<String, ActiveMount> {
    if let Ok(out) = std::process::Command::new("/sbin/mount").arg("-p").output() {
        if out.status.success() {
            let parsed = parse_mount_output(&String::from_utf8_lossy(&out.stdout));
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    if let Ok(out) = std::process::Command::new("/sbin/mount").output() {
        if out.status.success() {
            return parse_mount_output(&String::from_utf8_lossy(&out.stdout));
        }
    }
    HashMap::new()
}

pub fn scan_partitions() -> Vec<PartitionInfo> {
    let flavor = detect_bsd_flavor();
    let (raw_parts, host_backing_devs) = match flavor {
        BsdFlavor::NetBsd => netbsd::collect_raw_partitions(),
        BsdFlavor::OpenBsd => openbsd::collect_raw_partitions(),
        BsdFlavor::DragonFlyBsd => dragonfly::collect_raw_partitions(),
        _ => freebsd::collect_raw_partitions(),
    };

    let cfg = load_config();
    let mounts = get_active_mounts();
    let mut used_mount_points: HashSet<String> = mounts
        .values()
        .map(|m| m.mount_point.clone())
        .collect();

    let mut out = Vec::new();
    for raw in raw_parts {
        let mut active = mounts
            .get(&raw.device_node)
            .or_else(|| {
                if !raw.volume_guid_path.is_empty() {
                    mounts.get(&raw.volume_guid_path)
                } else {
                    None
                }
            })
            .or_else(|| {
                // Match `/dev/fuse` mounts (e.g. apfs-fuse mounted at `/media/<bsd_name>` or `/media/<gpt_name>`)
                mounts.values().find(|m| {
                    m.device == "/dev/fuse"
                        && (m.mount_point.ends_with(&format!("/{}", raw.bsd_name))
                            || m.mount_point.ends_with(&format!("_{}", raw.bsd_name))
                            || (!raw.gpt_name.is_empty()
                                && m.mount_point.ends_with(&format!("/{}", raw.gpt_name))))
                })
            })
            .cloned();

        // If the raw device is mounted at a private bindfs backing dir (`/var/run/unimount/backing/<bsd_name>`),
        // look up the public bindfs overlay whose device IS that backing path (exact O(1) match in `mount -p`)!
        if let Some(ref act) = active {
            if act.mount_point.starts_with("/var/run/unimount/backing/") {
                if let Some(pub_bind) = mounts.get(&act.mount_point).or_else(|| {
                    mounts.values().find(|m| {
                        m.device == "/dev/fuse"
                            && (m.mount_point.ends_with(&format!("/{}", raw.bsd_name))
                                || m.mount_point.ends_with(&format!("_{}", raw.bsd_name)))
                    })
                }) {
                    active = Some(pub_bind.clone());
                }
            }
        }

        let is_host_os = host_backing_devs.contains(&raw.device_node)
            || host_backing_devs.contains(&raw.parent_disk)
            || active.as_ref().map_or(false, |m| {
                matches!(
                    m.mount_point.as_str(),
                    "/" | "/boot" | "/boot/efi" | "/usr" | "/var" | "/home"
                )
            });

        let kind = classify_gpt_type_guid(&raw.gpt_type_guid);
        if !is_host_os && raw.size_bytes > 0 && raw.size_bytes < MIN_LISTABLE_SIZE_BYTES {
            continue;
        }
        if is_ignored_gpt_kind(kind) {
            continue;
        }
        let ct_low = raw.content_type.to_lowercase();
        if ct_low.contains("swap")
            || ct_low.contains("efi")
            || ct_low == "freebsd-boot"
            || ct_low == "bios-boot"
            || ct_low == "unused"
        {
            continue;
        }

        let sb = inspect_superblock(&raw.device_node);
        let filesystem = if let Some(ref s) = sb {
            s.fs.clone()
        } else if let Some(ref m) = active {
            m.fs_type.clone()
        } else {
            match kind {
                GptPartitionKind::UfsFreeBsd => "ufs".to_string(),
                GptPartitionKind::NetBsdFfs => "ffs".to_string(),
                GptPartitionKind::Zfs | GptPartitionKind::ZfsFreeBsd => "zfs".to_string(),
                GptPartitionKind::DragonFlyHammer => "hammer".to_string(),
                GptPartitionKind::DragonFlyHammer2 => "hammer2".to_string(),
                GptPartitionKind::LinuxFs
                | GptPartitionKind::LinuxRootX86
                | GptPartitionKind::LinuxRootX8664
                | GptPartitionKind::LinuxHome => "ext4".to_string(),
                GptPartitionKind::MsBasicData => "ntfs".to_string(),
                _ => {
                    if ct_low.contains("ufs") || ct_low.contains("4.2bsd") || ct_low.contains("ffs") {
                        "ufs".to_string()
                    } else if ct_low.contains("zfs") {
                        "zfs".to_string()
                    } else if ct_low.contains("hammer2") {
                        "hammer2".to_string()
                    } else if ct_low.contains("ext2") {
                        "ext2".to_string()
                    } else if ct_low.contains("msdos") {
                        "fat32".to_string()
                    } else {
                        "unknown".to_string()
                    }
                }
            }
        };

        let mut fs_label = sb.as_ref().and_then(|s| s.label.clone()).unwrap_or_default();
        if fs_label.is_empty() {
            if let Ok(out) = std::process::Command::new("/usr/sbin/fstyp")
                .args(["-l", &raw.device_node])
                .output()
            {
                if out.status.success() {
                    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if let Some((_, lbl)) = txt.split_once(char::is_whitespace) {
                        let clean = lbl.trim();
                        if !clean.is_empty() {
                            fs_label = clean.to_string();
                        }
                    }
                }
            }
        }
        let superblock_state = sb
            .as_ref()
            .map(|s| s.state.clone())
            .unwrap_or_else(|| "clean".to_string());
        let encrypted = sb.as_ref().map(|s| s.encrypted).unwrap_or(false)
            || raw.bsd_name.ends_with(".eli");
        let encryption_type = sb
            .as_ref()
            .and_then(|s| s.encryption_type.clone())
            .or_else(|| if raw.bsd_name.ends_with(".eli") { Some("geli".to_string()) } else { None });

        let rule = cfg
            .partition_rules
            .get(&raw.gpt_uuid)
            .cloned()
            .unwrap_or_else(|| PartitionRule::default_for(&raw.gpt_uuid, &filesystem));

        let (resolved_name, naming_source) = resolve_volume_name(
            &fs_label,
            &raw.gpt_name,
            &filesystem,
            &raw.bsd_name,
            Some(&rule),
        );
        let target_mount_point = allocate_mount_point(&resolved_name, &raw.bsd_name, &mut used_mount_points);

        let mounted = active.is_some();
        let mount_point = active
            .as_ref()
            .map(|m| m.mount_point.clone())
            .unwrap_or_default();
        let read_only = active.as_ref().map(|m| m.read_only).unwrap_or(false);
        let read_write = mounted && !read_only;
        let free_bytes = if mounted {
            statvfs_free_bytes(&mount_point)
        } else {
            0
        };
        let driver = active.as_ref().map(|m| m.fs_type.clone());
        let engine_label = engine_badge_for(&filesystem, driver.as_deref());

        out.push(PartitionInfo {
            bsd_name: raw.bsd_name,
            device_node: raw.device_node,
            parent_disk: raw.parent_disk,
            disk_number: raw.disk_number,
            partition_number: raw.partition_number,
            volume_guid_path: raw.volume_guid_path,
            gpt_uuid: raw.gpt_uuid,
            volume_uuid: String::new(),
            filesystem,
            fs_label,
            gpt_name: raw.gpt_name,
            content_type: raw.content_type,
            size_bytes: raw.size_bytes,
            free_bytes,
            internal: raw.internal,
            mounted,
            mount_point,
            read_write,
            read_only,
            driver,
            engine_label,
            smart_temp_c: None,
            smart_health: None,
            usb_speed_mbps: None,
            usb_bottleneck: false,
            duid: raw.duid,
            geom_class: raw.geom_class,
            wedge_name: raw.wedge_name,
            is_system_partition: is_host_os,
            is_host_os_drive: is_host_os,
            sibling_os_root: None,
            apple_ro_trap: false,
            superblock_state,
            encrypted,
            encryption_type,
            resolved_name,
            target_mount_point,
            naming_source,
            rule,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mount_output_freebsd_and_openbsd_formats() {
        let fbsd = "/dev/ada0p2\t/\tufs\trw\t1\t1\n/dev/da0p1\t/media/USB\tntfs\tro,nosuid\t0\t0\n";
        let m1 = parse_mount_output(fbsd);
        assert_eq!(m1.get("/dev/ada0p2").unwrap().mount_point, "/");
        assert!(!m1.get("/dev/ada0p2").unwrap().read_only);
        assert!(m1.get("/dev/da0p1").unwrap().read_only);

        let obsd = "/dev/sd0a on / type ffs (local)\n/dev/sd1i on /mnt/ext type ext2fs (local, read-only)\n";
        let m2 = parse_mount_output(obsd);
        assert_eq!(m2.get("/dev/sd0a").unwrap().fs_type, "ffs");
        assert!(m2.get("/dev/sd1i").unwrap().read_only);
    }
}
