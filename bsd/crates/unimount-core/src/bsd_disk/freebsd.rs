//! FreeBSD, GhostBSD, NomadBSD, HardenedBSD & MidnightBSD Block Discovery
//!
//! Uses `gpart show -p` + `geom disk list` + `zpool status -P` + `/sbin/mount -p`
//! so it works identically on FreeBSD 9/10/11/12/13/14/15+ without ABI breakage.

use super::RawBsdPart;
use std::collections::{HashMap, HashSet};
use std::process::Command;

#[derive(Debug, Default, Clone)]
pub struct GeomDiskMeta {
    mediasize: u64,
    sectorsize: u64,
    descr: String,
    is_usb: bool,
}

fn parse_geom_disk_list(raw: &str) -> HashMap<String, GeomDiskMeta> {
    let mut map = HashMap::new();
    let mut current_name = String::new();
    let mut current = GeomDiskMeta::default();

    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Geom name:") {
            if !current_name.is_empty() {
                map.insert(current_name.clone(), current.clone());
            }
            current_name = rest.trim().to_string();
            current = GeomDiskMeta {
                sectorsize: 512,
                is_usb: current_name.starts_with("da"),
                ..Default::default()
            };
        } else if let Some(rest) = t.strip_prefix("Mediasize:") {
            if let Some(num) = rest.trim().split_whitespace().next() {
                current.mediasize = num.parse::<u64>().unwrap_or(0);
            }
        } else if let Some(rest) = t.strip_prefix("Sectorsize:") {
            if let Some(num) = rest.trim().split_whitespace().next() {
                current.sectorsize = num.parse::<u64>().unwrap_or(512).max(512);
            }
        } else if let Some(rest) = t.strip_prefix("descr:") {
            current.descr = rest.trim().to_string();
            if current.descr.to_lowercase().contains("usb") {
                current.is_usb = true;
            }
        }
    }
    if !current_name.is_empty() {
        map.insert(current_name, current);
    }
    map
}

pub fn parse_gpart_show(
    raw: &str,
    disk_meta: &HashMap<String, GeomDiskMeta>,
) -> Vec<RawBsdPart> {
    let mut out = Vec::new();
    let mut parent_disk = String::new();
    let mut disk_idx: u32 = 0;

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("=>") {
            if let Some(rest) = t.strip_prefix("=>") {
                let cols: Vec<&str> = rest.split_whitespace().collect();
                if cols.len() >= 3 {
                    parent_disk = cols[2].to_string();
                    disk_idx = disk_idx.saturating_add(1);
                }
            }
            continue;
        }
        // Example line: `  2048  1048576  ada0p1  efi  (512M)` or `  1050624  50000000  ada0p2  freebsd-zfs  (24G)`
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() < 4 || cols[2] == "-" || cols[3] == "free" {
            continue;
        }
        let sectors: u64 = cols[1].parse().unwrap_or(0);
        let bsd_name = cols[2].to_string();
        let part_type = cols[3].to_string();
        let part_num: u32 = bsd_name
            .rsplit(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let meta = disk_meta.get(&parent_disk);
        let sec_size = meta.map(|m| m.sectorsize).unwrap_or(512);
        let size_bytes = sectors.saturating_mul(sec_size);
        let internal = meta.map(|m| !m.is_usb).unwrap_or(!parent_disk.starts_with("da"));

        let gpt_type_guid = match part_type.as_str() {
            "freebsd-ufs" => "516E7CB6-6ECF-11D6-8FF8-00022D09712B",
            "freebsd-zfs" => "516E7CBA-6ECF-11D6-8FF8-00022D09712B",
            "freebsd-swap" => "516E7CB5-6ECF-11D6-8FF8-00022D09712B",
            "freebsd-boot" => "516E7FBA-6ECF-11D6-8FF8-00022D09712B",
            "efi" => "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            "linux-data" => "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            "linux-swap" => "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F",
            "ms-basic-data" => "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            "ms-reserved" => "E3C9E316-0B5C-4DB8-817D-F92DF00215AE",
            "ms-recovery" => "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC",
            "apple-apfs" => "7C3457EF-0000-11AA-AA11-00306543ECAC",
            "apple-hfs" => "48465300-0000-11AA-AA11-00306543ECAC",
            _ => "",
        }
        .to_string();

        out.push(RawBsdPart {
            device_node: format!("/dev/{}", bsd_name),
            bsd_name: bsd_name.clone(),
            parent_disk: parent_disk.clone(),
            disk_number: disk_idx,
            partition_number: part_num,
            volume_guid_path: String::new(),
            gpt_uuid: format!("freebsd:{}", bsd_name),
            gpt_type_guid,
            gpt_name: String::new(),
            content_type: part_type,
            size_bytes,
            internal,
            duid: None,
            geom_class: Some("PART".to_string()),
            wedge_name: None,
        });
    }
    out
}

fn collect_zfs_host_backing() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(out) = Command::new("zpool").args(["status", "-P"]).output() {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                for tok in line.split_whitespace() {
                    if tok.starts_with("/dev/") {
                        set.insert(tok.to_string());
                    }
                }
            }
        }
    }
    set
}

#[derive(Debug, Default, Clone)]
pub struct GpartListEntry {
    pub rawuuid: String,
    pub rawtype: String,
    pub label: String,
    pub mediasize: u64,
}

pub fn parse_gpart_list(raw: &str) -> HashMap<String, GpartListEntry> {
    let mut map = HashMap::new();
    let mut cur_name = String::new();
    let mut cur = GpartListEntry::default();

    for line in raw.lines() {
        let t = line.trim();
        if let Some(pos) = t.find("Name:") {
            if !cur_name.is_empty() {
                map.insert(cur_name.clone(), cur.clone());
            }
            cur_name = t[pos + 5..].trim().to_string();
            cur = GpartListEntry::default();
        } else if let Some(rest) = t.strip_prefix("rawuuid:") {
            cur.rawuuid = rest.trim().to_uppercase();
        } else if let Some(rest) = t.strip_prefix("rawtype:") {
            cur.rawtype = rest.trim().to_uppercase();
        } else if let Some(rest) = t.strip_prefix("label:") {
            let lbl = rest.trim();
            if lbl != "(null)" {
                cur.label = lbl.to_string();
            }
        } else if let Some(rest) = t.strip_prefix("Mediasize:") {
            if let Some(num) = rest.trim().split_whitespace().next() {
                cur.mediasize = num.parse::<u64>().unwrap_or(0);
            }
        }
    }
    if !cur_name.is_empty() {
        map.insert(cur_name, cur);
    }
    map
}

pub fn collect_raw_partitions() -> (Vec<RawBsdPart>, HashSet<String>) {
    let disk_raw = Command::new("geom")
        .args(["disk", "list"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let disk_meta = parse_geom_disk_list(&disk_raw);

    let gpart_raw = Command::new("gpart")
        .args(["show", "-p"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let gpart_list_raw = Command::new("gpart")
        .arg("list")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let list_meta = parse_gpart_list(&gpart_list_raw);

    let mut parts = parse_gpart_show(&gpart_raw, &disk_meta);
    for p in &mut parts {
        if let Some(lm) = list_meta.get(&p.bsd_name) {
            if !lm.rawuuid.is_empty() {
                p.gpt_uuid = lm.rawuuid.clone();
                p.volume_guid_path = format!("/dev/gptid/{}", lm.rawuuid.to_lowercase());
            }
            if !lm.rawtype.is_empty() {
                p.gpt_type_guid = lm.rawtype.clone();
            }
            if !lm.label.is_empty() {
                p.gpt_name = lm.label.clone();
            }
            if lm.mediasize > 0 {
                p.size_bytes = lm.mediasize;
            }
        }
    }
    let host_backing = collect_zfs_host_backing();
    (parts, host_backing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_freebsd_geom_and_gpart_parser() {
        let geom = "Geom name: ada0\nMediasize: 512110190592 (477G)\nSectorsize: 512\ndescr: NVMe SSD\n\nGeom name: da0\nMediasize: 64000000000 (60G)\nSectorsize: 512\ndescr: USB 3.0 Flash\n";
        let meta = parse_geom_disk_list(geom);
        assert_eq!(meta.get("ada0").unwrap().sectorsize, 512);
        assert!(meta.get("da0").unwrap().is_usb);

        let gpart = "=>       40  1000215136  ada0  GPT  (477G)\n         40      532480  ada0p1  efi  (260M)\n     532520     8388608  ada0p2  freebsd-swap  (4.0G)\n    8921128   991294048  ada0p3  freebsd-ufs  (473G)\n";
        let parts = parse_gpart_show(gpart, &meta);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2].bsd_name, "ada0p3");
        assert_eq!(parts[2].content_type, "freebsd-ufs");
        assert_eq!(parts[2].size_bytes, 991294048 * 512);
        assert!(parts[2].internal);
    }
}
