//! OpenBSD Block Discovery (`sysctl hw.disknames`, `disklabel` DUID + `fstype`)

use super::RawBsdPart;
use std::collections::HashSet;
use std::process::Command;

pub fn parse_openbsd_disklabel(disk: &str, disk_idx: u32, raw: &str) -> Vec<RawBsdPart> {
    let mut out = Vec::new();
    let mut duid = String::new();
    let mut sec_size: u64 = 512;

    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("duid:") {
            duid = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("bytes/sector:") {
            sec_size = rest.trim().parse::<u64>().unwrap_or(512).max(512);
        } else if let Some((part_col, rest)) = t.split_once(':') {
            let letter = part_col.trim();
            if letter.len() != 1 || letter == "c" {
                continue;
            }
            let ch = letter.chars().next().unwrap_or(' ');
            if !ch.is_ascii_lowercase() {
                continue;
            }
            let cols: Vec<&str> = rest.split_whitespace().collect();
            if cols.len() < 3 {
                continue;
            }
            let sectors: u64 = cols[0].parse().unwrap_or(0);
            let fstype = cols[2].to_string();
            if fstype == "unused" || sectors == 0 {
                continue;
            }
            let bsd_name = format!("{}{}", disk, letter);
            let stable_id = if !duid.is_empty() {
                format!("{}.{}", duid, letter)
            } else {
                format!("openbsd:{}", bsd_name)
            };
            out.push(RawBsdPart {
                device_node: format!("/dev/{}", bsd_name),
                bsd_name,
                parent_disk: disk.to_string(),
                disk_number: disk_idx,
                partition_number: ((ch as u8 - b'a') + 1) as u32,
                volume_guid_path: stable_id.clone(),
                gpt_uuid: stable_id,
                gpt_type_guid: String::new(),
                gpt_name: String::new(),
                content_type: fstype,
                size_bytes: sectors.saturating_mul(sec_size),
                internal: !disk.starts_with("sd"),
                duid: if duid.is_empty() { None } else { Some(duid.clone()) },
                geom_class: None,
                wedge_name: None,
            });
        }
    }
    out
}

pub fn collect_raw_partitions() -> (Vec<RawBsdPart>, HashSet<String>) {
    let disks_raw = Command::new("sysctl")
        .args(["-n", "hw.disknames"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let mut all = Vec::new();
    for (idx, item) in disks_raw.split(',').enumerate() {
        let disk = item.split(':').next().unwrap_or("").trim();
        if disk.is_empty() || disk.starts_with("vnd") || disk.starts_with("rd") {
            continue;
        }
        if let Ok(out) = Command::new("disklabel").arg(disk).output() {
            if out.status.success() {
                all.extend(parse_openbsd_disklabel(
                    disk,
                    (idx + 1) as u32,
                    &String::from_utf8_lossy(&out.stdout),
                ));
            }
        }
    }
    (all, HashSet::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openbsd_disklabel_duid_parser() {
        let sample = "bytes/sector: 512\nduid: a1b2c3d4e5f60708\n16 partitions:\n# size offset fstype\n  a: 20971520 64 4.2BSD\n  b: 4194304 20971584 swap\n  c: 100000000 0 unused\n  i: 50000000 25165888 ext2fs\n";
        let parts = parse_openbsd_disklabel("sd0", 1, sample);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].bsd_name, "sd0a");
        assert_eq!(parts[0].gpt_uuid, "a1b2c3d4e5f60708.a");
        assert_eq!(parts[2].content_type, "ext2fs");
    }
}
