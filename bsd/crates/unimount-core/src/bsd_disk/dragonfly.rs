//! DragonFly BSD Block Discovery (`sysctl kern.disks`, `gpt`, `disklabel64`, `HAMMER2`)

use super::RawBsdPart;
use std::collections::HashSet;
use std::process::Command;

pub fn collect_raw_partitions() -> (Vec<RawBsdPart>, HashSet<String>) {
    let disks_raw = Command::new("sysctl")
        .args(["-n", "kern.disks"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let mut all = Vec::new();
    for (idx, disk) in disks_raw.split_whitespace().enumerate() {
        if disk.starts_with("vn") || disk.starts_with("md") {
            continue;
        }
        if let Ok(out) = Command::new("disklabel64").arg(disk).output() {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout);
                for line in raw.lines() {
                    let t = line.trim();
                    if let Some((part_col, rest)) = t.split_once(':') {
                        let letter = part_col.trim();
                        if letter.len() != 1 || !letter.chars().all(|c| c.is_ascii_lowercase()) {
                            continue;
                        }
                        let cols: Vec<&str> = rest.split_whitespace().collect();
                        if cols.len() < 3 || cols[2] == "unused" {
                            continue;
                        }
                        let bsd_name = format!("{}{}", disk, letter);
                        let bytes = cols[0]
                            .trim_end_matches(|c: char| !c.is_ascii_digit())
                            .parse::<u64>()
                            .unwrap_or(0)
                            .saturating_mul(512);
                        all.push(RawBsdPart {
                            device_node: format!("/dev/{}", bsd_name),
                            bsd_name: bsd_name.clone(),
                            parent_disk: disk.to_string(),
                            disk_number: (idx + 1) as u32,
                            partition_number: ((letter.as_bytes()[0] - b'a') + 1) as u32,
                            volume_guid_path: String::new(),
                            gpt_uuid: format!("dragonfly:{}", bsd_name),
                            gpt_type_guid: String::new(),
                            gpt_name: String::new(),
                            content_type: cols[2].to_string(),
                            size_bytes: bytes,
                            internal: !disk.starts_with("da"),
                            duid: None,
                            geom_class: None,
                            wedge_name: None,
                        });
                    }
                }
            }
        }
    }
    (all, HashSet::new())
}
