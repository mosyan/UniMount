//! NetBSD Block Discovery (`sysctl hw.disknames`, `dkctl <disk> listwedges`, `disklabel`)

use super::RawBsdPart;
use std::collections::HashSet;
use std::process::Command;

pub fn parse_dkctl_wedges(disk: &str, disk_idx: u32, raw: &str) -> Vec<RawBsdPart> {
    let mut out = Vec::new();
    // Example line: `dk0: EFI system, 262144 blocks at 2048, type: msdos`
    // or: `dk1: NetBSD_Root, 100000000 blocks at 264192, type: ffs`
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if !t.starts_with("dk") {
            continue;
        }
        let Some((dev, rest)) = t.split_once(':') else {
            continue;
        };
        let bsd_name = dev.trim().to_string();
        let blocks = rest
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|w| w[1] == "blocks")
            .and_then(|w| w[0].parse::<u64>().ok())
            .unwrap_or(0);
        let wedge_label = rest
            .split(',')
            .next()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let fs_hint = rest
            .split("type:")
            .nth(1)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "ffs".to_string());

        out.push(RawBsdPart {
            device_node: format!("/dev/{}", bsd_name),
            bsd_name: bsd_name.clone(),
            parent_disk: disk.to_string(),
            disk_number: disk_idx,
            partition_number: (idx + 1) as u32,
            volume_guid_path: String::new(),
            gpt_uuid: format!("netbsd:{}:{}", disk, bsd_name),
            gpt_type_guid: String::new(),
            gpt_name: wedge_label.clone(),
            content_type: fs_hint,
            size_bytes: blocks.saturating_mul(512),
            internal: !disk.starts_with("sd"),
            duid: None,
            geom_class: None,
            wedge_name: Some(wedge_label),
        });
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
    for (idx, disk) in disks_raw.split_whitespace().enumerate() {
        if disk.starts_with("dk") || disk.starts_with("vnd") {
            continue;
        }
        if let Ok(out) = Command::new("dkctl").args([disk, "listwedges"]).output() {
            if out.status.success() {
                all.extend(parse_dkctl_wedges(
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
    fn test_netbsd_dkctl_wedge_parser() {
        let sample = "dk0: EFI system, 262144 blocks at 2048, type: msdos\ndk1: NetBSD_Data, 40000000 blocks at 264192, type: ffs\n";
        let parts = parse_dkctl_wedges("wd0", 1, sample);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].bsd_name, "dk1");
        assert_eq!(parts[1].wedge_name.as_deref(), Some("NetBSD_Data"));
        assert_eq!(parts[1].size_bytes, 40000000 * 512);
    }
}
