//! First-Class Linux Storage Structures:
//! - LVM2 Volume Groups (`vgs` discovery + `vgchange -ay` activation)
//! - Btrfs Subvolumes (`@`, `@home`, `@snapshots`) 1-click inspection & mount
//! - Btrfs Snapper (`.snapshots/<id>/snapshot` + `info.xml`) & Timeshift Time-Travel Mounter

use crate::config::{atomic_write, load_config};
use crate::engines::find_binary;
use crate::linux_disk::{
    default_mount_base, inspect_explicit_block_partition, invalidate_partition_cache,
    read_active_mounts, resolve_partition,
};
use crate::logging::{log, runtime_dir, system_data_dir};
use crate::naming::{resolve_collision_safe_mount_point, sanitize_volume_name};
use crate::security::is_root;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedBtrfsMount {
    pub device_node: String,
    pub subvolume: String,
    pub mount_point: String,
    pub mode: String,
}

type LvmVgCacheSlot = Option<(Instant, Vec<LvmVgInfo>)>;
static LVM_VG_CACHE: Lazy<Mutex<LvmVgCacheSlot>> = Lazy::new(|| Mutex::new(None));
const LVM_CACHE_TTL: Duration = Duration::from_secs(15);

fn btrfs_mounts_path() -> PathBuf {
    system_data_dir().join("btrfs_mounts.json")
}

pub fn list_tracked_btrfs_mounts() -> Vec<TrackedBtrfsMount> {
    let active: HashSet<String> = read_active_mounts()
        .into_iter()
        .map(|m| m.mount_point)
        .collect();
    let list: Vec<TrackedBtrfsMount> = fs::read_to_string(btrfs_mounts_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.into_iter()
        .filter(|b| active.contains(&b.mount_point))
        .collect()
}

fn save_tracked_btrfs_mounts(items: &[TrackedBtrfsMount]) {
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let _ = atomic_write(&btrfs_mounts_path(), &json);
    }
}

pub fn unmount_all_btrfs_subvolumes(force: bool) -> usize {
    let items = list_tracked_btrfs_mounts();
    let mut remaining = Vec::new();
    let mut count = 0usize;
    let mount_base = default_mount_base();
    for bm in items {
        if bm.mode == "rw" {
            let _ = crate::mount::syncfs_path(&bm.mount_point);
        }
        let mut ok = Command::new("umount")
            .arg(&bm.mount_point)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok && force {
            ok = Command::new("umount")
                .args(["-f", "-l", &bm.mount_point])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
        if ok {
            if Path::new(&bm.mount_point).starts_with(&mount_base) {
                let _ = fs::remove_dir(&bm.mount_point);
            }
            count += 1;
        } else {
            remaining.push(bm);
        }
    }
    save_tracked_btrfs_mounts(&remaining);
    count
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LvmVgInfo {
    pub name: String,
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub lv_count: u32,
    pub attrs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtrfsSubvolume {
    pub id: u64,
    pub parent_id: u64,
    pub path: String,
    /// `standard` | `snapper` | `timeshift`
    pub kind: String,
    pub snapshot_date: Option<String>,
    pub description: Option<String>,
}

/// Enumerate all LVM2 Volume Groups on the system via `vgs` (cached 15s to keep status fast).
pub fn list_lvm_vgs() -> Vec<LvmVgInfo> {
    if let Ok(g) = LVM_VG_CACHE.lock() {
        if let Some((ts, ref cached)) = *g {
            if ts.elapsed() < LVM_CACHE_TTL {
                return cached.clone();
            }
        }
    }
    let Some(vgs) = find_binary("vgs") else {
        return Vec::new();
    };
    let Ok(out) = Command::new(vgs)
        .args([
            "--noheadings",
            "--units",
            "b",
            "--nosuffix",
            "-o",
            "vg_name,vg_size,vg_free,lv_count,vg_attr",
            "--separator",
            "|",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut list = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.trim().split('|').map(|s| s.trim()).collect();
        if cols.len() >= 5 && !cols[0].is_empty() {
            list.push(LvmVgInfo {
                name: cols[0].to_string(),
                size_bytes: cols[1].parse::<u64>().unwrap_or(0),
                free_bytes: cols[2].parse::<u64>().unwrap_or(0),
                lv_count: cols[3].parse::<u32>().unwrap_or(0),
                attrs: cols[4].to_string(),
            });
        }
    }
    if let Ok(mut g) = LVM_VG_CACHE.lock() {
        *g = Some((Instant::now(), list.clone()));
    }
    list
}

/// Activate all LVM2 Volume Groups (or one specific VG) via `vgchange -ay`.
pub fn activate_lvm_vgs(vg_name: Option<&str>) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to activate LVM2 Volume Groups (`vgchange -ay`)."
        });
    }
    let Some(vgchange) = find_binary("vgchange") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "LVM2 (`vgchange`) is not installed. Install `lvm2` to activate Volume Groups."
        });
    };
    let mut args = vec!["-ay"];
    if let Some(vg) = vg_name.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !vg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
        {
            return json!({ "success": false, "message": "Invalid LVM Volume Group name." });
        }
        args.push(vg);
    }
    match Command::new(vgchange).args(&args).output() {
        Ok(out) if out.status.success() => {
            if let Ok(mut g) = LVM_VG_CACHE.lock() {
                *g = None;
            }
            invalidate_partition_cache();
            let vgs = list_lvm_vgs();
            log("INFO", &format!("[LVM] Activated LVM2 Volume Groups ({} detected)", vgs.len()));
            json!({
                "success": true,
                "volume_groups": vgs,
                "output": String::from_utf8_lossy(&out.stdout).trim(),
                "message": format!("SUKSES: Activated LVM2 Volume Groups ({} VG detected).", vgs.len())
            })
        }
        Ok(out) => json!({
            "success": false,
            "message": format!("vgchange -ay failed: {}", String::from_utf8_lossy(&out.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

/// Parse Snapper `info.xml` (`<date>` and `<description>`) without heavy XML crate dependencies.
pub fn parse_snapper_info_xml(xml: &str) -> (Option<String>, Option<String>) {
    let extract_tag = |tag: &str| -> Option<String> {
        let open = format!("<{}>", tag);
        let close = format!("</{}>", tag);
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        let val = xml[start..end].trim();
        if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }
    };
    (extract_tag("date"), extract_tag("description"))
}

/// Parse stdout of `btrfs subvolume list -p <mount_point>`.
pub fn parse_btrfs_subvolume_list(stdout: &str, top_mount_root: Option<&Path>) -> Vec<BtrfsSubvolume> {
    let mut subs = Vec::new();
    for line in stdout.lines() {
        // Format: `ID 256 gen 123 parent 5 top level 5 path @home`
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 9 || tokens[0] != "ID" {
            continue;
        }
        let id = tokens[1].parse::<u64>().unwrap_or(0);
        let parent_id = tokens
            .iter()
            .position(|&t| t == "parent")
            .and_then(|i| tokens.get(i + 1))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(5);
        let Some(path_idx) = line.find(" path ") else {
            continue;
        };
        let path = line[path_idx + 6..].trim().to_string();
        if path.is_empty() {
            continue;
        }

        let mut kind = "standard".to_string();
        let mut snapshot_date: Option<String> = None;
        let mut description: Option<String> = None;

        if path.contains(".snapshots/") && path.ends_with("/snapshot") {
            kind = "snapper".to_string();
            if let Some(root) = top_mount_root {
                let info_rel = path.trim_end_matches("/snapshot");
                let mut candidates = vec![root.join(info_rel).join("info.xml")];
                if let Some((_, rest)) = info_rel.split_once('/') {
                    candidates.push(root.join(rest).join("info.xml"));
                }
                if let Some(idx) = info_rel.find(".snapshots/") {
                    candidates.push(root.join(&info_rel[idx..]).join("info.xml"));
                }
                for info_xml in candidates {
                    if let Ok(xml) = fs::read_to_string(&info_xml) {
                        let (d, desc) = parse_snapper_info_xml(&xml);
                        snapshot_date = d;
                        description = desc;
                        break;
                    }
                }
            }
        } else if path.contains("timeshift-btrfs/snapshots/") {
            kind = "timeshift".to_string();
            if let Some(rest) = path.split("timeshift-btrfs/snapshots/").nth(1) {
                let ts = rest.split('/').next().unwrap_or("").trim();
                if !ts.is_empty() {
                    snapshot_date = Some(ts.to_string());
                    description = Some("Timeshift Btrfs Snapshot".to_string());
                }
            }
        }

        subs.push(BtrfsSubvolume {
            id,
            parent_id,
            path,
            kind,
            snapshot_date,
            description,
        });
    }
    subs
}

fn with_btrfs_toplevel_mount<F, R>(device_node: &str, f: F) -> Result<R, String>
where
    F: FnOnce(&Path) -> Result<R, String>,
{
    let probe_dir = runtime_dir()
        .join("btrfs_probe")
        .join(format!("p_{}_{}", std::process::id(), rand::random::<u16>()));
    fs::create_dir_all(&probe_dir).map_err(|e| e.to_string())?;
    let probe_str = probe_dir.to_string_lossy().to_string();

    let mounted = Command::new("mount")
        .args(["-t", "btrfs", "-o", "subvolid=5,ro,noatime", device_node, &probe_str])
        .output()
        .map_err(|e| e.to_string())?;
    if !mounted.status.success() {
        let _ = fs::remove_dir(&probe_dir);
        return Err(format!(
            "Failed mounting Btrfs top-level (subvolid=5): {}",
            String::from_utf8_lossy(&mounted.stderr).trim()
        ));
    }

    let result = f(&probe_dir);
    let _ = Command::new("umount").arg(&probe_str).status();
    let _ = fs::remove_dir(&probe_dir);
    result
}

/// Enumerate all Btrfs subvolumes (including Snapper & Timeshift snapshots) on a partition.
pub fn list_btrfs_subvolumes(id: &str) -> Value {
    let Some(part) = resolve_partition(id).or_else(|| inspect_explicit_block_partition(id)) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.filesystem != "btrfs" {
        return json!({
            "success": false,
            "message": format!("{} is '{}' (not Btrfs).", part.resolved_name, part.filesystem)
        });
    }
    let Some(btrfs_bin) = find_binary("btrfs") else {
        return json!({
            "success": false,
            "missing_engine": true,
            "message": "`btrfs` CLI (`btrfs-progs`) is not installed."
        });
    };

    if part.mounted && !part.mount_point.is_empty() {
        let out = Command::new(&btrfs_bin)
            .args(["subvolume", "list", "-p", &part.mount_point])
            .output();
        return match out {
            Ok(o) if o.status.success() => {
                let stdout = String::from_utf8_lossy(&o.stdout).to_string();
                let mut subs = parse_btrfs_subvolume_list(&stdout, Some(Path::new(&part.mount_point)));
                let missing_snapper_meta = subs
                    .iter()
                    .any(|s| s.kind == "snapper" && s.snapshot_date.is_none() && s.description.is_none());
                if missing_snapper_meta && is_root() {
                    if let Ok(enriched) = with_btrfs_toplevel_mount(&part.device_node, |top_mp| {
                        Ok(parse_btrfs_subvolume_list(&stdout, Some(top_mp)))
                    }) {
                        subs = enriched;
                    }
                }
                json!({
                    "success": true,
                    "partition": part.resolved_name,
                    "subvolumes": subs,
                    "message": format!("Found {} Btrfs subvolume(s) on {}.", subs.len(), part.resolved_name)
                })
            }
            Ok(o) => json!({
                "success": false,
                "message": format!("btrfs subvolume list failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            }),
            Err(e) => json!({ "success": false, "message": e.to_string() }),
        };
    }

    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to inspect unmounted Btrfs subvolumes."
        });
    }

    match with_btrfs_toplevel_mount(&part.device_node, |root_mp| {
        let out = Command::new(&btrfs_bin)
            .args(["subvolume", "list", "-p", &root_mp.to_string_lossy()])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(parse_btrfs_subvolume_list(
            &String::from_utf8_lossy(&out.stdout),
            Some(root_mp),
        ))
    }) {
        Ok(subs) => json!({
            "success": true,
            "partition": part.resolved_name,
            "subvolumes": subs,
            "message": format!("Found {} Btrfs subvolume(s) on {}.", subs.len(), part.resolved_name)
        }),
        Err(e) => json!({ "success": false, "message": e }),
    }
}

fn is_safe_subvol_name(subvol: &str) -> bool {
    let s = subvol.trim();
    !s.is_empty()
        && !s.contains("..")
        && !s.contains(',')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '_' | '-' | '.'))
}

/// 1-click mount a specific Btrfs subvolume or Snapper/Timeshift snapshot (`-o subvol=...`).
pub fn mount_btrfs_subvolume(id: &str, subvol: &str, requested_ro: bool) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to mount a Btrfs subvolume."
        });
    }
    let Some(part) = resolve_partition(id).or_else(|| inspect_explicit_block_partition(id)) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.filesystem != "btrfs" {
        return json!({ "success": false, "message": format!("{} is not Btrfs.", part.resolved_name) });
    }
    let clean_sub = subvol.trim().trim_start_matches('/');
    if !is_safe_subvol_name(clean_sub) {
        return json!({ "success": false, "message": "Invalid Btrfs subvolume path." });
    }

    let cfg = load_config();
    let is_snapshot = clean_sub.contains(".snapshots/") || clean_sub.contains("timeshift-btrfs/");
    let write_blocked = cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker;
    let effective_ro = requested_ro
        || is_snapshot
        || write_blocked
        || part.is_host_os_drive;

    if write_blocked {
        if let Err(e) = crate::mount::set_block_device_readonly(&part.device_node, true) {
            return json!({
                "success": false,
                "write_blocked": true,
                "message": format!("FORENSIC ABORT: Failed enforcing BLKROSET on {}: {}", part.device_node, e)
            });
        }
    }

    let occupied: HashSet<String> = read_active_mounts()
        .into_iter()
        .map(|m| m.mount_point)
        .collect();
    let base_name = format!(
        "{}_{}",
        sanitize_volume_name(&part.resolved_name),
        sanitize_volume_name(&clean_sub.replace('/', "_"))
    );
    let target_mp = resolve_collision_safe_mount_point(
        &default_mount_base(),
        &base_name,
        &part.bsd_name,
        &occupied,
    );
    let _ = fs::create_dir_all(&target_mp);
    let mp_str = target_mp.to_string_lossy().to_string();

    let opts = if effective_ro {
        format!("ro,noatime,nologreplay,subvol={}", clean_sub)
    } else {
        format!("rw,subvol={}", clean_sub)
    };

    let mut out = Command::new("mount")
        .args(["-t", "btrfs", "-o", &opts, &part.device_node, &mp_str])
        .output();
    if effective_ro && !out.as_ref().map(|o| o.status.success()).unwrap_or(false) {
        let fallback_opts = format!("ro,noatime,subvol={}", clean_sub);
        out = Command::new("mount")
            .args(["-t", "btrfs", "-o", &fallback_opts, &part.device_node, &mp_str])
            .output();
    }

    match out {
        Ok(o) if o.status.success() => {
            let mut tracked = list_tracked_btrfs_mounts();
            tracked.retain(|b| b.mount_point != mp_str);
            tracked.push(TrackedBtrfsMount {
                device_node: part.device_node.clone(),
                subvolume: clean_sub.to_string(),
                mount_point: mp_str.clone(),
                mode: if effective_ro { "ro" } else { "rw" }.to_string(),
            });
            save_tracked_btrfs_mounts(&tracked);
            invalidate_partition_cache();
            log(
                "INFO",
                &format!(
                    "[BTRFS] Mounted subvolume '{}' of {} at {} ({})",
                    clean_sub,
                    part.device_node,
                    mp_str,
                    if effective_ro { "RO" } else { "RW" }
                ),
            );
            json!({
                "success": true,
                "mount_point": mp_str,
                "subvolume": clean_sub,
                "mode": if effective_ro { "ro" } else { "rw" },
                "message": format!(
                    "SUKSES: Mounted Btrfs subvolume '{}' at {} ({})",
                    clean_sub,
                    mp_str,
                    if effective_ro { "R/O" } else { "R/W" }
                )
            })
        }
        Ok(o) => {
            let _ = fs::remove_dir(&target_mp);
            json!({
                "success": false,
                "message": format!("Btrfs subvolume mount failed: {}", String::from_utf8_lossy(&o.stderr).trim())
            })
        }
        Err(e) => {
            let _ = fs::remove_dir(&target_mp);
            json!({ "success": false, "message": e.to_string() })
        }
    }
}

/// 1-click clone a Snapper/Timeshift snapshot into an active writable Btrfs subvolume.
pub fn clone_btrfs_snapshot(id: &str, snapshot_path: &str, new_name: &str) -> Value {
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to clone Btrfs snapshots."
        });
    }
    let Some(part) = resolve_partition(id).or_else(|| inspect_explicit_block_partition(id)) else {
        return json!({ "success": false, "message": format!("Partition '{}' not found.", id) });
    };
    if part.filesystem != "btrfs" {
        return json!({ "success": false, "message": format!("{} is '{}' (not Btrfs).", part.resolved_name, part.filesystem) });
    }
    let cfg = load_config();
    if cfg.global_settings.mount_profile == "forensic" || part.rule.write_blocker {
        return json!({
            "success": false,
            "write_blocked": true,
            "message": "FORENSIC WRITE-BLOCKER ACTIVE: Refused cloning Btrfs snapshot."
        });
    }
    if part.is_host_os_drive {
        return json!({
            "success": false,
            "message": "PROTECTED: Refused modifying Host OS Btrfs top-level subvolumes."
        });
    }
    let clean_snap = snapshot_path.trim().trim_start_matches('/');
    let clean_new = new_name.trim().trim_start_matches('/');
    if !is_safe_subvol_name(clean_snap)
        || !is_safe_subvol_name(clean_new)
        || clean_new.contains('/')
    {
        return json!({
            "success": false,
            "message": "Invalid snapshot path or target subvolume name."
        });
    }
    let Some(btrfs_bin) = find_binary("btrfs") else {
        return json!({ "success": false, "missing_engine": true, "message": "`btrfs` CLI not installed." });
    };

    let probe_dir = runtime_dir()
        .join("btrfs_clone")
        .join(format!("c_{}_{}", std::process::id(), rand::random::<u16>()));
    if let Err(e) = fs::create_dir_all(&probe_dir) {
        return json!({ "success": false, "message": e.to_string() });
    }
    let probe_str = probe_dir.to_string_lossy().to_string();
    let mounted = Command::new("mount")
        .args(["-t", "btrfs", "-o", "subvolid=5,rw", &part.device_node, &probe_str])
        .output();
    if !mounted.map(|o| o.status.success()).unwrap_or(false) {
        let _ = fs::remove_dir(&probe_dir);
        return json!({ "success": false, "message": "Failed mounting Btrfs top-level (subvolid=5) R/W." });
    }

    let src = probe_dir.join(clean_snap);
    let dst = probe_dir.join(clean_new);
    if !src.exists() {
        let _ = Command::new("umount").arg(&probe_str).status();
        let _ = fs::remove_dir(&probe_dir);
        return json!({
            "success": false,
            "message": format!("Source snapshot '{}' not found on Btrfs top-level.", clean_snap)
        });
    }
    if dst.exists() {
        let _ = Command::new("umount").arg(&probe_str).status();
        let _ = fs::remove_dir(&probe_dir);
        return json!({
            "success": false,
            "message": format!("Target subvolume '{}' already exists.", clean_new)
        });
    }
    let out = Command::new(btrfs_bin)
        .args(["subvolume", "snapshot", &src.to_string_lossy(), &dst.to_string_lossy()])
        .output();
    let _ = Command::new("umount").arg(&probe_str).status();
    let _ = fs::remove_dir(&probe_dir);

    match out {
        Ok(o) if o.status.success() => {
            log(
                "INFO",
                &format!("[BTRFS] Cloned snapshot '{}' -> '{}' on {}", clean_snap, clean_new, part.device_node),
            );
            json!({
                "success": true,
                "new_subvolume": clean_new,
                "message": format!("SUKSES: Cloned snapshot '{}' into active subvolume '{}'.", clean_snap, clean_new)
            })
        }
        Ok(o) => json!({
            "success": false,
            "message": format!("btrfs subvolume snapshot failed: {}", String::from_utf8_lossy(&o.stderr).trim())
        }),
        Err(e) => json!({ "success": false, "message": e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_btrfs_subvolumes_and_snapper_xml() {
        let sample = "\
ID 256 gen 42 parent 5 top level 5 path @
ID 257 gen 45 parent 5 top level 5 path @home
ID 260 gen 50 parent 5 top level 5 path @snapshots/.snapshots/12/snapshot
ID 261 gen 51 parent 5 top level 5 path timeshift-btrfs/snapshots/2026-12-06_09-00-00/@
";
        let subs = parse_btrfs_subvolume_list(sample, None);
        assert_eq!(subs.len(), 4);
        assert_eq!(subs[0].path, "@");
        assert_eq!(subs[0].kind, "standard");
        assert_eq!(subs[2].kind, "snapper");
        assert_eq!(subs[3].kind, "timeshift");
        assert_eq!(subs[3].snapshot_date.as_deref(), Some("2026-12-06_09-00-00"));

        let xml = "<snapshot><date>2026-12-05 22:10:00</date><description>Before Kernel Update</description></snapshot>";
        let (date, desc) = parse_snapper_info_xml(xml);
        assert_eq!(date.as_deref(), Some("2026-12-05 22:10:00"));
        assert_eq!(desc.as_deref(), Some("Before Kernel Update"));
    }
}
