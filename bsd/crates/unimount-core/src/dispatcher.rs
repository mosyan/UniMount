//! Unified JSON Action Dispatcher for UniMount BSD Family Daemon & CLI

use crate::benchmark::benchmark_partition;
use crate::bsd_disk::scan_partitions;
use crate::config::{load_config, load_mounted_images_raw, update_config};
use crate::crypto::unlock_encrypted_volume;
use crate::doctor::run_system_doctor;
use crate::engines::detect_engines;
use crate::forensics::hash_device_or_file;
use crate::images::{inspect_image, mount_image, unmount_image};
use crate::locks::list_locks;
use crate::logging::read_recent_logs;
use crate::models::{GlobalSettings, HealthResult, PartitionRule};
use crate::mount::{
    find_partition, kill_locks_and_eject, mount_all_enabled, mount_partition, unmount_all_managed,
    unmount_partition,
};
use crate::{detect_bsd_flavor, is_root, VERSION};
use serde_json::{json, Value};

fn extract_target(payload: &Value) -> &str {
    payload["id"]
        .as_str()
        .or_else(|| payload["gpt_uuid"].as_str())
        .or_else(|| payload["bsd_name"].as_str())
        .or_else(|| payload["target"].as_str())
        .or_else(|| payload["device_node"].as_str())
        .or_else(|| payload["mount_point"].as_str())
        .unwrap_or("")
}

pub fn dispatch_action(action: &str, payload: &Value) -> Value {
    match action {
        "status" => {
            let cfg = load_config();
            let partitions = scan_partitions();
            let mounted_images = load_mounted_images_raw();
            let engines = detect_engines();
            let flavor = detect_bsd_flavor();
            let root = is_root();
            let init_sys = match flavor {
                crate::BsdFlavor::OpenBsd => "rcctl",
                _ => "rc.d",
            };
            json!({
                "success": true,
                "version": VERSION,
                "platform": "bsd",
                "bsd_flavor": flavor.as_str(),
                "is_root": root,
                "daemon": {
                    "running": true,
                    "is_root": root,
                    "pid": std::process::id()
                },
                "system": {
                    "daemon_running": true,
                    "daemon_is_root": root,
                    "init_system": init_sys
                },
                "mount_profile": cfg.global_settings.mount_profile,
                "config": cfg,
                "engines": engines,
                "partitions": partitions,
                "mounted_images": mounted_images,
                "recent_images": cfg.recent_images,
                "install_jobs": crate::installer_jobs::list_install_jobs()
            })
        }
        "mount" => {
            let target = extract_target(payload);
            let mode = payload["mode"].as_str();
            mount_partition(target, mode)
        }
        "unmount" | "eject" => {
            let target = extract_target(payload);
            let force = payload["force"].as_bool().unwrap_or(false);
            unmount_partition(target, force)
        }
        "mount_all" => mount_all_enabled(),
        "unmount_all" => unmount_all_managed(),
        "kill_locks_and_eject" => {
            let target = extract_target(payload);
            kill_locks_and_eject(target)
        }
        "lsof" | "locks" => {
            let mp = payload["mount_point"]
                .as_str()
                .or_else(|| payload["id"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            let locks = list_locks(mp);
            json!({ "success": true, "mount_point": mp, "locks": locks })
        }
        "health" => {
            let target = extract_target(payload);
            if let Some(p) = find_partition(target) {
                let clean = p.superblock_state == "clean";
                let dirty = !clean;
                let res = HealthResult {
                    healthy: clean,
                    clean,
                    hibernated: false,
                    dirty,
                    requires_root: !is_root(),
                    status: p.superblock_state.clone(),
                    message: format!("Superblock state for {} is '{}'.", p.bsd_name, p.superblock_state),
                };
                json!({ "success": true, "health": res })
            } else {
                json!({ "success": false, "message": format!("Partition '{}' not found.", target) })
            }
        }
        "doctor" => run_system_doctor(),
        "benchmark_partition" => {
            let target = extract_target(payload);
            json!(benchmark_partition(target))
        }
        "unlock_encrypted" => {
            let target = extract_target(payload);
            let enc_type = payload["encryption_type"].as_str().unwrap_or("geli");
            let pw = payload["passphrase"].as_str().unwrap_or("");
            let ro = payload["mode"].as_str().map_or(false, |m| m.eq_ignore_ascii_case("ro"));
            unlock_encrypted_volume(target, enc_type, pw, ro)
        }
        "inspect_image" => {
            let path = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            inspect_image(path)
        }
        "mount_image" => {
            let path = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            let mode = payload["mode"].as_str().unwrap_or("ro");
            mount_image(path, mode)
        }
        "unmount_image" => {
            let id = payload["id"]
                .as_str()
                .or_else(|| payload["mount_point"].as_str())
                .or_else(|| payload["target"].as_str())
                .unwrap_or("");
            unmount_image(id)
        }
        "hash_device" => {
            let path = payload["path"]
                .as_str()
                .or_else(|| payload["device_node"].as_str())
                .unwrap_or("");
            let max_bytes = payload["max_bytes"].as_u64();
            hash_device_or_file(path, max_bytes)
        }
        "save_rule" => {
            match serde_json::from_value::<PartitionRule>(payload["rule"].clone()) {
                Ok(rule) if !rule.gpt_uuid.trim().is_empty() => {
                    if rule.auto_mount_boot && !rule.ignored && !rule.filesystem.is_empty() {
                        let prereq = check_bsd_mount_prereqs(&rule.filesystem, &rule.mount_mode);
                        if prereq["ready"].as_bool() != Some(true) {
                            return json!({
                                "success": false,
                                "missing_engine": true,
                                "prereqs": prereq,
                                "message": prereq["message"].as_str().unwrap_or(
                                    "Cannot enable Auto-Mount on Boot: required BSD FUSE engine(s) are not installed."
                                )
                            });
                        }
                    }
                    let uuid = rule.gpt_uuid.clone();
                    match update_config(|cfg| {
                        cfg.partition_rules.insert(uuid, rule);
                    }) {
                        Ok(()) => json!({ "success": true, "message": "Partition rule saved." }),
                        Err(e) => json!({ "success": false, "message": e }),
                    }
                }
                Ok(_) => json!({ "success": false, "message": "Missing rule.gpt_uuid." }),
                Err(e) => json!({ "success": false, "message": format!("Invalid rule: {}", e) }),
            }
        }
        "save_global" => {
            match serde_json::from_value::<GlobalSettings>(payload["global_settings"].clone()) {
                Ok(mut gs) => {
                    if gs.auto_mount_on_boot {
                        let cfg = load_config();
                        let mut blocked = Vec::new();
                        for (uuid, rule) in &cfg.partition_rules {
                            if rule.enabled && !rule.ignored && rule.auto_mount_boot && !rule.filesystem.is_empty() {
                                let prereq = check_bsd_mount_prereqs(&rule.filesystem, &rule.mount_mode);
                                if prereq["ready"].as_bool() != Some(true) {
                                    blocked.push(format!("{}: {}", uuid, prereq["message"].as_str().unwrap_or("missing engine")));
                                }
                            }
                        }
                        if !blocked.is_empty() {
                            return json!({
                                "success": false,
                                "missing_engine": true,
                                "message": format!("Cannot enable Global Auto-Mount on Boot — install missing engines first: {}", blocked.join(" | "))
                            });
                        }
                    }
                    if !matches!(gs.mount_profile.as_str(), "normal" | "forensic" | "minimalist") {
                        gs.mount_profile = "normal".to_string();
                    }
                    match update_config(|cfg| {
                        cfg.global_settings = gs;
                    }) {
                        Ok(()) => json!({ "success": true, "message": "Global settings saved." }),
                        Err(e) => json!({ "success": false, "message": e }),
                    }
                }
                Err(e) => json!({ "success": false, "message": format!("Invalid global settings: {}", e) }),
            }
        }
        "check_mount_prereqs" => {
            let mode = payload["mode"].as_str().unwrap_or("ro");
            let fs = payload["filesystem"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
                .or_else(|| {
                    let t = extract_target(payload);
                    if t.is_empty() { None } else { find_partition(t).map(|p| p.filesystem) }
                })
                .unwrap_or_default();
            check_bsd_mount_prereqs(&fs, mode)
        }
        "set_mount_profile" => {
            let profile = payload["profile"].as_str().unwrap_or("normal");
            if !matches!(profile, "normal" | "forensic" | "minimalist") {
                return json!({ "success": false, "message": "Invalid profile (normal|forensic|minimalist)." });
            }
            match update_config(|cfg| {
                cfg.global_settings.mount_profile = profile.to_string();
            }) {
                Ok(()) => json!({ "success": true, "profile": profile, "message": format!("Mount profile set to '{}'.", profile) }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "install_system" => {
            if payload["async_job"].as_bool() != Some(false) {
                let label = payload["label"]
                    .as_str()
                    .unwrap_or("BSD FUSE Engines & Core Tools");
                return crate::installer_jobs::start_install_engine_job("install_system", label);
            }
            if !is_root() {
                return json!({
                    "success": false,
                    "message": "Root privileges required. Ensure root unimountd service is running."
                });
            }
            let flavor = detect_bsd_flavor();
            let (cmd_bin, args): (&str, Vec<&str>) = match flavor {
                crate::BsdFlavor::OpenBsd => ("pkg_add", vec!["-I", "ntfs_3g", "exfat-fuse", "e2fsprogs", "smartmontools"]),
                crate::BsdFlavor::NetBsd => ("pkgin", vec!["-y", "install", "fuse-ntfs-3g", "fuse-exfat", "e2fsprogs", "smartmontools"]),
                _ => ("pkg", vec!["install", "-y", "fusefs-ntfs", "fusefs-ext2", "fusefs-exfat", "fusefs-hfsfuse", "fusefs-bindfs", "smartmontools"]),
            };
            match std::process::Command::new(cmd_bin).args(&args).output() {
                Ok(o) if o.status.success() => json!({
                    "success": true,
                    "message": format!("Installed/verified BSD FUSE engines via {} successfully.", cmd_bin)
                }),
                Ok(o) => json!({
                    "success": false,
                    "message": format!("{} exited with error: {}", cmd_bin, String::from_utf8_lossy(&o.stderr).trim())
                }),
                Err(e) => json!({ "success": false, "message": format!("Failed running {}: {}", cmd_bin, e) }),
            }
        }
        "install_engine" => {
            let eng = payload["engine"].as_str().unwrap_or("").trim();
            let label = payload["label"].as_str().unwrap_or(eng);
            if payload["async_job"].as_bool() != Some(false) {
                return crate::installer_jobs::start_install_engine_job(eng, label);
            }
            if !is_root() {
                return json!({
                    "success": false,
                    "message": "Root privileges required. Ensure root unimountd service is running."
                });
            }
            let eng = eng.to_ascii_lowercase();
            if eng == "apfs-fuse" || eng == "apfs" {
                let build_script = r##"
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin
if command -v pkg >/dev/null 2>&1; then
  pkg install -y git cmake fusefs-libs3 pkgconf bzip2 python3 2>&1 || true
fi
WORK="$(mktemp -d /tmp/unimount-apfs-fuse.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
git clone --depth 1 --recurse-submodules https://github.com/sgan81/apfs-fuse.git "$WORK/src" 2>&1
python3 - "$WORK/src" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])

# 1. ApfsLib/Endian.h: BSD <sys/endian.h> bswap16/32/64 aliases
p = root / "ApfsLib/Endian.h"
s = p.read_text()
bsd_endian = """#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
#include <sys/endian.h>
#define bswap_16(x) bswap16(x)
#define bswap_32(x) bswap32(x)
#define bswap_64(x) bswap64(x)
#endif
"""
if "__FreeBSD__" not in s:
    s = s.replace("#ifdef __APPLE__", bsd_endian + "#ifdef __APPLE__", 1)
    p.write_text(s)

# 2. ApfsLib/Device.cpp & DeviceMac.h: enable DeviceMac backend on FreeBSD
for rel in ("ApfsLib/Device.cpp", "ApfsLib/DeviceMac.h"):
    p = root / rel
    p.write_text(p.read_text().replace("#ifdef __APPLE__", "#if defined(__APPLE__) || defined(__FreeBSD__)"))

# 3. ApfsLib/DeviceMac.cpp: DIOCGMEDIASIZE/DIOCGSECTORSIZE + sector-aligned pread for raw GEOM devices
p = root / "ApfsLib/DeviceMac.cpp"
s = p.read_text()
s = s.replace("#ifdef __APPLE__", "#if defined(__APPLE__) || defined(__FreeBSD__)")
s = s.replace("#include <iostream>", "#include <iostream>\n#include <vector>")
old_ioctl = """\t\tuint64_t sector_count = 0;
\t\tuint32_t sector_size = 0;

\t\tioctl(m_device, DKIOCGETBLOCKCOUNT, &sector_count);
\t\tioctl(m_device, DKIOCGETBLOCKSIZE, &sector_size);

\t\tm_size = sector_size * sector_count;"""
new_ioctl = """#ifdef __FreeBSD__
\t\toff_t mediasize = 0;
\t\tunsigned int sector_size = 512;
\t\tioctl(m_device, DIOCGMEDIASIZE, &mediasize);
\t\tioctl(m_device, DIOCGSECTORSIZE, &sector_size);
\t\tm_size = static_cast<uint64_t>(mediasize);
\t\tuint64_t sector_count = sector_size ? (m_size / sector_size) : 0;
\t\tif (sector_size >= 512) SetSectorSize(sector_size);
#else
\t\tuint64_t sector_count = 0;
\t\tuint32_t sector_size = 0;

\t\tioctl(m_device, DKIOCGETBLOCKCOUNT, &sector_count);
\t\tioctl(m_device, DKIOCGETBLOCKSIZE, &sector_size);

\t\tm_size = sector_size * sector_count;
#endif"""
s = s.replace(old_ioctl, new_ioctl, 1)

old_read = """bool DeviceMac::Read(void* data, uint64_t offs, uint64_t len)
{
\tsize_t nread;

\tnread = pread(m_device, data, len, offs);

\t// TODO: Better error handling ...
\treturn nread == len;
}"""
new_read = """bool DeviceMac::Read(void* data, uint64_t offs, uint64_t len)
{
\tif (len == 0) return true;
\tuint64_t sec = GetSectorSize() ? GetSectorSize() : 512;
\tif ((offs % sec) == 0 && (len % sec) == 0) {
\t\tssize_t nread = pread(m_device, data, len, static_cast<off_t>(offs));
\t\treturn nread == static_cast<ssize_t>(len);
\t}
\tuint64_t aligned_offs = (offs / sec) * sec;
\tuint64_t pad_head = offs - aligned_offs;
\tuint64_t aligned_len = ((pad_head + len + sec - 1) / sec) * sec;
\tstd::vector<uint8_t> buf(aligned_len);
\tssize_t nread = pread(m_device, buf.data(), aligned_len, static_cast<off_t>(aligned_offs));
\tif (nread < static_cast<ssize_t>(pad_head + len)) return false;
\tmemcpy(data, buf.data() + pad_head, len);
\treturn true;
}"""
s = s.replace(old_read, new_read, 1)
p.write_text(s)

# 4. ApfsLib/Util.cpp: termios password prompt on FreeBSD
p = root / "ApfsLib/Util.cpp"
p.write_text(p.read_text().replace("#if defined(__linux__) || defined(__APPLE__)", "#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__)"))

# 5. apfsfuse/ApfsFuse.cpp: FUSE3 headers, st_mtim, getxattr, ENOATTR fallback
p = root / "apfsfuse/ApfsFuse.cpp"
s = p.read_text()
s = s.replace("#ifdef __linux__", "#if defined(__linux__) || defined(__FreeBSD__)")
if "#ifndef ENODATA" not in s:
    s = s.replace("#include <sys/types.h>", "#include <sys/types.h>\n#include <errno.h>\n#ifndef ENODATA\n#define ENODATA ENOATTR\n#endif", 1)
p.write_text(s)

# 6. CMakeLists.txt: /usr/local include & library search paths
p = root / "CMakeLists.txt"
s = p.read_text()
if "/usr/local/lib" not in s:
    s = s.replace("include_directories(. 3rdparty/lzfse/src)", "include_directories(. 3rdparty/lzfse/src /usr/local/include)\nlink_directories(/usr/local/lib)", 1)
    p.write_text(s)
PY
mkdir -p "$WORK/src/build"
cd "$WORK/src/build"
cmake -DCMAKE_BUILD_TYPE=Release -DUSE_FUSE3=ON -DCMAKE_INSTALL_PREFIX=/usr/local .. 2>&1
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || echo 2)"
make -j"${NCPU}" apfs-fuse apfsutil 2>&1
install -m 755 apfs-fuse /usr/local/bin/apfs-fuse
install -m 755 apfsutil /usr/local/bin/apfsutil
echo "INSTALLED: /usr/local/bin/apfs-fuse and /usr/local/bin/apfsutil"
"##;
                return match std::process::Command::new("/bin/sh")
                    .args(["-c", build_script])
                    .output()
                {
                    Ok(o) if o.status.success() => json!({
                        "success": true,
                        "output": String::from_utf8_lossy(&o.stdout).trim(),
                        "message": "Built and installed /usr/local/bin/apfs-fuse successfully! You can now mount raw APFS partitions."
                    }),
                    Ok(o) => json!({
                        "success": false,
                        "output": format!("{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
                        "message": "apfs-fuse build failed. Check build output details."
                    }),
                    Err(e) => json!({ "success": false, "message": format!("Failed running apfs-fuse builder: {}", e) }),
                };
            }
            let flavor = detect_bsd_flavor();
            let (cmd_bin, pkg_name): (&str, &str) = match (flavor, eng.as_str()) {
                (crate::BsdFlavor::OpenBsd, "ntfs" | "ntfs-3g") => ("pkg_add", "ntfs_3g"),
                (crate::BsdFlavor::OpenBsd, "exfat") => ("pkg_add", "exfat-fuse"),
                (crate::BsdFlavor::OpenBsd, "ext4" | "fuse-ext2") => ("pkg_add", "e2fsprogs"),
                (crate::BsdFlavor::OpenBsd, "bindfs" | "fusefs-bindfs" | "uidmap") => ("pkg_add", "bindfs"),
                (crate::BsdFlavor::OpenBsd, _) => ("pkg_add", "smartmontools"),
                (crate::BsdFlavor::NetBsd, "ntfs" | "ntfs-3g") => ("pkgin", "fuse-ntfs-3g"),
                (crate::BsdFlavor::NetBsd, "exfat") => ("pkgin", "fuse-exfat"),
                (crate::BsdFlavor::NetBsd, "ext4" | "fuse-ext2") => ("pkgin", "e2fsprogs"),
                (crate::BsdFlavor::NetBsd, "bindfs" | "fusefs-bindfs" | "uidmap") => ("pkgin", "fuse-bindfs"),
                (crate::BsdFlavor::NetBsd, _) => ("pkgin", "smartmontools"),
                (_, "ntfs" | "ntfs-3g") => ("pkg", "fusefs-ntfs"),
                (_, "exfat") => ("pkg", "fusefs-exfat"),
                (_, "ext4" | "fuse-ext2") => ("pkg", "fusefs-ext2"),
                (_, "bindfs" | "fusefs-bindfs" | "uidmap") => ("pkg", "fusefs-bindfs"),
                (_, "hfs" | "hfsfuse") => ("pkg", "fusefs-hfsfuse"),
                (_, "qemu" | "forensics") => ("pkg", "smartmontools"),
                _ => ("pkg", "fusefs-ntfs"),
            };
            let args: Vec<&str> = match cmd_bin {
                "pkg_add" => vec!["-I", pkg_name],
                "pkgin" => vec!["-y", "install", pkg_name],
                _ => vec!["install", "-y", pkg_name],
            };
            match std::process::Command::new(cmd_bin).args(&args).output() {
                Ok(o) if o.status.success() => json!({
                    "success": true,
                    "output": String::from_utf8_lossy(&o.stdout).trim(),
                    "message": format!("Installed {} via {} successfully.", pkg_name, cmd_bin)
                }),
                Ok(o) => json!({
                    "success": false,
                    "output": String::from_utf8_lossy(&o.stderr).trim(),
                    "message": format!("Failed installing {} via {}.", pkg_name, cmd_bin)
                }),
                Err(e) => json!({ "success": false, "message": format!("Failed running {}: {}", cmd_bin, e) }),
            }
        }
        "install_job_status" => {
            let job_id = payload["job_id"].as_str().unwrap_or("");
            let since = payload["since_line"].as_u64().unwrap_or(0) as usize;
            crate::installer_jobs::get_install_job(job_id, since)
        }
        "install_jobs_list" => json!({
            "success": true,
            "jobs": crate::installer_jobs::list_install_jobs()
        }),
        "cancel_install_job" => {
            let job_id = payload["job_id"].as_str().unwrap_or("");
            crate::installer_jobs::cancel_install_job(job_id)
        }
        "open_finder" | "open_folder" => {
            let target = payload["path"]
                .as_str()
                .or_else(|| payload["mount_point"].as_str())
                .unwrap_or("");
            if target.trim().is_empty() {
                return json!({ "success": false, "message": "Missing path." });
            }
            let _ = std::process::Command::new("xdg-open").arg(target).spawn();
            json!({ "success": true, "message": format!("Opened {}.", target) })
        }
        "clear_recent_images" => {
            match update_config(|cfg| {
                cfg.recent_images.retain(|r| r.pinned);
            }) {
                Ok(()) => json!({ "success": true, "message": "Cleared unpinned recent images." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "pin_recent_image" => {
            let path = payload["file_path"].as_str().unwrap_or("");
            match update_config(|cfg| {
                if let Some(item) = cfg.recent_images.iter_mut().find(|r| r.file_path == path) {
                    item.pinned = !item.pinned;
                }
            }) {
                Ok(()) => json!({ "success": true, "message": "Updated pin status." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "remove_recent_image" => {
            let path = payload["file_path"].as_str().unwrap_or("");
            match update_config(|cfg| {
                cfg.recent_images.retain(|r| r.file_path != path);
            }) {
                Ok(()) => json!({ "success": true, "message": "Removed recent image." }),
                Err(e) => json!({ "success": false, "message": e }),
            }
        }
        "logs" => {
            let limit = payload["limit"].as_u64().unwrap_or(150).min(1000) as usize;
            json!({ "success": true, "logs": read_recent_logs(limit) })
        }
        // --- Phase 6: FreeBSD Kernel-Grade Storage Hypervisor Actions ---
        "geom_topology" => crate::geom_kernel::query_live_geom_topology(),
        "gnop_create" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for gnop." });
            }
            let dev = extract_target(payload);
            let ss = payload["sectorsize"].as_u64().map(|v| v as u32);
            let delay = payload["delay_ms"].as_u64().map(|v| v as u32);
            let rerr = payload["read_err_pct"].as_u64().map(|v| v as u32);
            crate::geom_kernel::gnop_create_ro(&dev, ss, delay, rerr)
        }
        "gnop_destroy" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for gnop." });
            }
            let dev = extract_target(payload);
            let force = payload["force"].as_bool().unwrap_or(false);
            crate::geom_kernel::gnop_destroy(&dev, force)
        }
        "gpart_backup" => {
            let disk = payload["disk"]
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| extract_target(payload).to_string());
            crate::geom_kernel::gpart_backup(&disk)
        }
        "kld_load" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for kldload." });
            }
            let module = payload["module"].as_str().unwrap_or("");
            crate::geom_kernel::ensure_kld_module(module)
        }
        "tarfs_mount" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for tarfs." });
            }
            let archive = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            let mp = payload["mount_point"].as_str().unwrap_or("");
            crate::geom_kernel::mount_tarfs_archive(archive, mp)
        }
        "zfs_datasets" => crate::zfs_freebsd::list_zfs_datasets(),
        "zfs_import_altroot" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for zpool import." });
            }
            let pool = payload["pool"].as_str().unwrap_or("");
            let ro = payload["read_only"].as_bool().unwrap_or(true);
            let rescue = payload["rescue"].as_bool().unwrap_or(false);
            let cp = payload["checkpoint"].as_bool().unwrap_or(true);
            crate::zfs_freebsd::import_pool_altroot(pool, ro, rescue, cp)
        }
        "zfs_checkpoint" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for zpool checkpoint." });
            }
            let pool = payload["pool"].as_str().unwrap_or("");
            let mode = payload["mode"].as_str().unwrap_or("create");
            crate::zfs_freebsd::zpool_checkpoint_action(pool, mode)
        }
        "bectl_list" => crate::zfs_freebsd::bectl_list(),
        "bectl_mount" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for bectl." });
            }
            let be = payload["name"].as_str().unwrap_or("");
            let unmount = payload["unmount"].as_bool().unwrap_or(false);
            crate::zfs_freebsd::bectl_mount_action(be, unmount)
        }
        "zfs_allow" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for zfs allow." });
            }
            let ds = payload["dataset"].as_str().unwrap_or("");
            let user = payload["user"].as_str().unwrap_or("");
            crate::zfs_freebsd::zfs_allow_user(ds, user)
        }
        "capsicum_inspect" => {
            let path = payload["file_path"]
                .as_str()
                .or_else(|| payload["path"].as_str())
                .unwrap_or("");
            crate::capsicum::inspect_magic_sandboxed(path)
        }
        "efi_boot_list" => crate::hardware_bsd::efi_list_boot_entries(),
        "efi_next_boot" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for efibootmgr." });
            }
            let bn = payload["boot_num"].as_str().unwrap_or("");
            crate::hardware_bsd::efi_set_next_boot(bn)
        }
        "drive_telemetry" => {
            let disk = payload["disk"]
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| extract_target(payload).to_string());
            crate::hardware_bsd::drive_telemetry(&disk)
        }
        "cam_rescan" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for camcontrol." });
            }
            crate::hardware_bsd::cam_rescan_all()
        }
        "jail_list" => crate::hardware_bsd::jail_list(),
        "jail_mount_nullfs" => {
            if !is_root() {
                return json!({ "success": false, "message": "Root privileges required for mount_nullfs." });
            }
            let src = payload["source_mp"].as_str().unwrap_or("");
            let jroot = payload["jail_root"].as_str().unwrap_or("");
            let rel = payload["rel_target"].as_str().unwrap_or("mnt/unimount");
            let ro = payload["read_only"].as_bool().unwrap_or(true);
            crate::hardware_bsd::jail_mount_nullfs(src, jroot, rel, ro)
        }
        other => json!({
            "success": false,
            "message": format!("Unsupported action '{}' on BSD daemon.", other)
        }),
    }
}

pub fn check_bsd_mount_prereqs(filesystem: &str, mode: &str) -> Value {
    let fs = filesystem.trim().to_ascii_lowercase();
    let rw = mode.eq_ignore_ascii_case("rw");
    let eng = detect_engines();
    let mut items: Vec<Value> = Vec::new();

    let mut add = |name: &str, installed: bool, required: bool, engine_id: &str, detail: &str| {
        items.push(json!({
            "name": name,
            "installed": installed,
            "required": required,
            "engine_id": engine_id,
            "detail": detail,
        }));
    };

    match fs.as_str() {
        "ufs" | "ufs2" | "ffs" | "fat32" | "vfat" | "msdosfs" | "hammer" | "hammer2" => {
            add("BSD Native Kernel Driver", true, true, "", "Built-in BSD kernel filesystem");
        }
        "zfs" => {
            let zfs_ok = eng["zfs_native"].as_bool().unwrap_or(false);
            add("OpenZFS Kernel (zfs / zpool)", zfs_ok, true, "", if zfs_ok { "Ready" } else { "OpenZFS not available" });
        }
        "apfs" => {
            let apfs_ok = eng["apfs_fuse_native"].as_bool().unwrap_or(false);
            add("apfs-fuse (Raw GEOM FUSE3)", apfs_ok, true, "apfs-fuse", if apfs_ok { "/usr/local/bin/apfs-fuse" } else { "Click 1-Click Install apfs-fuse" });
        }
        "ntfs" => {
            let ntfs_ok = eng["ntfs_3g"].as_bool().unwrap_or(false);
            add("ntfs-3g (fusefs-ntfs)", ntfs_ok, true, "ntfs-3g", if ntfs_ok { "Installed" } else { "Missing — install fusefs-ntfs" });
        }
        "exfat" => {
            let exfat_ok = eng["fuse_exfat"].as_bool().unwrap_or(false);
            add("fusefs-exfat", exfat_ok, true, "exfat", if exfat_ok { "Installed" } else { "Missing — install fusefs-exfat" });
        }
        "ext4" | "ext3" | "ext2" => {
            if rw {
                let ext_ok = eng["fuse_ext2"].as_bool().unwrap_or(false);
                add("fuse-ext2 (fusefs-ext2)", ext_ok, true, "fuse-ext2", if ext_ok { "Installed" } else { "Required for EXT4 R/W" });
            } else {
                add("BSD Kernel ext2fs / fuse-ext2", true, true, "fuse-ext2", "Kernel ext2fs Ready");
            }
        }
        "hfs+" | "hfsplus" | "hfsx" | "hfs" => {
            let hfs_ok = eng["fuse_hfs"].as_bool().unwrap_or(false);
            add("hfsfuse (fusefs-hfsfuse)", hfs_ok, true, "hfsfuse", if hfs_ok { "Installed" } else { "Missing — install fusefs-hfsfuse" });
        }
        _ => {
            add("BSD Base Mount Stack", true, true, "", "Base OS");
        }
    }

    let missing: Vec<String> = items
        .iter()
        .filter(|i| i["required"] == true && i["installed"] != true)
        .filter_map(|i| i["name"].as_str().map(|s| s.to_string()))
        .collect();
    let ready = missing.is_empty();
    let message = if ready {
        format!("All required BSD engines for {} ({}) are installed.", fs.to_uppercase(), mode.to_uppercase())
    } else {
        format!(
            "Missing required BSD engine(s) for {} ({}): {}. Install them first before mounting.",
            fs.to_uppercase(),
            mode.to_uppercase(),
            missing.join(", ")
        )
    };
    json!({
        "success": true,
        "ready": ready,
        "filesystem": fs,
        "mode": mode.to_ascii_lowercase(),
        "items": items,
        "missing": missing,
        "message": message
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dispatch_status_and_doctor() {
        let st = dispatch_action("status", &json!({}));
        assert_eq!(st["success"], true);
        assert_eq!(st["platform"], "bsd");
        let doc = dispatch_action("doctor", &json!({}));
        assert_eq!(doc["success"], true);
    }
}
