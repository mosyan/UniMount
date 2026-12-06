//! Docker / Podman / OCI Container Layer Inspector
//!
//! Allows developers and forensic analysts to inspect container filesystems directly
//! at a mount point WITHOUT running `docker exec` or booting an untrusted container:
//! 1. Live overlay2/overlay layers under `/var/lib/docker/overlay2` or `/var/lib/containers/storage/overlay`
//! 2. Exported Docker / OCI image tarballs (`docker save` / `podman save` with `manifest.json`)

use crate::config::update_mounted_images;
use crate::engines::{find_binary, staging_base_dir};
use crate::linux_disk::default_mount_base;
use crate::logging::log;
use crate::models::MountedImage;
use crate::naming::sanitize_volume_name;
use crate::security::is_root;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerLayerInfo {
    pub runtime: String,
    pub id: String,
    pub has_merged: bool,
    pub path: String,
}

const DOCKER_OVERLAY_ROOT: &str = "/var/lib/docker/overlay2";
const PODMAN_OVERLAY_ROOT: &str = "/var/lib/containers/storage/overlay";

/// Discover live Docker (`overlay2`) and Podman (`overlay`) container layers on the host.
pub fn list_container_overlays() -> Vec<ContainerLayerInfo> {
    let mut layers = Vec::new();
    for (runtime, root) in [
        ("docker", DOCKER_OVERLAY_ROOT),
        ("podman", PODMAN_OVERLAY_ROOT),
    ] {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if name == "l" || name.ends_with("-init") || !entry.path().is_dir() {
                continue;
            }
            let merged = entry.path().join("merged");
            let diff = entry.path().join("diff");
            if merged.is_dir() || diff.is_dir() {
                layers.push(ContainerLayerInfo {
                    runtime: runtime.to_string(),
                    id: name,
                    has_merged: merged.is_dir(),
                    path: if merged.is_dir() { merged } else { diff }
                        .to_string_lossy()
                        .to_string(),
                });
            }
        }
    }
    layers.truncate(64);
    layers
}

/// Extract ordered layer tar paths from a Docker `manifest.json` file.
pub fn parse_docker_manifest_layers(manifest_json: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<Value>(manifest_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(arr) = val.as_array() {
        if let Some(first) = arr.first() {
            if let Some(layers) = first["Layers"].as_array() {
                for l in layers {
                    if let Some(s) = l.as_str() {
                        if !s.contains("..") && !s.starts_with('/') {
                            out.push(s.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

fn is_safe_layer_id(id: &str) -> bool {
    let s = id.trim();
    (8..=128).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Mount a Docker/Podman overlay layer ID OR an exported OCI/Docker image `.tar` strictly Read-Only.
pub fn mount_container_target(target: &str) -> Value {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return json!({ "success": false, "message": "Missing container layer ID or tarball path." });
    }

    // Mode A: Exported Docker/OCI tarball (`docker save` / `podman save`)
    let path = Path::new(trimmed);
    if path.is_file() {
        return mount_oci_tarball(path);
    }

    // Mode B: Live Docker / Podman overlay2 layer ID
    if !is_root() {
        return json!({
            "success": false,
            "requires_root": true,
            "message": "Root privileges required to inspect /var/lib/docker/overlay2 or Podman layers."
        });
    }
    if !is_safe_layer_id(trimmed) {
        return json!({
            "success": false,
            "message": format!("Invalid container layer ID or non-existent tarball '{}'.", trimmed)
        });
    }

    let mut found: Option<(String, PathBuf)> = None;
    for (rt, root) in [
        ("docker-overlay2", DOCKER_OVERLAY_ROOT),
        ("podman-overlay", PODMAN_OVERLAY_ROOT),
    ] {
        let base = Path::new(root).join(trimmed);
        if base.join("merged").is_dir() {
            found = Some((rt.to_string(), base.join("merged")));
            break;
        }
        if base.join("diff").is_dir() {
            found = Some((rt.to_string(), base.join("diff")));
            break;
        }
    }
    let Some((engine, src_dir)) = found else {
        return json!({
            "success": false,
            "message": format!("Container layer '{}' not found under Docker or Podman storage.", trimmed)
        });
    };

    let short_id: String = trimmed.chars().take(12).collect();
    let mount_dir = default_mount_base().join(format!("OCI_{}_{}", sanitize_volume_name(&short_id), rand::random::<u16>()));
    if let Err(e) = fs::create_dir_all(&mount_dir) {
        return json!({ "success": false, "message": e.to_string() });
    }
    let mp_str = mount_dir.to_string_lossy().to_string();
    let src_str = src_dir.to_string_lossy().to_string();

    // Strict Read-Only bind mount (2-step Linux mount --bind + --make-rslave + remount,ro,bind)
    let bound = Command::new("mount")
        .args(["--bind", &src_str, &mp_str])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !bound {
        let _ = fs::remove_dir(&mount_dir);
        return json!({ "success": false, "message": format!("Failed bind-mounting container layer {}", src_str) });
    }
    let _ = Command::new("mount").args(["--make-rslave", &mp_str]).status();
    let ro_ok = Command::new("mount")
        .args(["-o", "remount,ro,bind", &mp_str])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ro_ok {
        let _ = Command::new("umount").arg(&mp_str).status();
        let _ = fs::remove_dir(&mount_dir);
        return json!({ "success": false, "message": format!("Failed enforcing Read-Only bind remount on container layer {}", src_str) });
    }

    let id = format!("oci_{}_{}", short_id, rand::random::<u16>());
    update_mounted_images(|items| {
        items.push(MountedImage {
            id: id.clone(),
            file_path: src_str,
            file_name: format!("container:{}", short_id),
            format: "oci".to_string(),
            engine,
            mount_point: mp_str.clone(),
            dev_node: None,
            staging_dir: None,
            pid: None,
            mode: "ro".to_string(),
            overlay: false,
            overlay_path: None,
            sub_mounts: Vec::new(),
            mounted_at: Utc::now().to_rfc3339(),
        });
    });
    log("INFO", &format!("[OCI] Mounted container layer {} Read-Only at {}", short_id, mp_str));

    json!({
        "success": true,
        "id": id,
        "mount_point": mp_str,
        "mode": "ro",
        "message": format!("SUKSES: Container layer {} mounted Read-Only at {}", short_id, mp_str)
    })
}

fn mount_oci_tarball(tar_path: &Path) -> Value {
    let Some(tar_bin) = find_binary("bsdtar").or_else(|| find_binary("tar")) else {
        return json!({ "success": false, "missing_engine": true, "message": "`tar` or `bsdtar` is required." });
    };
    let fname = tar_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("container.tar")
        .to_string();
    let id = format!("oci_tar_{}_{}", sanitize_volume_name(&fname), rand::random::<u16>());
    let stage = staging_base_dir("staging").join(&id);
    let raw_dir = stage.join("raw");
    let rootfs_dir = stage.join("rootfs");
    if let Err(e) = fs::create_dir_all(&raw_dir).and_then(|_| fs::create_dir_all(&rootfs_dir)) {
        return json!({ "success": false, "message": e.to_string() });
    }

    let tar_is_bsdtar = Path::new(&tar_bin)
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s == "bsdtar")
        .unwrap_or(false);
    let safe_tar_extract = |archive: &Path, dest: &Path| -> bool {
        let mut args: Vec<String> = vec![
            "-xf".to_string(),
            archive.to_string_lossy().to_string(),
            "-C".to_string(),
            dest.to_string_lossy().to_string(),
            "--no-same-owner".to_string(),
            "--no-same-permissions".to_string(),
        ];
        if tar_is_bsdtar {
            args.push("--secure".to_string());
        } else {
            args.push("--no-overwrite-dir".to_string());
        }
        Command::new(&tar_bin)
            .args(&args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    let extracted = safe_tar_extract(tar_path, &raw_dir);
    if !extracted {
        let _ = fs::remove_dir_all(&stage);
        return json!({ "success": false, "message": format!("Failed unpacking OCI/Docker tarball {:?}", tar_path) });
    }
    strip_escaping_symlinks(&raw_dir, &raw_dir);

    // If Docker `manifest.json` is present, stack each layer in order into `rootfs/`,
    // stripping any absolute or escaping symlinks between layers to block cross-layer traversal!
    let mut layer_count = 0usize;
    if let Ok(manifest) = fs::read_to_string(raw_dir.join("manifest.json")) {
        for layer_rel in parse_docker_manifest_layers(&manifest) {
            let layer_file = raw_dir.join(&layer_rel);
            if layer_file.is_file() {
                let _ = safe_tar_extract(&layer_file, &rootfs_dir);
                strip_escaping_symlinks(&rootfs_dir, &rootfs_dir);
                layer_count += 1;
            }
        }
    }

    let final_mp = if layer_count > 0 { rootfs_dir } else { raw_dir };
    let mp_str = final_mp.to_string_lossy().to_string();
    update_mounted_images(|items| {
        items.push(MountedImage {
            id: id.clone(),
            file_path: tar_path.to_string_lossy().to_string(),
            file_name: fname.clone(),
            format: "oci".to_string(),
            engine: "oci-layer-inspector".to_string(),
            mount_point: mp_str.clone(),
            dev_node: None,
            staging_dir: Some(stage.to_string_lossy().to_string()),
            pid: None,
            mode: "ro".to_string(),
            overlay: false,
            overlay_path: None,
            sub_mounts: Vec::new(),
            mounted_at: Utc::now().to_rfc3339(),
        });
    });
    log("INFO", &format!("[OCI] Unpacked {} ({} layer(s)) at {}", fname, layer_count, mp_str));

    json!({
        "success": true,
        "id": id,
        "layers": layer_count,
        "mount_point": mp_str,
        "message": format!("SUKSES: Inspected OCI/Docker image '{}' ({} layer(s)) at {}", fname, layer_count, mp_str)
    })
}

/// Recursively remove any symlinks pointing outside `root` (or absolute targets) inside an
/// extracted untrusted OCI/Docker layer so subsequent layers cannot follow them onto the Host OS.
fn strip_escaping_symlinks(root: &Path, dir: &Path) {
    let Ok(canon_root) = fs::canonicalize(root) else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = p.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let unsafe_link = match fs::read_link(&p) {
                Ok(target) => {
                    if target.is_absolute() {
                        true
                    } else {
                        let resolved = p.parent().unwrap_or(root).join(&target);
                        match fs::canonicalize(&resolved) {
                            Ok(c) => !c.starts_with(&canon_root),
                            Err(_) => target
                                .components()
                                .any(|c| matches!(c, std::path::Component::ParentDir)),
                        }
                    }
                }
                Err(_) => true,
            };
            if unsafe_link {
                let _ = fs::remove_file(&p);
            }
        } else if meta.is_dir() {
            strip_escaping_symlinks(&canon_root, &p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_docker_manifest_layers() {
        let sample = r#"[{"Config":"abc.json","RepoTags":["alpine:latest"],"Layers":["layer1/layer.tar","../evil.tar","layer2/layer.tar"]}]"#;
        let layers = parse_docker_manifest_layers(sample);
        assert_eq!(layers, vec!["layer1/layer.tar", "layer2/layer.tar"]);
    }

    #[test]
    fn test_strip_escaping_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("etc");
        fs::create_dir_all(&inner).unwrap();
        fs::write(inner.join("safe.txt"), "ok").unwrap();

        let safe_link = root.path().join("good_link");
        let abs_escape = root.path().join("abs_evil");
        let rel_escape = inner.join("rel_evil");
        std::os::unix::fs::symlink("etc/safe.txt", &safe_link).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &abs_escape).unwrap();
        std::os::unix::fs::symlink("../../../../etc/passwd", &rel_escape).unwrap();

        strip_escaping_symlinks(root.path(), root.path());
        assert!(safe_link.symlink_metadata().is_ok());
        assert!(abs_escape.symlink_metadata().is_err());
        assert!(rel_escape.symlink_metadata().is_err());
    }
}
