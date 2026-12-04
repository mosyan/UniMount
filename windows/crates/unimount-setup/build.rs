use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_embedded_msi)");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dest_msi = out_dir.join("embedded.msi");
    let dest_sha = out_dir.join("embedded.msi.sha256");

    // Look for pre-built MSI from UNIMOUNT_MSI_PATH env var or ../../dist/UniMount-1.0.0-*.msi
    let msi_candidates = [
        env::var("UNIMOUNT_MSI_PATH").ok().map(PathBuf::from),
        Some(manifest_dir.join("../../dist/UniMount-1.0.0-win-x64.msi")),
        Some(manifest_dir.join("../../dist/UniMount-1.0.0-x64.msi")),
        Some(manifest_dir.join("../../dist/UniMount-1.0.0-win-x86.msi")),
        Some(manifest_dir.join("../../dist/UniMount-1.0.0-x86.msi")),
    ];

    let mut embedded = false;
    for cand in msi_candidates.into_iter().flatten() {
        if cand.is_file() {
            println!("cargo:rerun-if-changed={}", cand.display());
            fs::copy(&cand, &dest_msi).expect("Failed to copy embedded MSI into OUT_DIR");
            embedded = true;
            break;
        }
    }

    if !embedded {
        // Fallback placeholder so `cargo check` works before MSI is built
        fs::write(&dest_msi, b"").expect("Failed to write placeholder embedded.msi");
    }

    let bytes = fs::read(&dest_msi).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    fs::write(&dest_sha, &hex).expect("Failed to write embedded.msi.sha256");

    if embedded && bytes.len() > 65_536 {
        println!("cargo:rustc-cfg=has_embedded_msi");
    }

    println!("cargo:rerun-if-env-changed=UNIMOUNT_MSI_PATH");
    tauri_build::build();
}

