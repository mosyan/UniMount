use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dest_msi = out_dir.join("embedded.msi");

    // Look for pre-built MSI from UNIMOUNT_MSI_PATH env var or ../../dist/UniMount-1.0.0-win-x64.msi
    let msi_candidates = [
        env::var("UNIMOUNT_MSI_PATH").ok().map(PathBuf::from),
        Some(manifest_dir.join("../../dist/UniMount-1.0.0-win-x64.msi")),
        Some(manifest_dir.join("../../dist/UniMount-1.0.0-win-x86.msi")),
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

    println!("cargo:rerun-if-env-changed=UNIMOUNT_MSI_PATH");
    tauri_build::build();
}

