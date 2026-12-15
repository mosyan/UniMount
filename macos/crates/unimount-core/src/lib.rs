//! UniMount macOS Native Edition — Core Library (Rust v2.0)
//!
//! Universal2 (`arm64` + `x86_64`, macOS 11 Big Sur → macOS 27 Golden Gate):
//! - Runtime Hardware/Chip/OCLP/AMD Capability Prober & Mach-O Slice Verifier
//! - Native Darwin `libproc` (<5ms) lock detection & `F_NOCACHE` raw superblock inspection
//! - Multi-Engine Mounting (FSKit, FUSE-T, macFUSE, NTFS-3G, fuse2fs, fuse-ufs, OpenZFS, VirtioFS/HVF/AMD-TCG)
//! - APFS `clonefile(2)` Zero-Byte CoW, APFS Local Snapshots, Time Machine `.sparsebundle` Doctor
//! - Chain-of-Custody Pure-Rust Dual Hasher (`SHA-256` + `BLAKE3`), `ddrescue`, Keychain + TouchID
//! - Apple Silicon / Asahi Linux Anti-Brick Guard & OpenCore EFI/OC Protection

pub mod apfs;
pub mod boot_switcher;
pub mod config;
pub mod crypto;
pub mod darwin_disk;
pub mod diagnostics;
pub mod dispatcher;
pub mod doctor;
pub mod engines;
pub mod forensics;
pub mod freebsd_bridge;
pub mod images;
pub mod installer_jobs;
pub mod keychain;
pub mod libproc_locks;
pub mod logging;
pub mod macho_guard;
pub mod magic;
pub mod models;
pub mod mount;
pub mod naming;
pub mod platform_probe;
pub mod prompt_state;
pub mod security;
pub mod superblock;
pub mod telemetry;
pub mod ufs2;
pub mod vm_bridge;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const API_HOST: &str = "127.0.0.1";
pub const API_PORT: u16 = 19845;
pub const PLATFORM_NAME: &str = "macos";

pub fn active_api_port() -> u16 {
    std::env::var("UNIMOUNT_API_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(API_PORT)
}
