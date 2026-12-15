//! UniMount Core Engine — Windows Native Edition (Strict Non-WSL)
//!
//! Provides full feature parity with macOS `unimountd.rb`:
//! - GPT Partition UUID binding & Raw Superblock Inspector
//! - 64KB + 512B Trailer Magic-Bytes Detector (28+ formats)
//! - Smart Volume Naming & Drive Letter / Mount Point Resolver
//! - Multi-Engine Dispatcher (Native Windows, WinFsp, Ext2Fsd, WinBtrfs, OpenZFS, QEMU WHPX)
//! - Forensic 0-Bit Write-Blocker & Mount Profiles (Normal / Forensic / Minimalist)
//! - Smart Disk Doctor, Windows Fast Startup Guard, & Restart Manager Lock Inspector
//! - Encrypted Drive Unlocker (Native BitLocker, VeraCrypt, LUKS/LUKS2 via WHPX)
//! - Images, Archives, CoW Overlay (Differencing VHDX / QCOW2), Inspector & Quick Convert
//! - Quick I/O Speed Benchmark, S.M.A.R.T. Telemetry, & Debug Bundle Export

pub mod benchmark;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod dispatcher;
pub mod doctor;
pub mod engines;
pub mod images;
pub mod installer_jobs;
pub mod logging;
pub mod magic;
pub mod models;
pub mod mount;
pub mod naming;
pub mod security;
pub mod superblock;
pub mod ufs2;
pub mod win32_disk;

pub const VERSION: &str = "1.0.0";
pub const API_PORT: u16 = 19_845;
pub const API_HOST: &str = "127.0.0.1";
pub const SERVICE_NAME: &str = "UniMountService";
pub const SERVICE_DISPLAY_NAME: &str = "UniMount Privileged Disk & Multi-Boot Guard Service";

