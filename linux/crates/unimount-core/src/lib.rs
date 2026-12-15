//! UniMount Linux Native Core Library
//!
//! Provides native Linux block-device discovery, raw superblock & 64KB+512B magic-byte
//! detection, kernel/FUSE3 mounting, 0-bit BLKROSET write-blocker, unified dm-crypt/LUKS2/
//! BitLocker/VeraCrypt unlocking, zero-copy loop/QEMU-NBD disk images & CoW overlays,
//! crash sentinel recovery, 15s syncfs RW flush, diagnostics, and hardened API primitives.

pub mod benchmark;
pub mod config;
pub mod containers;
pub mod crypto;
pub mod desktop_integration;
pub mod diagnostics;
pub mod dispatcher;
pub mod doctor;
pub mod engines;
pub mod forensics;
pub mod freebsd_bridge;
pub mod fstab;
pub mod gaming;
pub mod hardware_linux;
pub mod images;
pub mod installer_jobs;
pub mod keyring;
pub mod linux_disk;
pub mod locks;
pub mod logging;
pub mod magic;
pub mod models;
pub mod mount;
pub mod mutation_audit;
pub mod naming;
pub mod prompt_state;
pub mod ptable_backup;
pub mod remote;
pub mod rescue;
pub mod security;
pub mod storage_linux;
pub mod superblock;
pub mod udev_guard;
pub mod ufs2;
pub mod virtiofs;
pub mod zfs;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const API_HOST: &str = "127.0.0.1";
pub const API_PORT: u16 = 19845;
pub const PLATFORM_NAME: &str = "linux";
