//! UniMount Core Engine — BSD Family Edition
//!
//! Supports FreeBSD (including GhostBSD, NomadBSD, HardenedBSD, MidnightBSD),
//! NetBSD, OpenBSD, and DragonFly BSD — from modern releases back to legacy/EOL versions.

pub mod benchmark;
pub mod bsd_disk;
pub mod capsicum;
pub mod config;
pub mod crypto;
pub mod dispatcher;
pub mod doctor;
pub mod engines;
pub mod forensics;
pub mod geom_kernel;
pub mod hardware_bsd;
pub mod images;
pub mod installer_jobs;
pub mod locks;
pub mod logging;
pub mod magic;
pub mod models;
pub mod mount;
pub mod naming;
pub mod security;
pub mod superblock;
pub mod ufs2;
pub mod zfs_freebsd;

pub const VERSION: &str = "2.0.0";
pub const API_PORT: u16 = 19_845;
pub const API_HOST: &str = "127.0.0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BsdFlavor {
    FreeBsd,
    GhostBsd,
    NomadBsd,
    HardenedBsd,
    MidnightBsd,
    NetBsd,
    OpenBsd,
    DragonFlyBsd,
}

impl BsdFlavor {
    pub fn as_str(&self) -> &'static str {
        match self {
            BsdFlavor::FreeBsd => "freebsd",
            BsdFlavor::GhostBsd => "ghostbsd",
            BsdFlavor::NomadBsd => "nomadbsd",
            BsdFlavor::HardenedBsd => "hardenedbsd",
            BsdFlavor::MidnightBsd => "midnightbsd",
            BsdFlavor::NetBsd => "netbsd",
            BsdFlavor::OpenBsd => "openbsd",
            BsdFlavor::DragonFlyBsd => "dragonfly",
        }
    }

    pub fn is_freebsd_family(&self) -> bool {
        matches!(
            self,
            BsdFlavor::FreeBsd
                | BsdFlavor::GhostBsd
                | BsdFlavor::NomadBsd
                | BsdFlavor::HardenedBsd
                | BsdFlavor::MidnightBsd
        )
    }
}

/// Detect the running BSD flavor at runtime cleanly without failing on older BSDs.
pub fn detect_bsd_flavor() -> BsdFlavor {
    if cfg!(target_os = "openbsd") {
        return BsdFlavor::OpenBsd;
    }
    if cfg!(target_os = "netbsd") {
        return BsdFlavor::NetBsd;
    }
    if cfg!(target_os = "dragonfly") {
        return BsdFlavor::DragonFlyBsd;
    }
    if std::path::Path::new("/etc/ghostbsd-version").exists() {
        return BsdFlavor::GhostBsd;
    }
    if std::path::Path::new("/nomadbsd_version").exists()
        || std::path::Path::new("/etc/nomadbsd").exists()
    {
        return BsdFlavor::NomadBsd;
    }
    if std::path::Path::new("/etc/hardenedbsd-release").exists() {
        return BsdFlavor::HardenedBsd;
    }
    if let Ok(os) = std::fs::read_to_string("/etc/os-release") {
        let lower = os.to_lowercase();
        if lower.contains("ghostbsd") {
            return BsdFlavor::GhostBsd;
        }
        if lower.contains("nomadbsd") {
            return BsdFlavor::NomadBsd;
        }
        if lower.contains("hardenedbsd") {
            return BsdFlavor::HardenedBsd;
        }
        if lower.contains("midnightbsd") {
            return BsdFlavor::MidnightBsd;
        }
    }
    BsdFlavor::FreeBsd
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bsd_flavor_detection_works() {
        let fl = detect_bsd_flavor();
        assert!(!fl.as_str().is_empty());
        if cfg!(target_os = "freebsd") {
            assert!(fl.is_freebsd_family());
        }
    }
}
