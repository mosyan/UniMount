//! Dual-Homebrew & Mach-O Slice Verifier (Anti-Crash Intel → M-Series Migration)
//!
//! Reads the Mach-O header (32 bytes for thin 64-bit, or Fat Universal header)
//! to verify that any external `.dylib` or binary helper contains a slice matching
//! the currently running process architecture (`CPU_TYPE_ARM64` vs `CPU_TYPE_X86_64`).
//! Prioritizes `/opt/homebrew` on Apple Silicon and `/usr/local` on Intel/AMD.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
pub const FAT_CIGAM: u32 = 0xBEBA_FECA;
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
pub const FAT_CIGAM_64: u32 = 0xBFBA_FECA;

pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachOSlices {
    Thin(u32),
    Universal(Vec<u32>),
    ScriptOrOther,
    Unreadable,
}

pub fn current_process_cputype() -> u32 {
    if cfg!(target_arch = "aarch64") {
        CPU_TYPE_ARM64
    } else {
        CPU_TYPE_X86_64
    }
}

/// Inspect Mach-O slices in a binary or dynamic library without spawning `file` or `lipo`.
pub fn inspect_macho_slices(path: &Path) -> MachOSlices {
    let Ok(mut f) = File::open(path) else {
        return MachOSlices::Unreadable;
    };
    let mut buf = [0u8; 256];
    let n = match f.read(&mut buf) {
        Ok(n) if n >= 8 => n,
        _ => return MachOSlices::Unreadable,
    };

    // Shell / interpreted scripts start with `#!`
    if &buf[0..2] == b"#!" {
        return MachOSlices::ScriptOrOther;
    }

    let magic_le = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);

    // Thin 64-bit Mach-O (little-endian on both arm64 & x86_64)
    if magic_le == MH_MAGIC_64 {
        let cputype = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return MachOSlices::Thin(cputype);
    }
    if magic_be == MH_MAGIC_64 || magic_le == MH_CIGAM_64 {
        let cputype = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return MachOSlices::Thin(cputype);
    }

    // Fat Universal Mach-O (always big-endian header)
    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let is_fat64 = magic_be == FAT_MAGIC_64;
        let nfat = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        let stride = if is_fat64 { 32 } else { 20 };
        let mut slices = Vec::new();
        for i in 0..nfat.min(8) {
            let off = 8 + i * stride;
            if off + 4 <= n {
                let cpu = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                slices.push(cpu);
            }
        }
        return MachOSlices::Universal(slices);
    }

    MachOSlices::ScriptOrOther
}

/// Returns true if a binary/dylib is compatible with the current process architecture
/// (or is a script / universal fat binary containing our arch slice).
pub fn is_macho_compatible_with_host(path: &Path) -> bool {
    let target = current_process_cputype();
    match inspect_macho_slices(path) {
        MachOSlices::Thin(cpu) => cpu == target,
        MachOSlices::Universal(cpus) => cpus.contains(&target),
        MachOSlices::ScriptOrOther => true,
        MachOSlices::Unreadable => false,
    }
}

/// Returns true if a dynamic library (`.dylib`) strictly matches our process architecture.
/// Unlike binaries (which could run under Rosetta 2), `dlopen` MUST match the exact process arch!
pub fn is_dylib_safe_to_dlopen(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let target = current_process_cputype();
    match inspect_macho_slices(path) {
        MachOSlices::Thin(cpu) => cpu == target,
        MachOSlices::Universal(cpus) => cpus.contains(&target),
        _ => false,
    }
}

/// Ordered trusted search directories prioritizing native Homebrew prefix first,
/// followed by macOS system paths and UniMount bundled vendor/helper paths.
pub fn trusted_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let push_vendor_tree = |out: &mut Vec<PathBuf>, root: &Path| {
        for rel in [
            "vendor/bin",
            "vendor/ntfs-3g-mac/2022.10.3/bin",
            "vendor/ntfs-3g-mac/2022.10.3/sbin",
            "vendor/e2fsprogs/1.47.0/sbin",
            "vendor/e2fsprogs/1.47.0/bin",
            "vendor/ext4fuse-mac/0.1.3/bin",
            "vendor/ext2fuse-mac/0.8.1/bin",
        ] {
            let p = root.join(rel);
            if p.is_dir() {
                out.push(p);
            }
        }
    };

    // Bundled vendor/helper dirs relative to current executable (App bundle or dev repo)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
            if let Some(contents) = parent.parent() {
                dirs.push(contents.join("Helpers"));
                dirs.push(contents.join("helpers"));
                dirs.push(contents.join("Resources/bin"));
                push_vendor_tree(&mut dirs, &contents.join("Resources"));
            }
        }
        // Walk up to 5 ancestors to discover repo `vendor/` during local dev/testing
        let mut anc = exe.parent();
        for _ in 0..5 {
            if let Some(a) = anc {
                if a.join("vendor").is_dir() {
                    push_vendor_tree(&mut dirs, a);
                    break;
                }
                anc = a.parent();
            } else {
                break;
            }
        }
    }

    // Installed Application Support & App Bundle paths
    let app_support = Path::new("/Library/Application Support/UniMount");
    dirs.push(app_support.join("bin"));
    dirs.push(app_support.join("helpers"));
    dirs.push(app_support.join("Helpers"));
    push_vendor_tree(&mut dirs, app_support);

    let app_res = Path::new("/Applications/UniMount.app/Contents/Resources");
    dirs.push(PathBuf::from("/Applications/UniMount.app/Contents/Helpers"));
    dirs.push(app_res.join("bin"));
    push_vendor_tree(&mut dirs, app_res);

    if cfg!(target_arch = "aarch64") {
        dirs.push(PathBuf::from("/opt/homebrew/sbin"));
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/opt/homebrew/opt/ntfs-3g/sbin"));
        dirs.push(PathBuf::from("/opt/homebrew/opt/ntfs-3g/bin"));
        dirs.push(PathBuf::from("/opt/homebrew/opt/e2fsprogs/sbin"));
        dirs.push(PathBuf::from("/opt/homebrew/opt/e2fsprogs/bin"));
        dirs.push(PathBuf::from("/usr/local/zfs/bin"));
        dirs.push(PathBuf::from("/usr/local/sbin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/usr/local/opt/ntfs-3g/sbin"));
        dirs.push(PathBuf::from("/usr/local/opt/ntfs-3g/bin"));
        dirs.push(PathBuf::from("/usr/local/opt/e2fsprogs/sbin"));
        dirs.push(PathBuf::from("/usr/local/opt/e2fsprogs/bin"));
    } else {
        dirs.push(PathBuf::from("/usr/local/sbin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/usr/local/opt/ntfs-3g/sbin"));
        dirs.push(PathBuf::from("/usr/local/opt/ntfs-3g/bin"));
        dirs.push(PathBuf::from("/usr/local/opt/e2fsprogs/sbin"));
        dirs.push(PathBuf::from("/usr/local/opt/e2fsprogs/bin"));
        dirs.push(PathBuf::from("/usr/local/zfs/bin"));
        dirs.push(PathBuf::from("/opt/homebrew/sbin"));
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
    }
    dirs.push(PathBuf::from("/Library/Application Support/fuse-t/bin"));
    dirs.push(PathBuf::from("/Library/Filesystems/macfuse.fs/Contents/Resources"));
    dirs.push(PathBuf::from("/usr/sbin"));
    dirs.push(PathBuf::from("/usr/bin"));
    dirs.push(PathBuf::from("/sbin"));
    dirs.push(PathBuf::from("/bin"));
    dirs
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
}

fn rosetta2_available() -> bool {
    cfg!(target_arch = "aarch64")
        && (Path::new("/Library/Apple/usr/libexec/oah/libRosettaRuntime").exists()
            || Path::new("/usr/libexec/rosetta").exists())
}

/// Locate a trusted executable binary, preferring native-architecture Mach-O slices first.
/// On Intel/AMD (`x86_64`), strictly rejects `arm64`-only binaries (prevents `EBADARCH` crash).
/// On Apple Silicon (`arm64`), allows `x86_64` fallback only when Rosetta 2 is installed.
pub fn find_trusted_binary(name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.contains("..") || name.is_empty() {
        return None;
    }
    let mut rosetta_fallback: Option<PathBuf> = None;
    let can_rosetta = rosetta2_available();
    for dir in trusted_search_dirs() {
        let cand = dir.join(name);
        if is_executable_file(&cand) {
            if is_macho_compatible_with_host(&cand) {
                return Some(cand);
            }
            if can_rosetta && rosetta_fallback.is_none() {
                if let MachOSlices::Thin(CPU_TYPE_X86_64) = inspect_macho_slices(&cand) {
                    rosetta_fallback = Some(cand);
                }
            }
        }
    }
    rosetta_fallback
}

/// Locate a dynamic library strictly matching the host architecture (`CPU_TYPE_ARM64` / `CPU_TYPE_X86_64`).
pub fn find_safe_dylib(lib_name: &str) -> Option<PathBuf> {
    let lib_dirs: &[&str] = if cfg!(target_arch = "aarch64") {
        &[
            "/opt/homebrew/lib",
            "/Library/Application Support/fuse-t/lib",
            "/usr/local/lib",
        ]
    } else {
        &[
            "/usr/local/lib",
            "/Library/Application Support/fuse-t/lib",
            "/opt/homebrew/lib",
        ]
    };
    for dir in lib_dirs {
        let p = Path::new(dir).join(lib_name);
        if is_dylib_safe_to_dlopen(&p) {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_macho_thin_and_universal_detection() {
        let dir = tempdir().unwrap();

        // Thin arm64
        let mut arm_hdr = vec![0u8; 32];
        arm_hdr[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        arm_hdr[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        let p_arm = dir.path().join("libarm.dylib");
        fs::write(&p_arm, &arm_hdr).unwrap();
        assert_eq!(inspect_macho_slices(&p_arm), MachOSlices::Thin(CPU_TYPE_ARM64));

        // Thin x86_64
        let mut x86_hdr = vec![0u8; 32];
        x86_hdr[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        x86_hdr[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
        let p_x86 = dir.path().join("libx86.dylib");
        fs::write(&p_x86, &x86_hdr).unwrap();
        assert_eq!(inspect_macho_slices(&p_x86), MachOSlices::Thin(CPU_TYPE_X86_64));

        // Universal Fat (arm64 + x86_64)
        let mut fat = vec![0u8; 64];
        fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        fat[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        fat[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        let p_fat = dir.path().join("libuniversal.dylib");
        fs::write(&p_fat, &fat).unwrap();
        assert_eq!(
            inspect_macho_slices(&p_fat),
            MachOSlices::Universal(vec![CPU_TYPE_X86_64, CPU_TYPE_ARM64])
        );
        assert!(is_dylib_safe_to_dlopen(&p_fat));

        // Verify host arch enforcement
        if cfg!(target_arch = "x86_64") {
            assert!(is_dylib_safe_to_dlopen(&p_x86));
            assert!(!is_dylib_safe_to_dlopen(&p_arm));
        } else {
            assert!(is_dylib_safe_to_dlopen(&p_arm));
            assert!(!is_dylib_safe_to_dlopen(&p_x86));
        }
    }

    #[test]
    fn test_real_system_binary_macho_verification() {
        let bin = find_trusted_binary("diskutil").expect("diskutil should exist on macOS");
        assert!(is_macho_compatible_with_host(&bin));
    }
}

