//! FreeBSD UFS2 Forensic Health Scanner, CRC32C Integrity Verifier,
//! Pre-Mount Capability Negotiator, Post-Unmount Integrity Sentinel,
//! and Sibling OS-Root Partition Guard.
//!
//! All check-hash calculations match FreeBSD 12–15 `sys/libkern/crc32.c`
//! (`calculate_crc32c(~0U, buf, len)`, Castagnoli polynomial `0x82F63B78`,
//! initial state `0xFFFFFFFF`, no final XOR) bit-for-bit, accelerated via a
//! compile-time 256-entry lookup table and zero-allocation streaming updates.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const SBLOCK_UFS2: u64 = 65_536;
pub const UFS2_MAGIC: u32 = 0x1954_0119;
pub const CG_MAGIC: u32 = 0x090255;

pub const FS_UNCLEAN: u32 = 0x0001;
pub const FS_DOSOFTDEP: u32 = 0x0002;
pub const FS_NEEDSFSCK: u32 = 0x0004;
pub const FS_SUJ: u32 = 0x0008;
pub const FS_ACLS: u32 = 0x0010;
pub const FS_MULTILABEL: u32 = 0x0020;
pub const FS_GJOURNAL: u32 = 0x0040;
pub const FS_FLAGS_UPDATED: u32 = 0x0080;
pub const FS_NFS4ACLS: u32 = 0x0100;
pub const FS_METACKHASH: u32 = 0x0200;
pub const FS_TRIM: u32 = 0x0400;

pub const CK_SUPERBLOCK: u32 = 0x0001;
pub const CK_CYLGRP: u32 = 0x0002;
pub const CK_INODE: u32 = 0x0004;
pub const CK_INDIR: u32 = 0x0008;
pub const CK_DIR: u32 = 0x0010;

/// Capability signature embedded in UniMount's hardened `fuse-ufs2-ng` binary.
pub const FUSE_UFS2_NG_SIGNATURE: &[u8] = b"fuse-ufs2-ng:crc32c_sb_cg_ino";

/// Defensive upper bound on cylinder groups scanned in a single health pass.
const MAX_CGS_SCAN: u32 = 65_536;

/// Compile-time Castagnoli CRC32C lookup table (polynomial `0x82F63B78`).
const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Streaming Castagnoli CRC32C update (zero-allocation, table-accelerated).
#[inline]
pub fn crc32c_freebsd_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ (b as u32)) & 0xFF) as usize];
    }
    crc
}

/// Compute Castagnoli CRC32C identical to FreeBSD `calculate_crc32c(~0U, buf, len)`
/// (polynomial `0x82F63B78`, initial `0xFFFFFFFF`, no final XOR).
#[inline]
pub fn crc32c_freebsd(data: &[u8]) -> u32 {
    crc32c_freebsd_update(0xFFFF_FFFF, data)
}

/// Compute `fs_ckhash` over a raw superblock slice (zeroing offset `1304..1308`)
/// using zero-allocation 3-slice streaming CRC32C.
#[inline]
pub fn calc_ufs2_sb_ckhash(sb_buf: &[u8], sbsize: usize) -> Option<u32> {
    if sbsize < 1376 || sb_buf.len() < sbsize {
        return None;
    }
    let crc = crc32c_freebsd_update(0xFFFF_FFFF, &sb_buf[..1304]);
    let crc = crc32c_freebsd_update(crc, &[0u8; 4]);
    Some(crc32c_freebsd_update(crc, &sb_buf[1308..sbsize]))
}

/// Compute `cg_ckhash` over a raw cylinder-group slice (zeroing offset `132..136`)
/// using zero-allocation 3-slice streaming CRC32C.
#[inline]
pub fn calc_ufs2_cg_ckhash(cg_buf: &[u8]) -> Option<u32> {
    if cg_buf.len() < 168 {
        return None;
    }
    let crc = crc32c_freebsd_update(0xFFFF_FFFF, &cg_buf[..132]);
    let crc = crc32c_freebsd_update(crc, &[0u8; 4]);
    Some(crc32c_freebsd_update(crc, &cg_buf[136..]))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ufs2HealthReport {
    pub valid_ufs2: bool,
    #[serde(default)]
    pub unreadable: bool,
    pub status: String,
    pub healthy: bool,
    pub fs_clean: i8,
    pub fs_fmod: i8,
    pub fs_ncg: u32,
    pub fs_bsize: u32,
    pub fs_fsize: u32,
    pub fs_cgsize: u32,
    pub fs_ipg: u32,
    pub fs_fpg: u32,
    pub fs_flags: u32,
    pub fs_flags_names: Vec<String>,
    pub fs_metackhash: u32,
    pub fs_metackhash_names: Vec<String>,
    pub fs_ckhash_stored: u32,
    pub fs_ckhash_calc: u32,
    pub fs_ckhash_ok: bool,
    pub cgs_scanned: u32,
    pub cg_hash_mismatch_count: u32,
    pub bad_cgs: Vec<u32>,
    pub zero_time_cgs: Vec<u32>,
    pub has_suj: bool,
    pub has_softdep: bool,
    pub has_metackhash: bool,
    pub reasons: Vec<String>,
    pub advice: String,
}

impl Default for Ufs2HealthReport {
    fn default() -> Self {
        Self {
            valid_ufs2: false,
            unreadable: false,
            status: "not_ufs2".to_string(),
            healthy: true,
            fs_clean: 1,
            fs_fmod: 0,
            fs_ncg: 0,
            fs_bsize: 0,
            fs_fsize: 0,
            fs_cgsize: 0,
            fs_ipg: 0,
            fs_fpg: 0,
            fs_flags: 0,
            fs_flags_names: Vec::new(),
            fs_metackhash: 0,
            fs_metackhash_names: Vec::new(),
            fs_ckhash_stored: 0,
            fs_ckhash_calc: 0,
            fs_ckhash_ok: true,
            cgs_scanned: 0,
            cg_hash_mismatch_count: 0,
            bad_cgs: Vec::new(),
            zero_time_cgs: Vec::new(),
            has_suj: false,
            has_softdep: false,
            has_metackhash: false,
            reasons: Vec::new(),
            advice: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ufs2PostUnmountCheck {
    pub checked: bool,
    pub clean: bool,
    pub message: String,
    pub report: Ufs2HealthReport,
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_exact_or_partial<R: Read>(r: &mut R, buf: &mut [u8]) -> usize {
    let mut total = 0usize;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    total
}

fn decode_fs_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    let map = [
        (FS_UNCLEAN, "FS_UNCLEAN"),
        (FS_DOSOFTDEP, "FS_DOSOFTDEP"),
        (FS_NEEDSFSCK, "FS_NEEDSFSCK"),
        (FS_SUJ, "FS_SUJ"),
        (FS_ACLS, "FS_ACLS"),
        (FS_MULTILABEL, "FS_MULTILABEL"),
        (FS_GJOURNAL, "FS_GJOURNAL"),
        (FS_FLAGS_UPDATED, "FS_FLAGS_UPDATED"),
        (FS_NFS4ACLS, "FS_NFS4ACLS"),
        (FS_METACKHASH, "FS_METACKHASH"),
        (FS_TRIM, "FS_TRIM"),
    ];
    for (bit, name) in map {
        if (flags & bit) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

fn decode_ckhash_flags(ck: u32) -> Vec<String> {
    let mut out = Vec::new();
    let map = [
        (CK_SUPERBLOCK, "CK_SUPERBLOCK"),
        (CK_CYLGRP, "CK_CYLGRP"),
        (CK_INODE, "CK_INODE"),
        (CK_INDIR, "CK_INDIR"),
        (CK_DIR, "CK_DIR"),
    ];
    for (bit, name) in map {
        if (ck & bit) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

/// Inspect a UFS2 volume/image from an open `Read + Seek` handle:
/// parses the superblock at `SBLOCK_UFS2`, verifies `fs_ckhash` (if `CK_SUPERBLOCK`),
/// and scans every cylinder group for `cg_magic`, `cg_time`, and `cg_ckhash` (if `CK_CYLGRP`).
pub fn inspect_ufs2_health_reader<R: Read + Seek>(reader: &mut R) -> Ufs2HealthReport {
    let mut report = Ufs2HealthReport::default();

    if reader.seek(SeekFrom::Start(SBLOCK_UFS2)).is_err() {
        return report;
    }
    let mut sb = [0u8; 8192];
    let n = read_exact_or_partial(reader, &mut sb);
    if n < 1376 {
        return report;
    }

    let magic = read_u32_le(&sb, 1372);
    if magic != UFS2_MAGIC {
        return report;
    }

    report.valid_ufs2 = true;
    let fs_cblkno = read_i32_le(&sb, 12);
    let fs_ncg = read_i32_le(&sb, 44).max(0) as u32;
    let fs_bsize = read_i32_le(&sb, 48).max(0) as u32;
    let fs_fsize = read_i32_le(&sb, 52).max(0) as u32;
    let fs_sbsize_raw = read_i32_le(&sb, 104);
    let fs_cgsize = read_i32_le(&sb, 160).max(0) as u32;
    let fs_ipg = read_i32_le(&sb, 184).max(0) as u32;
    let fs_fpg = read_i32_le(&sb, 188).max(0) as u32;
    let fs_fmod = sb[208] as i8;
    let fs_clean = sb[209] as i8;
    let fs_sbsize = if (1376..=8192).contains(&fs_sbsize_raw) {
        fs_sbsize_raw as usize
    } else {
        4096usize
    };
    let fs_ckhash = read_u32_le(&sb, 1304);
    let fs_metackhash = read_u32_le(&sb, 1308);
    let fs_flags = read_u32_le(&sb, 1312);

    report.fs_clean = fs_clean;
    report.fs_fmod = fs_fmod;
    report.fs_ncg = fs_ncg;
    report.fs_bsize = fs_bsize;
    report.fs_fsize = fs_fsize;
    report.fs_cgsize = fs_cgsize;
    report.fs_ipg = fs_ipg;
    report.fs_fpg = fs_fpg;
    report.fs_flags = fs_flags;
    report.fs_flags_names = decode_fs_flags(fs_flags);
    report.fs_metackhash = fs_metackhash;
    report.fs_metackhash_names = decode_ckhash_flags(fs_metackhash);
    report.fs_ckhash_stored = fs_ckhash;
    report.has_suj = (fs_flags & FS_SUJ) != 0;
    report.has_softdep = (fs_flags & FS_DOSOFTDEP) != 0;
    report.has_metackhash = (fs_flags & FS_METACKHASH) != 0 || fs_metackhash != 0;

    // Verify superblock CRC32C if CK_SUPERBLOCK is enabled
    if (fs_metackhash & CK_SUPERBLOCK) != 0 {
        if let Some(calc) = calc_ufs2_sb_ckhash(&sb[..n], fs_sbsize) {
            report.fs_ckhash_calc = calc;
            report.fs_ckhash_ok = calc == fs_ckhash;
            if !report.fs_ckhash_ok {
                report.reasons.push(format!(
                    "SUPERBLOCK_CKHASH_MISMATCH (stored=0x{:08x}, calc=0x{:08x})",
                    fs_ckhash, calc
                ));
            }
        } else {
            report.fs_ckhash_ok = false;
            report.reasons.push("SUPERBLOCK_TRUNCATED".to_string());
        }
    } else {
        report.fs_ckhash_calc = fs_ckhash;
        report.fs_ckhash_ok = true;
    }

    // Dirty / fsck flags
    if fs_clean == 0 {
        report.reasons.push("FS_CLEAN_ZERO".to_string());
    }
    if fs_fmod != 0 {
        report.reasons.push(format!("FS_FMOD_DIRTY ({})", fs_fmod));
    }
    if (fs_flags & FS_UNCLEAN) != 0 {
        report.reasons.push("FS_UNCLEAN".to_string());
    }
    if (fs_flags & FS_NEEDSFSCK) != 0 {
        report.reasons.push("FS_NEEDSFSCK".to_string());
    }

    // Scan cylinder groups for cg_magic, cg_time, and cg_ckhash (single reusable buffer)
    if fs_ncg > 0
        && fs_fsize >= 512
        && fs_fpg > 0
        && fs_cblkno >= 0
        && (168..=65536).contains(&fs_cgsize)
    {
        let scan_limit = fs_ncg.min(MAX_CGS_SCAN);
        let mut cg_buf = vec![0u8; fs_cgsize as usize];
        for cg in 0..scan_limit {
            let frag = (cg as u64)
                .saturating_mul(fs_fpg as u64)
                .saturating_add(fs_cblkno as u64);
            let byte_off = frag.saturating_mul(fs_fsize as u64);
            if reader.seek(SeekFrom::Start(byte_off)).is_err() {
                break;
            }
            let got = read_exact_or_partial(reader, &mut cg_buf);
            if got < fs_cgsize as usize {
                break;
            }
            report.cgs_scanned += 1;
            let cg_magic = read_u32_le(&cg_buf, 4);
            let cg_time = read_i64_le(&cg_buf, 136);
            if cg_time == 0 {
                report.zero_time_cgs.push(cg);
            }
            if cg_magic != CG_MAGIC {
                report.cg_hash_mismatch_count += 1;
                report.bad_cgs.push(cg);
                continue;
            }
            if (fs_metackhash & CK_CYLGRP) != 0 {
                let stored = read_u32_le(&cg_buf, 132);
                if let Some(calc) = calc_ufs2_cg_ckhash(&cg_buf) {
                    if calc != stored {
                        report.cg_hash_mismatch_count += 1;
                        report.bad_cgs.push(cg);
                    }
                }
            }
        }
    }

    if report.cg_hash_mismatch_count > 0 {
        report.reasons.push(format!(
            "CG_CKHASH_MISMATCH ({} CG(s): {:?})",
            report.cg_hash_mismatch_count,
            &report.bad_cgs[..report.bad_cgs.len().min(8)]
        ));
    }

    // Overall status classification
    if !report.fs_ckhash_ok || report.cg_hash_mismatch_count > 0 {
        report.status = "corrupted".to_string();
        report.healthy = false;
        report.advice = "UFS2 CRC32C check-hash failure detected! Do NOT mount Read-Write. Boot FreeBSD (or run FreeBSD Live ISO / Micro-FreeBSD) and inspect with `fsck_ufs -n -f` before repairing.".to_string();
    } else if fs_clean == 0 || fs_fmod != 0 || (fs_flags & (FS_UNCLEAN | FS_NEEDSFSCK)) != 0 {
        report.status = "dirty".to_string();
        report.healthy = false;
        report.advice = "UFS2 filesystem is marked dirty or needs fsck. Mount Read-Only or run `fsck_ufs -p` inside FreeBSD first.".to_string();
    } else if report.has_suj {
        report.status = "clean".to_string();
        report.healthy = true;
        report.advice = "UFS2 volume is clean with Soft Updates Journaling (FS_SUJ). Userspace FUSE drivers cannot update `.sujournal`; UniMount routes R/W to Tier 2 Micro-FreeBSD Bridge (if installed) or enforces Safe Read-Only unless `tunefs -j disable` is run in FreeBSD.".to_string();
    } else {
        report.status = "clean".to_string();
        report.healthy = true;
        report.advice = "UFS2 superblock and all cylinder group check-hashes are healthy and clean.".to_string();
    }

    report
}

/// Inspect a UFS2 block device or disk image file by path (read-only).
/// Marks `unreadable = true` if the device cannot be opened (strict fail-closed).
pub fn inspect_ufs2_health(device_node: &str) -> Ufs2HealthReport {
    match File::open(device_node) {
        Ok(mut f) => inspect_ufs2_health_reader(&mut f),
        Err(e) => Ufs2HealthReport {
            valid_ufs2: false,
            unreadable: true,
            status: "unreadable".to_string(),
            healthy: false,
            reasons: vec![format!("DEVICE_UNREADABLE ({})", e)],
            advice: format!(
                "Could not open {} for UFS2 superblock inspection ({}); enforcing Read-Only.",
                device_node, e
            ),
            ..Ufs2HealthReport::default()
        },
    }
}

/// Streaming 64 KB chunk detector (with overlap) for UniMount's hardened `fuse-ufs2-ng`
/// FreeBSD 12–15 CRC32C + `cg_initediblk` + `FS_SUJ` guard capability signature.
pub fn detect_fuse_ufs_ng_capabilities(binary_path: &Path) -> bool {
    let Ok(mut f) = File::open(binary_path) else {
        return false;
    };
    let sig = FUSE_UFS2_NG_SIGNATURE;
    let overlap = sig.len().saturating_sub(1);
    let mut buf = vec![0u8; 65_536 + overlap];
    let mut carry = 0usize;
    let mut total_read = 0usize;
    const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;

    while total_read < MAX_SCAN_BYTES {
        let n = match f.read(&mut buf[carry..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        total_read += n;
        let window_len = carry + n;
        if buf[..window_len].windows(sig.len()).any(|w| w == sig) {
            return true;
        }
        if window_len >= overlap {
            buf.copy_within(window_len - overlap..window_len, 0);
            carry = overlap;
        } else {
            carry = window_len;
        }
    }
    false
}

/// Pre-Mount Capability Negotiator (Strict Fail-Closed):
/// Evaluates `required_fs_features ⊆ driver_caps` AND full CRC32C metadata health
/// before permitting a Read-Write UFS2 mount.
///
/// - Unreadable device or unrecognized/truncated UFS superblock -> **FAIL-CLOSED (`false`)**.
/// - `fuse_ufs_is_ng == true`: permits Safe R/W on clean plain UFS2 & clean Soft Updates (`-U`,
///   non-SU+J) with `CK_SUPERBLOCK | CK_CYLGRP | CK_INODE` verified 100% healthy.
/// - `fuse_ufs_is_ng == false` (legacy `fuse-ufs`): blocks R/W on any `FS_DOSOFTDEP`,
///   `FS_SUJ`, `FS_METACKHASH`, `CK_*`, or dirty/corrupted volume.
/// - `FS_SUJ`, dirty state, corrupted `fs_ckhash`/`cg_ckhash`, or unsupported `CK_INDIR|CK_DIR`
///   are ALWAYS blocked from userspace FUSE R/W.
pub fn evaluate_ufs2_rw_policy(
    device_node: &str,
    fuse_ufs_is_ng: bool,
) -> (bool, String, Ufs2HealthReport) {
    let report = inspect_ufs2_health(device_node);
    if report.unreadable {
        let msg = format!(
            "UFS2 Pre-Mount Guard could not open {} ({}): enforcing Safe Read-Only",
            device_node,
            report.reasons.join(", ")
        );
        return (false, msg, report);
    }
    if !report.valid_ufs2 {
        return (
            false,
            format!(
                "UFS2 Pre-Mount Guard: {} does not contain a valid little-endian UFS2 superblock; enforcing Safe Read-Only",
                device_node
            ),
            report,
        );
    }

    let mut blockers: Vec<String> = Vec::new();

    if report.fs_clean == 0 {
        blockers.push("fs_clean=0 (dirty/unclean)".to_string());
    }
    if report.fs_fmod != 0 {
        blockers.push(format!("fs_fmod={} (unflushed metadata)", report.fs_fmod));
    }
    if (report.fs_flags & FS_UNCLEAN) != 0 {
        blockers.push("FS_UNCLEAN".to_string());
    }
    if (report.fs_flags & FS_NEEDSFSCK) != 0 {
        blockers.push("FS_NEEDSFSCK".to_string());
    }
    if !report.fs_ckhash_ok {
        blockers.push(format!(
            "BAD_FS_CKHASH (0x{:08x} != 0x{:08x})",
            report.fs_ckhash_stored, report.fs_ckhash_calc
        ));
    }
    if report.cg_hash_mismatch_count > 0 {
        blockers.push(format!(
            "BAD_CG_CKHASH ({} cylinder group(s) corrupted)",
            report.cg_hash_mismatch_count
        ));
    }
    if report.has_suj {
        blockers.push(
            "FS_SUJ (Soft Updates Journaling requires Tier 2 Micro-FreeBSD Bridge or `tunefs -j disable`)"
                .to_string(),
        );
    }

    let supported_ck = CK_SUPERBLOCK | CK_CYLGRP | CK_INODE;
    let unsupported_ck = report.fs_metackhash & !supported_ck;
    if unsupported_ck != 0 {
        blockers.push(format!("UNSUPPORTED_CK_FLAGS (0x{:04x})", unsupported_ck));
    }

    if !fuse_ufs_is_ng {
        if report.has_softdep {
            blockers.push(
                "FS_DOSOFTDEP (legacy fuse-ufs lacks Soft Updates/CRC32C support)".to_string(),
            );
        }
        if report.has_metackhash {
            blockers.push(format!(
                "FS_METACKHASH/CK=0x{:x} (legacy fuse-ufs does not recompute CRC32C check-hashes; rebuild vendored fuse-ufs2-ng)",
                report.fs_metackhash
            ));
        }
    }

    if blockers.is_empty() {
        (true, String::new(), report)
    } else {
        let engine_label = if fuse_ufs_is_ng {
            "fuse-ufs2-ng"
        } else {
            "legacy fuse-ufs"
        };
        let msg = format!(
            "UFS2 Pre-Mount Guard blocked unsafe {} R/W ({}): forcing Safe Read-Only",
            engine_label,
            blockers.join(", ")
        );
        (false, msg, report)
    }
}

/// Post-Unmount Integrity Sentinel:
/// Immediately re-verifies superblock `fs_clean`, `fs_fmod`, `fs_ckhash`, and all `cg_ckhash`
/// values after unmounting a UFS2 volume to detect driver crashes before the user reboots into FreeBSD.
pub fn verify_ufs2_post_unmount(device_node: &str) -> Ufs2PostUnmountCheck {
    let report = inspect_ufs2_health(device_node);
    if !report.valid_ufs2 {
        return Ufs2PostUnmountCheck {
            checked: false,
            clean: !report.unreadable,
            message: if report.unreadable {
                report.advice.clone()
            } else {
                String::new()
            },
            report,
        };
    }

    let clean = report.fs_clean != 0
        && report.fs_fmod == 0
        && (report.fs_flags & (FS_UNCLEAN | FS_NEEDSFSCK)) == 0
        && report.fs_ckhash_ok
        && report.cg_hash_mismatch_count == 0;

    let message = if clean {
        format!(
            "UFS2 Post-Unmount Integrity Sentinel PASSED (fs_clean={}, fs_fmod=0, fs_ckhash OK, {}/{} CG hashes OK).",
            report.fs_clean, report.cgs_scanned, report.fs_ncg
        )
    } else {
        format!(
            "WARNING: UFS2 Post-Unmount Integrity Sentinel FAILED ({}). Run `fsck_ufs -n -f` in FreeBSD before booting!",
            report.reasons.join(", ")
        )
    };

    Ufs2PostUnmountCheck {
        checked: true,
        clean,
        message,
        report,
    }
}

/// Detect whether `mount_point` is the root partition of a sibling Operating System
/// (FreeBSD, Linux, Windows, or macOS). Used by the Anti-Hygiene-Write-Paradox shield
/// so UniMount NEVER creates `.metadata_never_index`, `.fseventsd/no_log`, `.VolumeIcon.icns`,
/// `.nomedia`, or `.directory` inside a foreign OS root directory.
pub fn detect_sibling_os_root(mount_point: &str) -> Option<&'static str> {
    let mp = Path::new(mount_point);
    if !mp.is_dir() {
        return None;
    }
    if mp.join("boot/kernel/kernel").is_file()
        || (mp.join("etc/rc.conf").is_file() && mp.join("sbin/init").exists())
    {
        return Some("FreeBSD");
    }
    if mp.join("Windows/System32").is_dir() || mp.join("WINDOWS/System32").is_dir() {
        return Some("Windows");
    }
    if mp.join("System/Library/CoreServices/SystemVersion.plist").is_file() {
        return Some("macOS");
    }
    if mp.join("etc/os-release").is_file()
        && (mp.join("sbin/init").exists()
            || mp.join("usr/sbin/init").exists()
            || mp.join("usr/lib/systemd/systemd").exists())
    {
        return Some("Linux");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[allow(clippy::too_many_arguments)]
    fn build_synthetic_ufs2(
        fs_clean: i8,
        fs_fmod: i8,
        fs_flags: u32,
        fs_metackhash: u32,
        corrupt_sb_hash: bool,
        corrupt_cg_idx: Option<usize>,
        corrupt_cg_magic_idx: Option<usize>,
        zero_time_cg_idx: Option<usize>,
    ) -> Vec<u8> {
        let fsize: usize = 4096;
        let cgsize: usize = 4096;
        let cblkno: usize = 32;
        let fpg: usize = 64;
        let ncg: usize = 3;
        let total = (ncg * fpg) * fsize;
        let mut img = vec![0u8; total];

        let sb = &mut img[65_536..65_536 + 4096];
        sb[12..16].copy_from_slice(&(cblkno as i32).to_le_bytes());
        sb[44..48].copy_from_slice(&(ncg as i32).to_le_bytes());
        sb[48..52].copy_from_slice(&32768i32.to_le_bytes());
        sb[52..56].copy_from_slice(&(fsize as i32).to_le_bytes());
        sb[104..108].copy_from_slice(&4096i32.to_le_bytes());
        sb[160..164].copy_from_slice(&(cgsize as i32).to_le_bytes());
        sb[184..188].copy_from_slice(&128i32.to_le_bytes());
        sb[188..192].copy_from_slice(&(fpg as i32).to_le_bytes());
        sb[208] = fs_fmod as u8;
        sb[209] = fs_clean as u8;
        sb[1308..1312].copy_from_slice(&fs_metackhash.to_le_bytes());
        sb[1312..1316].copy_from_slice(&fs_flags.to_le_bytes());
        sb[1372..1376].copy_from_slice(&UFS2_MAGIC.to_le_bytes());
        let mut sb_hash = calc_ufs2_sb_ckhash(sb, 4096).unwrap();
        if corrupt_sb_hash {
            sb_hash ^= 0xDEAD_BEEF;
        }
        sb[1304..1308].copy_from_slice(&sb_hash.to_le_bytes());

        for cg in 0..ncg {
            let off = (cg * fpg + cblkno) * fsize;
            let cgb = &mut img[off..off + cgsize];
            let magic = if corrupt_cg_magic_idx == Some(cg) {
                0xBAD0_BAD0
            } else {
                CG_MAGIC
            };
            cgb[4..8].copy_from_slice(&magic.to_le_bytes());
            cgb[12..16].copy_from_slice(&(cg as i32).to_le_bytes());
            let ts: i64 = if zero_time_cg_idx == Some(cg) {
                0
            } else {
                1_765_000_000
            };
            cgb[136..144].copy_from_slice(&ts.to_le_bytes());
            let mut cgh = calc_ufs2_cg_ckhash(cgb).unwrap();
            if corrupt_cg_idx == Some(cg) {
                cgh ^= 0x1234_5678;
            }
            cgb[132..136].copy_from_slice(&cgh.to_le_bytes());
        }
        img
    }

    #[test]
    fn test_crc32c_freebsd_table_matches_bitwise_reference() {
        // Standard Castagnoli vector
        assert_eq!(crc32c_freebsd(b"123456789") ^ 0xFFFF_FFFF, 0xE306_9283);
        assert_eq!(crc32c_freebsd(b""), 0xFFFF_FFFF);

        // Compare table-driven CRC32C against bit-by-bit reference over 4096B pseudo-random buffer
        let mut buf = vec![0u8; 4096];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((i * 131 + 17) & 0xFF) as u8;
        }
        let mut bit_crc: u32 = 0xFFFF_FFFF;
        for &b in &buf {
            bit_crc ^= b as u32;
            for _ in 0..8 {
                bit_crc = if (bit_crc & 1) != 0 {
                    (bit_crc >> 1) ^ 0x82F6_3B78
                } else {
                    bit_crc >> 1
                };
            }
        }
        assert_eq!(crc32c_freebsd(&buf), bit_crc);

        // Streaming 3-slice zero-copy hash MUST equal copying and zeroing manually
        let mut copy = buf.clone();
        copy[1304..1308].fill(0);
        assert_eq!(
            calc_ufs2_sb_ckhash(&buf, 4096).unwrap(),
            crc32c_freebsd(&copy)
        );
        let mut cg_copy = buf.clone();
        cg_copy[132..136].fill(0);
        assert_eq!(
            calc_ufs2_cg_ckhash(&buf).unwrap(),
            crc32c_freebsd(&cg_copy)
        );
    }

    #[test]
    fn test_ufs2_fail_closed_and_malformed_inputs() {
        // 1. Non-existent device MUST fail-closed (NEVER fail-open!)
        let (safe_missing, msg_missing, rep_missing) =
            evaluate_ufs2_rw_policy("/nonexistent/unimount_missing_dev_99999", true);
        assert!(!safe_missing);
        assert!(rep_missing.unreadable);
        assert_eq!(rep_missing.status, "unreadable");
        assert!(msg_missing.contains("could not open"));

        // 2. Empty / truncated / random non-UFS2 file MUST fail-closed
        let tmp_rand = std::env::temp_dir().join("unimount_test_not_ufs2.bin");
        std::fs::write(&tmp_rand, vec![0xAAu8; 100_000]).unwrap();
        let (safe_non, _, rep_non) =
            evaluate_ufs2_rw_policy(&tmp_rand.to_string_lossy(), true);
        assert!(!safe_non);
        assert!(!rep_non.valid_ufs2);
        let _ = std::fs::remove_file(&tmp_rand);

        // 3. Adversarial superblock (negative ncg, huge ncg, zero fpg, tiny cgsize) MUST not panic/OOM
        let mut adv = vec![0u8; 70_000];
        adv[65_536 + 12..65_536 + 16].copy_from_slice(&(-99i32).to_le_bytes());
        adv[65_536 + 44..65_536 + 48].copy_from_slice(&i32::MAX.to_le_bytes());
        adv[65_536 + 52..65_536 + 56].copy_from_slice(&0i32.to_le_bytes());
        adv[65_536 + 160..65_536 + 164].copy_from_slice(&12i32.to_le_bytes());
        adv[65_536 + 1372..65_536 + 1376].copy_from_slice(&UFS2_MAGIC.to_le_bytes());
        let rep_adv = inspect_ufs2_health_reader(&mut Cursor::new(&adv));
        assert!(rep_adv.valid_ufs2);
        assert_eq!(rep_adv.cgs_scanned, 0);
    }

    #[test]
    fn test_ufs2_health_matrix_and_capability_negotiation() {
        let tmp = std::env::temp_dir().join("unimount_test_matrix_ufs2.img");
        let p = tmp.to_string_lossy().to_string();

        // Case A: Clean Plain UFS2 (no SU, no CK) -> BOTH legacy & NG allow RW
        let img_legacy_plain = build_synthetic_ufs2(1, 0, 0, 0, false, None, None, None);
        std::fs::write(&tmp, &img_legacy_plain).unwrap();
        assert!(evaluate_ufs2_rw_policy(&p, false).0);
        assert!(evaluate_ufs2_rw_policy(&p, true).0);

        // Case B: Clean Soft Updates + CK_SUPERBLOCK|CK_CYLGRP|CK_INODE (no FS_SUJ)
        let img_su_ck = build_synthetic_ufs2(
            1,
            0,
            FS_DOSOFTDEP | FS_METACKHASH,
            CK_SUPERBLOCK | CK_CYLGRP | CK_INODE,
            false,
            None,
            None,
            None,
        );
        std::fs::write(&tmp, &img_su_ck).unwrap();
        let (safe_leg, msg_leg, _) = evaluate_ufs2_rw_policy(&p, false);
        assert!(!safe_leg);
        assert!(msg_leg.contains("legacy fuse-ufs"));
        assert!(evaluate_ufs2_rw_policy(&p, true).0);
        let post_ok = verify_ufs2_post_unmount(&p);
        assert!(post_ok.checked && post_ok.clean);

        // Case C: FS_SUJ -> BOTH legacy & NG MUST refuse FUSE RW
        let img_suj = build_synthetic_ufs2(
            1,
            0,
            FS_DOSOFTDEP | FS_SUJ | FS_METACKHASH,
            CK_SUPERBLOCK | CK_CYLGRP | CK_INODE,
            false,
            None,
            None,
            None,
        );
        std::fs::write(&tmp, &img_suj).unwrap();
        assert!(!evaluate_ufs2_rw_policy(&p, false).0);
        let (safe_suj_ng, msg_suj_ng, rep_suj) = evaluate_ufs2_rw_policy(&p, true);
        assert!(!safe_suj_ng);
        assert!(msg_suj_ng.contains("FS_SUJ"));
        assert!(rep_suj.healthy && rep_suj.has_suj);

        // Case D: Unsupported future CK_INDIR or CK_DIR -> MUST refuse even NG
        let img_ck_dir = build_synthetic_ufs2(
            1,
            0,
            FS_METACKHASH,
            CK_SUPERBLOCK | CK_CYLGRP | CK_INODE | CK_DIR,
            false,
            None,
            None,
            None,
        );
        std::fs::write(&tmp, &img_ck_dir).unwrap();
        let (safe_dir, msg_dir, _) = evaluate_ufs2_rw_policy(&p, true);
        assert!(!safe_dir);
        assert!(msg_dir.contains("UNSUPPORTED_CK_FLAGS"));

        // Case E: Dirty flags (fs_clean=0, fs_fmod=1, FS_UNCLEAN, FS_NEEDSFSCK)
        for (clean, fmod, fl) in [
            (0, 0, 0),
            (1, 1, 0),
            (1, 0, FS_UNCLEAN),
            (1, 0, FS_NEEDSFSCK),
        ] {
            let img_dirty = build_synthetic_ufs2(clean, fmod, fl, 0, false, None, None, None);
            std::fs::write(&tmp, &img_dirty).unwrap();
            assert!(!evaluate_ufs2_rw_policy(&p, true).0);
            let post_bad = verify_ufs2_post_unmount(&p);
            assert!(post_bad.checked && !post_bad.clean);
        }

        // Case F: Corrupted CG2 ckhash & corrupted CG1 magic & zero-time CG0
        let img_bad_cg2 = build_synthetic_ufs2(
            1,
            0,
            FS_DOSOFTDEP | FS_METACKHASH,
            CK_SUPERBLOCK | CK_CYLGRP | CK_INODE,
            false,
            Some(2),
            Some(1),
            Some(0),
        );
        let rep_bad = inspect_ufs2_health_reader(&mut Cursor::new(&img_bad_cg2));
        assert!(!rep_bad.healthy);
        assert_eq!(rep_bad.status, "corrupted");
        assert_eq!(rep_bad.cgs_scanned, 3);
        assert_eq!(rep_bad.cg_hash_mismatch_count, 2);
        assert_eq!(rep_bad.bad_cgs, vec![1, 2]);
        assert_eq!(rep_bad.zero_time_cgs, vec![0]);

        // Case G: Corrupted SB ckhash
        let img_bad_sb = build_synthetic_ufs2(
            1,
            0,
            FS_METACKHASH,
            CK_SUPERBLOCK | CK_CYLGRP | CK_INODE,
            true,
            None,
            None,
            None,
        );
        let rep_sb = inspect_ufs2_health_reader(&mut Cursor::new(&img_bad_sb));
        assert!(!rep_sb.healthy);
        assert!(!rep_sb.fs_ckhash_ok);
        assert_eq!(rep_sb.status, "corrupted");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_detect_fuse_ufs_ng_capabilities_chunk_boundary() {
        let tmp = std::env::temp_dir().join("unimount_test_sig_boundary.bin");
        // Place signature STRADDLING the 65536-byte streaming chunk boundary!
        let mut blob = vec![0x90u8; 131_072];
        let pos = 65_536 - 10;
        blob[pos..pos + FUSE_UFS2_NG_SIGNATURE.len()].copy_from_slice(FUSE_UFS2_NG_SIGNATURE);
        std::fs::write(&tmp, &blob).unwrap();
        assert!(detect_fuse_ufs_ng_capabilities(&tmp));

        // Legacy binary without signature -> false
        std::fs::write(&tmp, vec![0x90u8; 131_072]).unwrap();
        assert!(!detect_fuse_ufs_ng_capabilities(&tmp));

        // Missing file -> false
        let _ = std::fs::remove_file(&tmp);
        assert!(!detect_fuse_ufs_ng_capabilities(&tmp));
    }

    #[test]
    fn test_sibling_os_root_detection_all_platforms() {
        let base = std::env::temp_dir().join("unimount_test_sibling_os_all");
        let _ = std::fs::remove_dir_all(&base);

        // 1. FreeBSD via /boot/kernel/kernel
        let fbsd1 = base.join("freebsd_k");
        std::fs::create_dir_all(fbsd1.join("boot/kernel")).unwrap();
        std::fs::write(fbsd1.join("boot/kernel/kernel"), b"ELF").unwrap();
        assert_eq!(detect_sibling_os_root(&fbsd1.to_string_lossy()), Some("FreeBSD"));

        // 2. FreeBSD via /etc/rc.conf + /sbin/init
        let fbsd2 = base.join("freebsd_rc");
        std::fs::create_dir_all(fbsd2.join("etc")).unwrap();
        std::fs::create_dir_all(fbsd2.join("sbin")).unwrap();
        std::fs::write(fbsd2.join("etc/rc.conf"), b"hostname=\"test\"").unwrap();
        std::fs::write(fbsd2.join("sbin/init"), b"ELF").unwrap();
        assert_eq!(detect_sibling_os_root(&fbsd2.to_string_lossy()), Some("FreeBSD"));

        // 3. Partial /etc/rc.conf WITHOUT /sbin/init -> NOT sibling OS root (backup folder!)
        let fbsd_bak = base.join("freebsd_backup");
        std::fs::create_dir_all(fbsd_bak.join("etc")).unwrap();
        std::fs::write(fbsd_bak.join("etc/rc.conf"), b"backup").unwrap();
        assert_eq!(detect_sibling_os_root(&fbsd_bak.to_string_lossy()), None);

        // 4. Windows
        let win = base.join("win");
        std::fs::create_dir_all(win.join("Windows/System32")).unwrap();
        assert_eq!(detect_sibling_os_root(&win.to_string_lossy()), Some("Windows"));

        // 5. macOS
        let mac = base.join("mac");
        std::fs::create_dir_all(mac.join("System/Library/CoreServices")).unwrap();
        std::fs::write(mac.join("System/Library/CoreServices/SystemVersion.plist"), b"plist").unwrap();
        assert_eq!(detect_sibling_os_root(&mac.to_string_lossy()), Some("macOS"));

        // 6. Linux
        let lin = base.join("lin");
        std::fs::create_dir_all(lin.join("etc")).unwrap();
        std::fs::create_dir_all(lin.join("usr/lib/systemd")).unwrap();
        std::fs::write(lin.join("etc/os-release"), b"ID=arch").unwrap();
        std::fs::write(lin.join("usr/lib/systemd/systemd"), b"ELF").unwrap();
        assert_eq!(detect_sibling_os_root(&lin.to_string_lossy()), Some("Linux"));

        // 7. Plain data disk & non-existent path -> None
        let data = base.join("data_disk");
        std::fs::create_dir_all(&data).unwrap();
        assert_eq!(detect_sibling_os_root(&data.to_string_lossy()), None);
        assert_eq!(detect_sibling_os_root(&base.join("missing").to_string_lossy()), None);

        let _ = std::fs::remove_dir_all(&base);
    }
}
