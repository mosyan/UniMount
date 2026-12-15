//! Raw Superblock Inspector for Linux Block Devices & Partition Images
//!
//! Reads raw partition headers at offsets 0..4096, 8192, 65536, and 131072
//! to classify filesystems, volume labels, dirty/journal states, and encrypted
//! containers independently of `blkid` or kernel module availability.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuperblockInfo {
    pub fs: String,
    pub label: Option<String>,
    pub state: String,
    pub family: String,
    pub encrypted: bool,
    pub encryption_type: Option<String>,
}

fn cstr_from_slice(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Inspect raw superblock directly from a Linux device path (e.g., `/dev/nvme0n1p3`).
pub fn inspect_block_device(path: &Path) -> Option<SuperblockInfo> {
    let mut f = File::open(path).ok()?;
    inspect_superblock_reader(&mut f)
}

/// Inspect raw bytes from a reader positioned at partition start (offset 0).
pub fn inspect_superblock_reader<R: Read + Seek>(reader: &mut R) -> Option<SuperblockInfo> {
    let mut buf0 = vec![0u8; 4096];
    let n0 = read_some(reader, &mut buf0)?;
    buf0.truncate(n0);

    // 1. BitLocker ("-FVE-FS-" at offset 3)
    if buf0.len() >= 64 && &buf0[3..11] == b"-FVE-FS-" {
        return Some(SuperblockInfo {
            fs: "bitlocker".to_string(),
            label: None,
            state: "encrypted".to_string(),
            family: "crypto".to_string(),
            encrypted: true,
            encryption_type: Some("bitlocker".to_string()),
        });
    }

    // 2. Linux LUKS / LUKS2 ("LUKS\xBA\xBE" at offset 0)
    if buf0.len() >= 256 && &buf0[0..6] == b"LUKS\xBA\xBE" {
        let ver = u16::from_be_bytes([buf0[6], buf0[7]]);
        let label = if ver == 2 && buf0.len() >= 72 {
            cstr_from_slice(&buf0[24..72])
        } else {
            None
        };
        let fs_tag = if ver == 2 { "luks2" } else { "luks" };
        return Some(SuperblockInfo {
            fs: fs_tag.to_string(),
            label,
            state: "encrypted".to_string(),
            family: "crypto".to_string(),
            encrypted: true,
            encryption_type: Some(fs_tag.to_string()),
        });
    }

    // 3. XFS ("XFSB" at offset 0)
    if buf0.len() >= 120 && &buf0[0..4] == b"XFSB" {
        let label = cstr_from_slice(&buf0[108..120]);
        return Some(SuperblockInfo {
            fs: "xfs".to_string(),
            label,
            state: "clean".to_string(),
            family: "kernel_linux".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 4. NTFS ("NTFS    " at offset 3) & ReFS ("ReFS\0" at offset 3)
    if buf0.len() >= 64 && &buf0[3..11] == b"NTFS    " {
        let ntfs_state = inspect_ntfs_volume_state(reader, &buf0);
        return Some(SuperblockInfo {
            fs: "ntfs".to_string(),
            label: None,
            state: ntfs_state,
            family: "kernel_ntfs3".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }
    if buf0.len() >= 64 && &buf0[3..8] == b"ReFS\0" {
        return Some(SuperblockInfo {
            fs: "refs".to_string(),
            label: None,
            state: "clean".to_string(),
            family: "foreign_ro".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 5. exFAT ("EXFAT   " at offset 3)
    if buf0.len() >= 64 && &buf0[3..11] == b"EXFAT   " {
        return Some(SuperblockInfo {
            fs: "exfat".to_string(),
            label: None,
            state: "clean".to_string(),
            family: "kernel_linux".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 6. Apple APFS ("NXSB" at offset 32)
    if buf0.len() >= 64 && &buf0[32..36] == b"NXSB" {
        return Some(SuperblockInfo {
            fs: "apfs".to_string(),
            label: None,
            state: "clean".to_string(),
            family: "fuse_apfs".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 7. Haiku / BeOS BFS ("BFS1" at offset 512 + 32 = 544)
    if buf0.len() >= 600 {
        let bfs_magic = u32::from_le_bytes([buf0[544], buf0[545], buf0[546], buf0[547]]);
        if bfs_magic == 0x4246_5331 || bfs_magic == 0x3153_4642 {
            let label = cstr_from_slice(&buf0[512..544]);
            return Some(SuperblockInfo {
                fs: "bfs".to_string(),
                label,
                state: "clean".to_string(),
                family: "kernel_befs".to_string(),
                encrypted: false,
                encryption_type: None,
            });
        }
    }

    // 8. EXT2 / EXT3 / EXT4 (magic 0xEF53 at offset 1024 + 0x38 = 1080)
    if buf0.len() >= 1200 {
        let ext_magic = u16::from_le_bytes([buf0[1080], buf0[1081]]);
        if ext_magic == 0xEF53 {
            let state_flag = u16::from_le_bytes([buf0[1082], buf0[1083]]);
            let compat = u32::from_le_bytes([buf0[1116], buf0[1117], buf0[1118], buf0[1119]]);
            let incompat = u32::from_le_bytes([buf0[1120], buf0[1121], buf0[1122], buf0[1123]]);
            let label = cstr_from_slice(&buf0[1144..1160]);
            let has_journal = (compat & 0x0004) != 0;
            let is_ext4 = (incompat & 0x0040) != 0 || (incompat & 0x0080) != 0;
            let needs_recovery = (incompat & 0x0004) != 0;
            let fs_type = if is_ext4 {
                "ext4"
            } else if has_journal {
                "ext3"
            } else {
                "ext2"
            };
            let st = if state_flag == 1 && !needs_recovery {
                "clean"
            } else if needs_recovery {
                "needs_journal_replay"
            } else {
                "dirty"
            };
            return Some(SuperblockInfo {
                fs: fs_type.to_string(),
                label,
                state: st.to_string(),
                family: "kernel_linux".to_string(),
                encrypted: false,
                encryption_type: None,
            });
        }
    }

    // 9. Apple HFS+ / HFSX ("H+" or "HX" at offset 1024)
    //    Volume Header attributes (`u32` BE at offset 1024 + 4):
    //      bit 8  (0x0000_0100) = kHFSVolumeUnmountedBit (0 => unclean / dirty!)
    //      bit 13 (0x0000_2000) = kHFSVolumeJournaledBit (1 => journaled HFS+, unsafe for Linux RW)
    if buf0.len() >= 1032 && (&buf0[1024..1026] == b"H+" || &buf0[1024..1026] == b"HX") {
        let attrs = u32::from_be_bytes([buf0[1028], buf0[1029], buf0[1030], buf0[1031]]);
        let cleanly_unmounted = (attrs & 0x0000_0100) != 0;
        let journaled = (attrs & 0x0000_2000) != 0;
        let state = match (cleanly_unmounted, journaled) {
            (false, true) => "dirty_journaled",
            (false, false) => "dirty",
            (true, true) => "journaled",
            (true, false) => "clean",
        };
        return Some(SuperblockInfo {
            fs: "hfs+".to_string(),
            label: None,
            state: state.to_string(),
            family: "kernel_hfsplus".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 10. F2FS (magic 0xF2F52010 at offset 1024)
    if buf0.len() >= 2048 {
        let f2fs_magic = u32::from_le_bytes([buf0[1024], buf0[1025], buf0[1026], buf0[1027]]);
        if f2fs_magic == 0xF2F5_2010 {
            return Some(SuperblockInfo {
                fs: "f2fs".to_string(),
                label: None,
                state: "clean".to_string(),
                family: "kernel_linux".to_string(),
                encrypted: false,
                encryption_type: None,
            });
        }
    }

    // 10b. Linux Swap / Swap2 / Hibernate signatures at 4 KB page end (offset 4086..4096)
    if buf0.len() >= 4096 {
        let tail = &buf0[4086..4096];
        if tail == b"SWAPSPACE2"
            || tail == b"SWAP-SPACE"
            || tail == b"S1SUSPEND\0"
            || tail == b"S2SUSPEND\0"
            || tail == b"ULSUSPEND\0"
        {
            return Some(SuperblockInfo {
                fs: "linux_swap".to_string(),
                label: None,
                state: "clean".to_string(),
                family: "swap".to_string(),
                encrypted: false,
                encryption_type: None,
            });
        }
    }

    // 11. FAT32 / FAT16 / FAT12
    if buf0.len() >= 90 && &buf0[82..90] == b"FAT32   " {
        let label = cstr_from_slice(&buf0[71..82]);
        return Some(SuperblockInfo {
            fs: "fat32".to_string(),
            label,
            state: "clean".to_string(),
            family: "kernel_linux".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }
    if buf0.len() >= 62 && (&buf0[54..62] == b"FAT16   " || &buf0[54..62] == b"FAT12   ") {
        let fs_tag = if &buf0[54..62] == b"FAT16   " { "fat16" } else { "fat12" };
        let label = cstr_from_slice(&buf0[43..54]);
        return Some(SuperblockInfo {
            fs: fs_tag.to_string(),
            label,
            state: "clean".to_string(),
            family: "kernel_linux".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 11b. FreeBSD UFS1 (offset 8192 + 1372 = 9564, magic 0x00011954)
    if reader.seek(SeekFrom::Start(8192)).is_ok() {
        let mut buf8 = vec![0u8; 4096];
        if let Some(n8) = read_some(reader, &mut buf8) {
            buf8.truncate(n8);
            if buf8.len() >= 1376 {
                let ufs1_le = u32::from_le_bytes([buf8[1372], buf8[1373], buf8[1374], buf8[1375]]);
                let ufs1_be = u32::from_be_bytes([buf8[1372], buf8[1373], buf8[1374], buf8[1375]]);
                if ufs1_le == 0x0001_1954 || ufs1_be == 0x0001_1954 {
                    return Some(SuperblockInfo {
                        fs: "ufs".to_string(),
                        label: None,
                        state: "clean".to_string(),
                        family: "kernel_ufs".to_string(),
                        encrypted: false,
                        encryption_type: None,
                    });
                }
            }
        }
    }

    // 12. Btrfs ("_BHRfS_M" at offset 0x10040 = 65600) & UFS2 (8192B aligned read for 4Kn & SBLOCKSIZE)
    if reader.seek(SeekFrom::Start(65_536)).is_ok() {
        let mut buf64 = vec![0u8; 8192];
        if let Some(n64) = read_some(reader, &mut buf64) {
            buf64.truncate(n64);
            if buf64.len() >= 556 && &buf64[64..72] == b"_BHRfS_M" {
                let label = cstr_from_slice(&buf64[299..555]);
                return Some(SuperblockInfo {
                    fs: "btrfs".to_string(),
                    label,
                    state: "clean".to_string(),
                    family: "kernel_linux".to_string(),
                    encrypted: false,
                    encryption_type: None,
                });
            }
            // 13. FreeBSD UFS2 (offset 65536 + 1372, magic 0x19540119)
            if buf64.len() >= 1376 {
                let ufs_magic =
                    u32::from_le_bytes([buf64[1372], buf64[1373], buf64[1374], buf64[1375]]);
                let ufs_magic_be =
                    u32::from_be_bytes([buf64[1372], buf64[1373], buf64[1374], buf64[1375]]);
                if ufs_magic == 0x1954_0119 || ufs_magic_be == 0x1954_0119 {
                    let state = if ufs_magic == 0x1954_0119 {
                        let fs_fmod = buf64[208] as i8;
                        let fs_clean = buf64[209] as i8;
                        let fs_sbsize = i32::from_le_bytes([
                            buf64[104], buf64[105], buf64[106], buf64[107],
                        ]);
                        let fs_ckhash = u32::from_le_bytes([
                            buf64[1304], buf64[1305], buf64[1306], buf64[1307],
                        ]);
                        let fs_metackhash = u32::from_le_bytes([
                            buf64[1308], buf64[1309], buf64[1310], buf64[1311],
                        ]);
                        let fs_flags = u32::from_le_bytes([
                            buf64[1312], buf64[1313], buf64[1314], buf64[1315],
                        ]);
                        let sb_hash_bad = (fs_metackhash & crate::ufs2::CK_SUPERBLOCK) != 0
                            && (1376..=8192).contains(&fs_sbsize)
                            && crate::ufs2::calc_ufs2_sb_ckhash(&buf64, fs_sbsize as usize)
                                .map(|c| c != fs_ckhash)
                                .unwrap_or(false);
                        if sb_hash_bad {
                            "corrupted"
                        } else if fs_clean == 0 || fs_fmod != 0 || (fs_flags & 0x05) != 0 {
                            "dirty"
                        } else {
                            "clean"
                        }
                    } else {
                        "clean"
                    };
                    return Some(SuperblockInfo {
                        fs: "ufs".to_string(),
                        label: None,
                        state: state.to_string(),
                        family: "kernel_ufs".to_string(),
                        encrypted: false,
                        encryption_type: None,
                    });
                }
            }
        }
    }

    // 14. OpenZFS Uberblock (0x00bab10c magic across vdev label 0 slots at 128 KB .. 256 KB)
    if reader.seek(SeekFrom::Start(131_072)).is_ok() {
        let mut buf_zfs = vec![0u8; 131_072];
        if let Some(nz) = read_some(reader, &mut buf_zfs) {
            buf_zfs.truncate(nz);
            let mut off = 0usize;
            while off + 8 <= buf_zfs.len() {
                let le = u64::from_le_bytes(buf_zfs[off..off + 8].try_into().unwrap_or([0; 8]));
                let be = u64::from_be_bytes(buf_zfs[off..off + 8].try_into().unwrap_or([0; 8]));
                if le == 0x0000_0000_00ba_b10c || be == 0x0000_0000_00ba_b10c {
                    return Some(SuperblockInfo {
                        fs: "zfs".to_string(),
                        label: None,
                        state: "clean".to_string(),
                        family: "zfs".to_string(),
                        encrypted: false,
                        encryption_type: None,
                    });
                }
                off += 1024;
            }
        }
    }

    None
}

/// Parse NTFS BIOS Parameter Block + MFT Record #3 (`$Volume`) attribute `0x70` (`$VOLUME_INFORMATION`)
/// to check `VOLUME_IS_DIRTY` (`0x0001`) directly in pure Rust.
fn inspect_ntfs_volume_state<R: Read + Seek>(reader: &mut R, boot_sector: &[u8]) -> String {
    if let Some((dirty, hibernated)) = inspect_ntfs_mft_flags(reader, boot_sector) {
        if hibernated {
            return "hibernated".to_string();
        }
        if dirty {
            return "dirty".to_string();
        }
        return "clean".to_string();
    }
    "clean".to_string()
}

fn parse_ntfs_bpb(boot_sector: &[u8]) -> Option<(u64, u64, usize)> {
    if boot_sector.len() < 72 || &boot_sector[3..11] != b"NTFS    " {
        return None;
    }
    let bytes_per_sector = u16::from_le_bytes([boot_sector[11], boot_sector[12]]) as u64;
    let spc_raw = boot_sector[13];
    if !(512..=65536).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return None;
    }
    let cluster_size = if spc_raw == 0 {
        return None;
    } else if spc_raw <= 128 {
        bytes_per_sector.checked_mul(spc_raw as u64)?
    } else {
        let shift = 256u32.saturating_sub(spc_raw as u32);
        if shift > 24 {
            return None;
        }
        1u64 << shift
    };
    let mft_lcn = u64::from_le_bytes(boot_sector[48..56].try_into().ok()?);
    let mft_rec_raw = boot_sector[64] as i8;
    let mft_rec_size: usize = if mft_rec_raw < 0 {
        let shift = (-mft_rec_raw) as u32;
        if !(8..=16).contains(&shift) {
            return None;
        }
        1usize << shift
    } else if mft_rec_raw > 0 {
        (mft_rec_raw as usize).checked_mul(cluster_size as usize)?
    } else {
        return None;
    };
    if !(512..=16384).contains(&mft_rec_size) {
        return None;
    }
    let mft_offset = mft_lcn.checked_mul(cluster_size)?;
    Some((cluster_size, mft_offset, mft_rec_size))
}

fn parse_ntfs_volume_dirty_bit(mft_rec: &[u8]) -> Option<bool> {
    if mft_rec.len() < 48 || &mft_rec[0..4] != b"FILE" {
        return None;
    }
    let mut off = u16::from_le_bytes([mft_rec[20], mft_rec[21]]) as usize;
    while off + 16 <= mft_rec.len() {
        let attr_type = u32::from_le_bytes(mft_rec[off..off + 4].try_into().ok()?);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = u32::from_le_bytes(mft_rec[off + 4..off + 8].try_into().ok()?) as usize;
        if attr_len < 16 || off + attr_len > mft_rec.len() {
            break;
        }
        if attr_type == 0x70 && mft_rec[off + 8] == 0 && off + 24 <= mft_rec.len() {
            let val_len = u32::from_le_bytes(mft_rec[off + 16..off + 20].try_into().ok()?) as usize;
            let val_off = u16::from_le_bytes(mft_rec[off + 20..off + 22].try_into().ok()?) as usize;
            if val_len >= 12 && off + val_off + 12 <= mft_rec.len() {
                let flags = u16::from_le_bytes([
                    mft_rec[off + val_off + 10],
                    mft_rec[off + val_off + 11],
                ]);
                return Some((flags & 0x0001) != 0);
            }
        }
        off += attr_len;
    }
    None
}

fn contains_hiberfil_name_utf16(rec: &[u8]) -> bool {
    const TARGET: &[u8] = b"hiberfil.sys";
    if rec.len() < TARGET.len() * 2 {
        return false;
    }
    for i in 0..=rec.len() - TARGET.len() * 2 {
        let mut matched = true;
        for (j, &ch) in TARGET.iter().enumerate() {
            let lo = rec[i + j * 2].to_ascii_lowercase();
            let hi = rec[i + j * 2 + 1];
            if lo != ch || hi != 0 {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

fn parse_first_nonresident_data_lcn(mft_rec: &[u8]) -> Option<u64> {
    if mft_rec.len() < 48 || &mft_rec[0..4] != b"FILE" {
        return None;
    }
    let mut off = u16::from_le_bytes([mft_rec[20], mft_rec[21]]) as usize;
    while off + 16 <= mft_rec.len() {
        let attr_type = u32::from_le_bytes(mft_rec[off..off + 4].try_into().ok()?);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = u32::from_le_bytes(mft_rec[off + 4..off + 8].try_into().ok()?) as usize;
        if attr_len < 16 || off + attr_len > mft_rec.len() {
            break;
        }
        // $DATA (0x80), non-resident (flag == 1), unnamed (name_len == 0)
        if attr_type == 0x80 && mft_rec[off + 8] == 1 && mft_rec[off + 9] == 0 && off + 34 <= mft_rec.len() {
            let run_off = u16::from_le_bytes([mft_rec[off + 32], mft_rec[off + 33]]) as usize;
            let pos = off + run_off;
            if pos < off + attr_len {
                let hdr = mft_rec[pos];
                let len_sz = (hdr & 0x0F) as usize;
                let off_sz = ((hdr >> 4) & 0x0F) as usize;
                if off_sz > 0 && off_sz <= 8 && pos + 1 + len_sz + off_sz <= off + attr_len {
                    let slice = &mft_rec[pos + 1 + len_sz..pos + 1 + len_sz + off_sz];
                    let mut val = 0i64;
                    for (idx, &b) in slice.iter().enumerate() {
                        val |= (b as i64) << (idx * 8);
                    }
                    // Sign-extend
                    if off_sz < 8 && (slice[off_sz - 1] & 0x80) != 0 {
                        val |= !0i64 << (off_sz * 8);
                    }
                    if val > 0 {
                        return Some(val as u64);
                    }
                }
            }
        }
        off += attr_len;
    }
    None
}

fn inspect_ntfs_mft_flags<R: Read + Seek>(reader: &mut R, boot_sector: &[u8]) -> Option<(bool, bool)> {
    let (cluster_size, mft_offset, mft_rec_size) = parse_ntfs_bpb(boot_sector)?;
    let vol_offset = mft_offset.checked_add(3u64.checked_mul(mft_rec_size as u64)?)?;
    reader.seek(SeekFrom::Start(vol_offset)).ok()?;
    let mut vol_rec = vec![0u8; mft_rec_size];
    let n = read_some(reader, &mut vol_rec)?;
    if n < mft_rec_size {
        return None;
    }
    let dirty = parse_ntfs_volume_dirty_bit(&vol_rec)?;

    // Scan early MFT records (16..96) for active `hiberfil.sys` signature (`hibr`/`HIBR`/`wake`/`WAKE`)
    let mut hibernated = false;
    let scan_start = mft_offset.checked_add(16u64.checked_mul(mft_rec_size as u64)?)?;
    if reader.seek(SeekFrom::Start(scan_start)).is_ok() {
        let max_records = 80usize;
        let mut rec = vec![0u8; mft_rec_size];
        for _ in 0..max_records {
            if read_some(reader, &mut rec) != Some(mft_rec_size) {
                break;
            }
            if &rec[0..4] != b"FILE" {
                continue;
            }
            // Bit 0 of flags at offset 22 means record is in-use
            let rec_flags = u16::from_le_bytes([rec[22], rec[23]]);
            if (rec_flags & 0x0001) == 0 {
                continue;
            }
            if contains_hiberfil_name_utf16(&rec) {
                if let Some(lcn) = parse_first_nonresident_data_lcn(&rec) {
                    if let Some(byte_off) = lcn.checked_mul(cluster_size) {
                        if reader.seek(SeekFrom::Start(byte_off)).is_ok() {
                            let mut sig = [0u8; 4];
                            if read_some(reader, &mut sig) == Some(4)
                                && matches!(&sig, b"hibr" | b"HIBR" | b"wake" | b"WAKE")
                            {
                                hibernated = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Some((dirty, hibernated))
}

/// Fail-closed pure-Rust NTFS safety probe used when `ntfs-3g.probe` is not installed
/// (e.g., kernel `ntfs3`-only hosts). Returns `(safe_for_rw, hibernated, message)`.
pub fn inspect_ntfs_dirty_or_hibernated(path: &Path) -> (bool, bool, String) {
    let Ok(mut f) = File::open(path) else {
        return (
            false,
            false,
            "NTFS fail-closed guard: unable to open raw volume to verify Windows Fast Startup / dirty state (install `ntfs-3g` for full probe).".to_string(),
        );
    };
    let mut boot = vec![0u8; 4096];
    let Some(n) = read_some(&mut f, &mut boot) else {
        return (
            false,
            false,
            "NTFS fail-closed guard: failed reading NTFS boot sector.".to_string(),
        );
    };
    boot.truncate(n);
    match inspect_ntfs_mft_flags(&mut f, &boot) {
        Some((_, true)) => (
            false,
            true,
            "Windows Fast Startup / Hibernation detected via native NTFS MFT scan (`hiberfil.sys` active)!".to_string(),
        ),
        Some((true, false)) => (
            false,
            false,
            "NTFS VOLUME_IS_DIRTY flag is set in `$Volume` MFT record #3 — forcing Safe Read-Only.".to_string(),
        ),
        Some((false, false)) => (
            true,
            false,
            "NTFS `$Volume` clean & no active `hiberfil.sys` signature detected (native probe).".to_string(),
        ),
        None => (
            false,
            false,
            "NTFS fail-closed guard: `$Volume` MFT record unreadable without `ntfs-3g.probe` — forcing Safe Read-Only to protect Windows.".to_string(),
        ),
    }
}

fn read_some<R: Read>(reader: &mut R, buf: &mut [u8]) -> Option<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if total == 0 {
        None
    } else {
        Some(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_superblock_ext4_with_label_and_dirty_states() {
        let mut data = vec![0u8; 4096];
        data[1080..1082].copy_from_slice(&0xEF53u16.to_le_bytes());
        data[1082..1084].copy_from_slice(&1u16.to_le_bytes()); // clean
        data[1116..1120].copy_from_slice(&0x0004u32.to_le_bytes()); // journal
        data[1120..1124].copy_from_slice(&0x0040u32.to_le_bytes()); // extents -> ext4
        data[1144..1154].copy_from_slice(b"KALI_LINUX");

        let sb = inspect_superblock_reader(&mut Cursor::new(data.clone())).unwrap();
        assert_eq!(sb.fs, "ext4");
        assert_eq!(sb.label.as_deref(), Some("KALI_LINUX"));
        assert_eq!(sb.state, "clean");

        // needs_recovery incompat flag
        data[1120..1124].copy_from_slice(&(0x0040u32 | 0x0004u32).to_le_bytes());
        let sb_rec = inspect_superblock_reader(&mut Cursor::new(data)).unwrap();
        assert_eq!(sb_rec.state, "needs_journal_replay");
    }

    #[test]
    fn test_superblock_bitlocker_luks2_btrfs_ufs2_zfs_swap() {
        let mut bl = vec![0u8; 4096];
        bl[3..11].copy_from_slice(b"-FVE-FS-");
        let sb = inspect_superblock_reader(&mut Cursor::new(bl)).unwrap();
        assert!(sb.encrypted);
        assert_eq!(sb.fs, "bitlocker");

        let mut luks2 = vec![0u8; 4096];
        luks2[0..6].copy_from_slice(b"LUKS\xBA\xBE");
        luks2[6..8].copy_from_slice(&2u16.to_be_bytes());
        luks2[24..34].copy_from_slice(b"VAULT_ROOT");
        let sb2 = inspect_superblock_reader(&mut Cursor::new(luks2)).unwrap();
        assert!(sb2.encrypted);
        assert_eq!(sb2.fs, "luks2");
        assert_eq!(sb2.label.as_deref(), Some("VAULT_ROOT"));

        let mut btrfs = vec![0u8; 68_000];
        btrfs[65_536 + 64..65_536 + 72].copy_from_slice(b"_BHRfS_M");
        btrfs[65_536 + 299..65_536 + 310].copy_from_slice(b"ARCH_BTRFS\0");
        let sb3 = inspect_superblock_reader(&mut Cursor::new(btrfs)).unwrap();
        assert_eq!(sb3.fs, "btrfs");
        assert_eq!(sb3.label.as_deref(), Some("ARCH_BTRFS"));

        let mut ufs = vec![0u8; 68_000];
        ufs[65_536 + 1372..65_536 + 1376].copy_from_slice(&0x1954_0119u32.to_le_bytes());
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(ufs)).unwrap().fs, "ufs");

        let mut zfs = vec![0u8; 135_168];
        zfs[131_072..131_080].copy_from_slice(&0x0000_0000_00ba_b10cu64.to_le_bytes());
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(zfs)).unwrap().fs, "zfs");

        let mut swap2 = vec![0u8; 4096];
        swap2[4086..4096].copy_from_slice(b"SWAPSPACE2");
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(swap2)).unwrap().fs, "linux_swap");
    }

    #[test]
    fn test_ufs2_superblock_clean_dirty_and_corrupted_ckhash_states() {
        let mut img = vec![0u8; 65_536 + 4096];
        let sb = &mut img[65_536..65_536 + 4096];
        sb[104..108].copy_from_slice(&4096i32.to_le_bytes()); // fs_sbsize
        sb[208] = 0; // fs_fmod = 0
        sb[209] = 1; // fs_clean = 1
        sb[1308..1312].copy_from_slice(&crate::ufs2::CK_SUPERBLOCK.to_le_bytes());
        sb[1312..1316].copy_from_slice(&crate::ufs2::FS_METACKHASH.to_le_bytes());
        sb[1372..1376].copy_from_slice(&0x1954_0119u32.to_le_bytes());
        let valid_hash = crate::ufs2::calc_ufs2_sb_ckhash(sb, 4096).unwrap();
        sb[1304..1308].copy_from_slice(&valid_hash.to_le_bytes());

        // 1. Valid CRC32C + clean -> "clean"
        let info = inspect_superblock_reader(&mut Cursor::new(&img)).unwrap();
        assert_eq!(info.fs, "ufs");
        assert_eq!(info.state, "clean");

        // 2. fs_fmod = 1 (with valid hash) -> "dirty"
        let mut dirty_img = img.clone();
        dirty_img[65_536 + 208] = 1;
        let h2 = crate::ufs2::calc_ufs2_sb_ckhash(&dirty_img[65_536..65_536 + 4096], 4096).unwrap();
        dirty_img[65_536 + 1304..65_536 + 1308].copy_from_slice(&h2.to_le_bytes());
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(&dirty_img)).unwrap().state, "dirty");

        // 3. Flip 1 bit in fs_ckhash -> "corrupted"
        let mut bad_img = img.clone();
        bad_img[65_536 + 1304] ^= 0x01;
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(&bad_img)).unwrap().state, "corrupted");
    }

    #[test]
    fn test_hfsplus_journaled_and_dirty_states() {
        let mut hfs = vec![0u8; 4096];
        hfs[1024..1026].copy_from_slice(b"H+");
        // Unmounted bit (0x0100) set + Journaled bit (0x2000) set => "journaled"
        hfs[1028..1032].copy_from_slice(&0x0000_2100u32.to_be_bytes());
        let sb = inspect_superblock_reader(&mut Cursor::new(&hfs)).unwrap();
        assert_eq!(sb.fs, "hfs+");
        assert_eq!(sb.state, "journaled");

        // Unmounted bit clear + Journaled bit set => "dirty_journaled"
        hfs[1028..1032].copy_from_slice(&0x0000_2000u32.to_be_bytes());
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(&hfs)).unwrap().state, "dirty_journaled");

        // Unmounted bit set + Journaled bit clear => "clean"
        hfs[1028..1032].copy_from_slice(&0x0000_0100u32.to_be_bytes());
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(&hfs)).unwrap().state, "clean");
    }

    #[test]
    fn test_ntfs_volume_dirty_bit_detection() {
        // Construct minimal NTFS image with cluster_size=4096, mft_lcn=1, mft_rec_size=1024
        let mut img = vec![0u8; 32 * 1024];
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
        img[13] = 8; // sectors/cluster => 4096
        img[48..56].copy_from_slice(&1u64.to_le_bytes()); // mft_lcn = 1 (offset 4096)
        img[64] = (-10i8) as u8; // mft record = 1024 bytes

        // MFT record #3 ($Volume) at offset 4096 + 3*1024 = 7168
        let v_off = 4096 + 3 * 1024;
        img[v_off..v_off + 4].copy_from_slice(b"FILE");
        img[v_off + 20..v_off + 22].copy_from_slice(&56u16.to_le_bytes()); // first_attr_offset = 56
        // Attribute 0x70 ($VOLUME_INFORMATION), resident, len=40, val_len=12, val_off=24
        let a_off = v_off + 56;
        img[a_off..a_off + 4].copy_from_slice(&0x70u32.to_le_bytes());
        img[a_off + 4..a_off + 8].copy_from_slice(&40u32.to_le_bytes());
        img[a_off + 8] = 0; // resident
        img[a_off + 16..a_off + 20].copy_from_slice(&12u32.to_le_bytes());
        img[a_off + 20..a_off + 22].copy_from_slice(&24u16.to_le_bytes());
        // Clean flags = 0x0000
        img[a_off + 24 + 10..a_off + 24 + 12].copy_from_slice(&0x0000u16.to_le_bytes());
        img[a_off + 40..a_off + 44].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        assert_eq!(inspect_superblock_reader(&mut Cursor::new(&img)).unwrap().state, "clean");

        // Set VOLUME_IS_DIRTY (0x0001)
        img[a_off + 24 + 10..a_off + 24 + 12].copy_from_slice(&0x0001u16.to_le_bytes());
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(&img)).unwrap().state, "dirty");
    }
}
