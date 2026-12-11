//! Raw Superblock Inspector for Windows Physical Drives / Partitions
//!
//! Reads raw partition headers at offset 0..4096 and 65536..67584 to classify
//! foreign OS filesystems and encryption containers without relying on Windows
//! recognizing them:
//! - BitLocker (`-FVE-FS-`), LUKS / LUKS2 (`LUKS\xBA\xBE`)
//! - NTFS, exFAT, FAT32
//! - EXT2 / EXT3 / EXT4 (including dirty/journal-replay flags and volume label)
//! - Btrfs (`_BHRfS_M` + label), XFS (`XFSB` + label), F2FS
//! - FreeBSD UFS2 (`0x19540119`), Haiku BFS (`BFS1` + label)
//! - Apple APFS (`NXSB`) & HFS+ (`H+`/`HX`)

use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom};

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
        // LUKS1 stores UUID (not label) at 168..208; LUKS2 stores optional label at 24..72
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
            family: "whpx_bridge".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }

    // 4. NTFS ("NTFS    " at offset 3) & ReFS ("ReFS\0" at offset 3)
    if buf0.len() >= 64 && &buf0[3..11] == b"NTFS    " {
        return Some(SuperblockInfo {
            fs: "ntfs".to_string(),
            label: None,
            state: "clean".to_string(),
            family: "native_windows".to_string(),
            encrypted: false,
            encryption_type: None,
        });
    }
    if buf0.len() >= 64 && &buf0[3..8] == b"ReFS\0" {
        return Some(SuperblockInfo {
            fs: "refs".to_string(),
            label: None,
            state: "clean".to_string(),
            family: "native_windows".to_string(),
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
            family: "native_windows".to_string(),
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
            family: "winfsp_apfs".to_string(),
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
                family: "whpx_bridge".to_string(),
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
                family: "winfsp_ext".to_string(),
                encrypted: false,
                encryption_type: None,
            });
        }
    }

    // 9. Apple HFS+ / HFSX ("H+" or "HX" at offset 1024)
    if buf0.len() >= 1030 && (&buf0[1024..1026] == b"H+" || &buf0[1024..1026] == b"HX") {
        return Some(SuperblockInfo {
            fs: "hfs+".to_string(),
            label: None,
            state: "clean".to_string(),
            family: "winfsp_hfs".to_string(),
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
                family: "whpx_bridge".to_string(),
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
            family: "native_windows".to_string(),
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
            family: "native_windows".to_string(),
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
                        family: "winfsp_ufs".to_string(),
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
                    family: "winbtrfs".to_string(),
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
                        } else if fs_clean == 0 || fs_fmod != 0 || (fs_flags & crate::ufs2::FS_UNCLEAN) != 0 {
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
                        family: "winfsp_ufs".to_string(),
                        encrypted: false,
                        encryption_type: None,
                    });
                }
            }
        }
    }

    // 14. OpenZFS Uberblock (0x00bab10c magic in vdev label 0 at 128 KB .. 132 KB)
    if reader.seek(SeekFrom::Start(131_072)).is_ok() {
        let mut buf_zfs = vec![0u8; 4096];
        if let Some(nz) = read_some(reader, &mut buf_zfs) {
            buf_zfs.truncate(nz);
            if buf_zfs.len() >= 8 {
                let le = u64::from_le_bytes(buf_zfs[0..8].try_into().unwrap_or([0; 8]));
                let be = u64::from_be_bytes(buf_zfs[0..8].try_into().unwrap_or([0; 8]));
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
            }
        }
    }

    None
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
    fn test_superblock_ext4_with_label() {
        let mut data = vec![0u8; 4096];
        data[1080..1082].copy_from_slice(&0xEF53u16.to_le_bytes());
        data[1082..1084].copy_from_slice(&1u16.to_le_bytes()); // clean
        data[1116..1120].copy_from_slice(&0x0004u32.to_le_bytes()); // journal
        data[1120..1124].copy_from_slice(&0x0040u32.to_le_bytes()); // extents -> ext4
        data[1144..1154].copy_from_slice(b"KALI_LINUX");

        let mut cur = Cursor::new(data);
        let sb = inspect_superblock_reader(&mut cur).unwrap();
        assert_eq!(sb.fs, "ext4");
        assert_eq!(sb.label.as_deref(), Some("KALI_LINUX"));
        assert_eq!(sb.state, "clean");
    }

    #[test]
    fn test_superblock_bitlocker_and_luks2() {
        let mut bl = vec![0u8; 4096];
        bl[3..11].copy_from_slice(b"-FVE-FS-");
        let sb = inspect_superblock_reader(&mut Cursor::new(bl)).unwrap();
        assert!(sb.encrypted);
        assert_eq!(sb.fs, "bitlocker");

        let mut luks = vec![0u8; 4096];
        luks[0..6].copy_from_slice(b"LUKS\xBA\xBE");
        luks[6..8].copy_from_slice(&2u16.to_be_bytes());
        let sb2 = inspect_superblock_reader(&mut Cursor::new(luks)).unwrap();
        assert!(sb2.encrypted);
        assert_eq!(sb2.fs, "luks2");
    }

    #[test]
    fn test_superblock_btrfs_and_ufs2() {
        let mut btrfs = vec![0u8; 68_000];
        btrfs[65_536 + 64..65_536 + 72].copy_from_slice(b"_BHRfS_M");
        btrfs[65_536 + 299..65_536 + 310].copy_from_slice(b"ARCH_BTRFS\0");
        let sb = inspect_superblock_reader(&mut Cursor::new(btrfs)).unwrap();
        assert_eq!(sb.fs, "btrfs");
        assert_eq!(sb.label.as_deref(), Some("ARCH_BTRFS"));

        let mut ufs = vec![0u8; 68_000];
        ufs[65_536 + 1372..65_536 + 1376].copy_from_slice(&0x1954_0119u32.to_le_bytes());
        let sb2 = inspect_superblock_reader(&mut Cursor::new(ufs)).unwrap();
        assert_eq!(sb2.fs, "ufs");
    }

    #[test]
    fn test_superblock_refs_fat16_and_luks2_label() {
        let mut refs = vec![0u8; 4096];
        refs[3..8].copy_from_slice(b"ReFS\0");
        assert_eq!(inspect_superblock_reader(&mut Cursor::new(refs)).unwrap().fs, "refs");

        let mut fat16 = vec![0u8; 4096];
        fat16[43..54].copy_from_slice(b"BOOT_FAT16 ");
        fat16[54..62].copy_from_slice(b"FAT16   ");
        let sb_fat = inspect_superblock_reader(&mut Cursor::new(fat16)).unwrap();
        assert_eq!(sb_fat.fs, "fat16");
        assert_eq!(sb_fat.label.as_deref(), Some("BOOT_FAT16"));

        let mut luks2 = vec![0u8; 4096];
        luks2[0..6].copy_from_slice(b"LUKS\xBA\xBE");
        luks2[6..8].copy_from_slice(&2u16.to_be_bytes());
        luks2[24..34].copy_from_slice(b"VAULT_ROOT");
        let sb_luks = inspect_superblock_reader(&mut Cursor::new(luks2)).unwrap();
        assert_eq!(sb_luks.label.as_deref(), Some("VAULT_ROOT"));

        let mut swap2 = vec![0u8; 4096];
        swap2[4086..4096].copy_from_slice(b"SWAPSPACE2");
        let sb_swap = inspect_superblock_reader(&mut Cursor::new(swap2)).unwrap();
        assert_eq!(sb_swap.fs, "linux_swap");
    }
}

