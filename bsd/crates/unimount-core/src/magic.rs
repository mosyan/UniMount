//! 64KB Header + 512B Trailer Magic-Bytes Detector
//!
//! 100% parity with macOS & Windows UniMount — classifies 28+ virtual disk,
//! optical, forensic, encrypted, Linux rootfs, AppImage, and archive formats
//! independently of file extensions.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MagicResult {
    pub format: String,
    pub description: String,
    pub source: String,
}

fn slice_eq(buf: &[u8], offset: usize, expected: &[u8]) -> bool {
    buf.len() >= offset + expected.len() && &buf[offset..offset + expected.len()] == expected
}

pub fn detect_image_magic(path: &Path) -> MagicResult {
    if !path.is_file() {
        return MagicResult {
            format: String::new(),
            description: "Directory / Not a file".to_string(),
            source: "none".to_string(),
        };
    }

    let mut head = vec![0u8; 65_536];
    let mut tail = Vec::new();

    let head_len = match File::open(path) {
        Ok(mut f) => {
            let size = f.metadata().map(|m| m.len()).unwrap_or(0);
            let n = read_full_or_eof(&mut f, &mut head).unwrap_or(0);
            if size >= 512 && f.seek(SeekFrom::Start(size - 512)).is_ok() {
                let mut t = vec![0u8; 512];
                if let Ok(tn) = read_full_or_eof(&mut f, &mut t) {
                    t.truncate(tn);
                    tail = t;
                }
            }
            n
        }
        Err(_) => 0,
    };
    head.truncate(head_len);

    let low = path.to_string_lossy().to_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let magic = |fmt: &str, desc: &str| MagicResult {
        format: fmt.to_string(),
        description: desc.to_string(),
        source: "magic".to_string(),
    };

    // 0. Linux AppImage (ELF magic + "AI\x02" at offset 8)
    if slice_eq(&head, 0, b"\x7FELF") && slice_eq(&head, 8, b"AI\x02") {
        return magic("appimage", "Linux Type-2 AppImage (ELF + SquashFS)");
    }

    // 0b. Android Sparse Image (`0xED26FF3A` little-endian `[0x3A, 0xFF, 0x26, 0xED]` at offset 0)
    if slice_eq(&head, 0, b"\x3A\xFF\x26\xED") {
        return magic("android_sparse", "Android Sparse Disk Image (system.img / vendor.img)");
    }

    // 1. VM & Virtual Disk Images
    if slice_eq(&head, 0, b"QFI\xFB") {
        return magic("qcow2", "QEMU Copy-On-Write v2/v3 (QFI\\xfb)");
    }
    if slice_eq(&head, 0, b"KDMV") || head.starts_with(b"# Disk DescriptorFile") {
        return magic("vmdk", "VMware Virtual Disk (KDMV)");
    }
    if head.starts_with(b"<<< Oracle VM VirtualBox Disk Image >>>")
        || head.starts_with(b"<<< Sun xVM VirtualBox Disk Image >>>")
        || slice_eq(&head, 0x40, b"\x7F\x10\xDA\xBE")
    {
        return magic("vdi", "VirtualBox Disk Image (VDI)");
    }
    if slice_eq(&head, 0, b"vhdxfile") {
        return magic("vhdx", "Microsoft Hyper-V VHDX (vhdxfile)");
    }
    if slice_eq(&head, 0, b"conectix") || slice_eq(&tail, 0, b"conectix") {
        return magic("vhd", "Microsoft Virtual Hard Disk (conectix)");
    }
    if slice_eq(&head, 0, b"sprs") {
        return magic("sparseimage", "Apple Sparse Disk Image (sprs)");
    }
    if slice_eq(&tail, 0, b"koly") {
        return magic("dmg", "Apple UDIF Disk Image (koly trailer)");
    }

    // 2. Forensic & Emulator Images
    if slice_eq(&head, 0, b"EVF\x09\x0D\x0A\xFF\x00") {
        return magic("e01", "EnCase Expert Witness E01 (EVF)");
    }
    if slice_eq(&head, 0, b"EVF2\x0D\x0A\x81") {
        return magic("ex01", "EnCase Ex01 (EVF2)");
    }
    if slice_eq(&head, 0, b"AFF10") {
        return magic("aff", "Advanced Forensic Format (AFF)");
    }
    if slice_eq(&head, 0, b"MComprHD") {
        return magic("chd", "MAME Compressed Hunks of Data (MComprHD)");
    }

    // 3. Linux Read-Only & Windows Imaging
    if slice_eq(&head, 0, b"hsqs") || slice_eq(&head, 0, b"sqsh") {
        return magic("squashfs", "SquashFS Compressed Filesystem (hsqs/sqsh)");
    }
    if slice_eq(&head, 0x400, b"\xE2\xE1\xF5\xE0") {
        return magic("erofs", "Linux EROFS Filesystem");
    }
    if slice_eq(&head, 0, b"MSWIM\x00\x00\x00") {
        return magic("wim", "Microsoft Windows Imaging Format (MSWIM)");
    }

    // 4. Optical Discs (ISO 9660 & Raw Mode-2 BIN)
    if slice_eq(&head, 0x8001, b"CD001")
        || slice_eq(&head, 0x8801, b"CD001")
        || slice_eq(&head, 0x9001, b"CD001")
    {
        return magic("iso", "ISO 9660 Optical Disc Image (CD001)");
    }
    if slice_eq(&head, 0, b"\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00") {
        return magic("bin", "Raw Mode-2 Optical BIN Image");
    }

    // 5. Archives & Compound Packages
    if slice_eq(&head, 0x101, b"ustar") {
        if ext == "ova" {
            return magic("ova", "Open Virtual Appliance (OVA TAR Archive)");
        }
        return magic("tar", "POSIX TAR Archive (ustar)");
    }
    if slice_eq(&head, 0, b"\x1F\x8B\x08") {
        let f = if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
            "tar.gz"
        } else {
            "gz"
        };
        return magic(f, "GZIP / TAR.GZ Compressed Stream");
    }
    if slice_eq(&head, 0, b"\xFD7zXZ\x00") {
        let f = if low.ends_with(".tar.xz") || low.ends_with(".txz") {
            "tar.xz"
        } else {
            "xz"
        };
        return magic(f, "XZ / TAR.XZ Compressed Stream");
    }
    if slice_eq(&head, 0, b"\x28\xB5\x2F\xFD") {
        let f = if low.ends_with(".tar.zst") || low.ends_with(".tzst") {
            "tar.zst"
        } else {
            "zst"
        };
        return magic(f, "Zstandard / TAR.ZST Stream");
    }
    if slice_eq(&head, 0, b"BZh") {
        let f = if low.ends_with(".tar.bz2") || low.ends_with(".tbz2") {
            "tar.bz2"
        } else {
            "bz2"
        };
        return magic(f, "BZIP2 / TAR.BZ2 Stream");
    }
    if slice_eq(&head, 0, b"7z\xBC\xAF\x27\x1C") {
        return magic("7z", "7-Zip Archive");
    }
    if slice_eq(&head, 0, b"Rar!\x1A\x07") {
        return magic("rar", "RAR Archive");
    }
    if slice_eq(&head, 0, b"PK\x03\x04") || slice_eq(&head, 0, b"PK\x05\x06") {
        let f = if ext == "ipsw" || ext == "ova" {
            ext.as_str()
        } else {
            "zip"
        };
        return MagicResult {
            format: f.to_string(),
            description: format!("ZIP / {} Archive (PK)", f.to_uppercase()),
            source: "magic".to_string(),
        };
    }

    // 6. Encrypted / Partitioned Raw / Filesystem Images
    if slice_eq(&head, 0, b"LUKS\xBA\xBE") {
        return magic("luks", "Linux LUKS/LUKS2 Encrypted Container");
    }
    if slice_eq(&head, 0x03, b"-FVE-FS-") {
        return magic("bitlocker", "Windows BitLocker Volume (-FVE-FS-)");
    }
    if slice_eq(&head, 0x200, b"EFI PART") {
        return magic("raw", "Raw GPT Partitioned Disk Image (EFI PART)");
    }
    if slice_eq(&head, 0x438, b"\x53\xEF") {
        return magic("raw", "Raw EXT2/3/4 Filesystem Image");
    }
    if slice_eq(&head, 0x03, b"NTFS    ") {
        return magic("raw", "Raw NTFS Filesystem Image");
    }
    if slice_eq(&head, 0x03, b"EXFAT   ") {
        return magic("raw", "Raw exFAT Filesystem Image");
    }
    if slice_eq(&head, 0x52, b"FAT32   ")
        || slice_eq(&head, 0x36, b"FAT16   ")
        || slice_eq(&head, 0x36, b"FAT12   ")
    {
        return magic("raw", "Raw FAT12/16/32 Filesystem Image");
    }
    if slice_eq(&head, 0x1FE, b"\x55\xAA") {
        return magic("raw", "Raw MBR Partitioned Disk Image (0x55AA)");
    }

    // Extension fallback only when no magic matched (e.g. headerless VeraCrypt .hc/.tc)
    let fallback = if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
        "tar.gz".to_string()
    } else if low.ends_with(".tar.xz") || low.ends_with(".txz") {
        "tar.xz".to_string()
    } else if low.ends_with(".tar.zst") || low.ends_with(".tzst") {
        "tar.zst".to_string()
    } else if low.ends_with(".tar.bz2") || low.ends_with(".tbz2") {
        "tar.bz2".to_string()
    } else if low.ends_with(".sparseimage") || low.ends_with(".sparsebundle") {
        "sparseimage".to_string()
    } else {
        ext
    };

    MagicResult {
        description: format!("Extension fallback (.{})", fallback),
        format: fallback,
        source: "extension".to_string(),
    }
}

pub fn detect_image_format(path: &Path) -> String {
    detect_image_magic(path).format
}

/// Pure in-memory magic-bytes classifier for Capsicum (`cap_enter(2)`) capability-mode workers
/// that have zero ambient filesystem access and operate solely on a pre-opened file descriptor.
pub fn detect_magic_bytes(head: &[u8]) -> String {
    if slice_eq(head, 0, b"QFI\xfb") {
        return "qcow2".to_string();
    }
    if slice_eq(head, 0, b"KDMV") {
        return "vmdk".to_string();
    }
    if slice_eq(head, 64, b"\x7f\x10\xda\xbe") {
        return "vdi".to_string();
    }
    if slice_eq(head, 0, b"vhdxfile") {
        return "vhdx".to_string();
    }
    if slice_eq(head, 0, b"EVF\x09\x0d\x0a\xff\x00") {
        return "e01".to_string();
    }
    if slice_eq(head, 32769, b"CD001") {
        return "iso".to_string();
    }
    if slice_eq(head, 0, b"\x28\xb5\x2f\xfd") {
        return "zst".to_string();
    }
    if slice_eq(head, 0, b"\x1f\x8b") {
        return "gz".to_string();
    }
    if slice_eq(head, 0, b"\xfd7zXZ\x00") {
        return "xz".to_string();
    }
    if slice_eq(head, 0, b"BZh") {
        return "bz2".to_string();
    }
    if slice_eq(head, 0, b"PK\x03\x04") {
        return "zip".to_string();
    }
    if slice_eq(head, 0, b"7z\xbc\xaf\x27\x1c") {
        return "7z".to_string();
    }
    if slice_eq(head, 0, b"Rar!\x1a\x07") {
        return "rar".to_string();
    }
    if slice_eq(head, 257, b"ustar") {
        return "tar".to_string();
    }
    if slice_eq(head, 0, b"LUKS\xba\xbe") {
        return "luks".to_string();
    }
    if slice_eq(head, 0, b"hsqs") {
        return "squashfs".to_string();
    }
    if slice_eq(head, 0, b"\x7fELF") && slice_eq(head, 8, b"AI\x02") {
        return "appimage".to_string();
    }
    "raw".to_string()
}

fn read_full_or_eof(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_all_magic_byte_formats() {
        let dir = tempdir().unwrap();

        let mut iso_payload = vec![0u8; 0x8001];
        iso_payload.extend_from_slice(b"CD001");
        iso_payload.extend_from_slice(&[0u8; 128]);

        let mut dmg_payload = vec![0u8; 512];
        dmg_payload.extend_from_slice(b"koly");
        dmg_payload.extend_from_slice(&vec![0u8; 508]);

        let mut gpt_payload = vec![0u8; 0x200];
        gpt_payload.extend_from_slice(b"EFI PART");
        gpt_payload.extend_from_slice(&[0u8; 64]);

        let mut ext4_payload = vec![0u8; 0x438];
        ext4_payload.extend_from_slice(b"\x53\xEF");
        ext4_payload.extend_from_slice(&[0u8; 64]);

        let mut vhdx_payload = b"vhdxfile".to_vec();
        vhdx_payload.extend_from_slice(&[0u8; 64]);

        let mut vhd_payload = b"conectix".to_vec();
        vhd_payload.extend_from_slice(&vec![0u8; 512]);

        let mut appimage_payload = vec![0u8; 32];
        appimage_payload[0..4].copy_from_slice(b"\x7FELF");
        appimage_payload[8..11].copy_from_slice(b"AI\x02");

        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("renamed_appimage.bin", appimage_payload, "appimage"),
            ("renamed_qcow2.bin", b"QFI\xFB\x00\x00\x00\x03".to_vec(), "qcow2"),
            ("renamed_vmdk.img", b"KDMV\x01\x00\x00\x00".to_vec(), "vmdk"),
            ("renamed_vdi.bin", b"<<< Oracle VM VirtualBox Disk Image >>>".to_vec(), "vdi"),
            ("renamed_vhdx.bin", vhdx_payload, "vhdx"),
            ("renamed_vhd.bin", vhd_payload, "vhd"),
            ("renamed_sparse.bin", b"sprs\x00\x00\x00\x00".to_vec(), "sparseimage"),
            ("renamed_dmg.bin", dmg_payload, "dmg"),
            ("renamed_e01.bin", b"EVF\x09\x0D\x0A\xFF\x00".to_vec(), "e01"),
            ("renamed_squashfs.bin", b"hsqs\x00\x00\x00\x00".to_vec(), "squashfs"),
            ("renamed_iso.bin", iso_payload, "iso"),
            ("renamed_gpt.bin", gpt_payload, "raw"),
            ("renamed_ext4.bin", ext4_payload, "raw"),
            ("renamed_zst.unknown", b"\x28\xB5\x2F\xFD\x00\x00".to_vec(), "zst"),
            ("renamed_zip.dat", b"PK\x03\x04\x14\x00".to_vec(), "zip"),
            ("renamed_wim.bin", b"MSWIM\x00\x00\x00\x01".to_vec(), "wim"),
            ("renamed_luks.bin", b"LUKS\xBA\xBE\x00\x02".to_vec(), "luks"),
        ];

        for (filename, payload, expected) in cases {
            let p = dir.path().join(filename);
            fs::write(&p, payload).unwrap();
            let res = detect_image_magic(&p);
            assert_eq!(
                res.format, expected,
                "Failed magic detection for {} (got {:?})",
                filename, res
            );
            assert_eq!(res.source, "magic");
        }
    }
}
