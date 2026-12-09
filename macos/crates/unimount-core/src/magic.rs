//! 64KB Header + 512B Trailer Magic-Bytes Detector (30+ Formats)
//!
//! Full parity with macOS Ruby, Linux Rust, and Windows Rust, plus Apple
//! Archive (`.aar`/`.yaa` `YAA1`/`AA01`) and Time Machine `.sparsebundle`
//! directory bundle detection.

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
    // Handle Apple `.sparsebundle` directory bundles (Time Machine / macOS sparse bundles)
    if path.is_dir() {
        let low = path.to_string_lossy().to_lowercase();
        if low.ends_with(".sparsebundle") || path.join("Info.plist").is_file() && path.join("bands").is_dir() {
            return MagicResult {
                format: "sparsebundle".to_string(),
                description: "Apple Sparse Bundle Directory (Info.plist + bands/)".to_string(),
                source: "magic".to_string(),
            };
        }
        return MagicResult {
            format: String::new(),
            description: "Directory / Not a file".to_string(),
            source: "none".to_string(),
        };
    }

    if !path.is_file() {
        return MagicResult {
            format: String::new(),
            description: "Not a regular file".to_string(),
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

    // 0. Apple Archive (.aar / .yaa) & LZFSE stream
    if slice_eq(&head, 0, b"YAA1") || slice_eq(&head, 0, b"AA01") {
        return magic("aar", "Apple Archive (YAA1/AA01)");
    }
    if slice_eq(&head, 0, b"bvx2") || slice_eq(&head, 0, b"bvx-") || slice_eq(&head, 0, b"pbzx") {
        return magic("yaa", "Apple LZFSE / PBZX Compressed Archive");
    }

    // 0b. Linux AppImage & Android Sparse
    if slice_eq(&head, 0, b"\x7FELF") && slice_eq(&head, 8, b"AI\x02") {
        return magic("appimage", "Linux Type-2 AppImage (ELF + SquashFS)");
    }
    if slice_eq(&head, 0, b"\x3A\xFF\x26\xED") {
        return magic("android_sparse", "Android Sparse Disk Image");
    }

    // 1. VM & Apple Disk Images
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
    if slice_eq(&head, 0, b"conectix")
        || slice_eq(&tail, 0, b"conectix")
        || slice_eq(&tail, 1, b"conectix")
    {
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

    // 4. Optical Discs (ISO 9660 & UDF)
    if slice_eq(&head, 0x8001, b"CD001")
        || slice_eq(&head, 0x8801, b"CD001")
        || slice_eq(&head, 0x9001, b"CD001")
        || slice_eq(&head, 0x8001, b"BEA01")
        || slice_eq(&head, 0x8001, b"NSR02")
        || slice_eq(&head, 0x8001, b"NSR03")
    {
        return magic("iso", "ISO 9660 / UDF Optical Disc Image");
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
        let f = if low.ends_with(".tar.gz") || low.ends_with(".tgz") || low.ends_with(".taz") {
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
        let f = if low.ends_with(".tar.bz2") || low.ends_with(".tbz2") || low.ends_with(".tbz") {
            "tar.bz2"
        } else {
            "bz2"
        };
        return magic(f, "BZIP2 / TAR.BZ2 Stream");
    }
    if slice_eq(&head, 0, b"\x04\x22\x4D\x18") {
        return magic("lz4", "LZ4 Compressed Stream");
    }
    if slice_eq(&head, 0, b"7z\xBC\xAF\x27\x1C") {
        return magic("7z", "7-Zip Archive");
    }
    if slice_eq(&head, 0, b"Rar!\x1A\x07") {
        let desc = if slice_eq(&head, 0, b"Rar!\x1A\x07\x01\x00") {
            "RAR5 Archive"
        } else {
            "RAR4 Archive"
        };
        return magic("rar", desc);
    }
    if slice_eq(&head, 0, b"MSCF\x00\x00\x00\x00") {
        return magic("cab", "Microsoft Cabinet Archive (CAB)");
    }
    if slice_eq(&head, 0, b"070701")
        || slice_eq(&head, 0, b"070702")
        || slice_eq(&head, 0, b"070707")
        || slice_eq(&head, 0, b"\xC7\x71")
        || slice_eq(&head, 0, b"\x71\xC7")
    {
        return magic("cpio", "CPIO Archive");
    }
    if slice_eq(&head, 0, b"xar!") {
        return magic("xar", "XAR / macOS Package Archive");
    }
    if slice_eq(&head, 0, b"!<arch>\n") {
        return magic(if ext == "deb" { "deb" } else { "ar" }, "UNIX AR / Debian Package Archive");
    }
    if slice_eq(&head, 0, b"PK\x03\x04") || slice_eq(&head, 0, b"PK\x05\x06") {
        let f = if matches!(ext.as_str(), "ipsw" | "ova" | "jar" | "apk") {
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

    // 6. Encrypted / Raw Disk Images
    if slice_eq(&head, 0, b"LUKS\xBA\xBE") {
        return magic("luks", "Linux LUKS/LUKS2 Encrypted Container");
    }
    if slice_eq(&head, 0x03, b"-FVE-FS-") {
        return magic("bitlocker", "Windows BitLocker Volume (-FVE-FS-)");
    }
    if slice_eq(&head, 0x20, b"NXSB") {
        return magic(if ext == "dmg" { "dmg" } else { "raw" }, "Raw APFS Container Image (NXSB)");
    }
    if slice_eq(&head, 0x400, b"H+") || slice_eq(&head, 0x400, b"HX") {
        return magic(if ext == "dmg" { "dmg" } else { "raw" }, "Raw HFS+/HFSX Filesystem Image");
    }
    if slice_eq(&head, 0x200, b"EFI PART") {
        if ext == "dmg" {
            return magic("dmg", "Apple Read-Write Disk Image (UDRW / GPT EFI PART)");
        }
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

    let fallback = if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
        "tar.gz".to_string()
    } else if low.ends_with(".tar.xz") || low.ends_with(".txz") {
        "tar.xz".to_string()
    } else if low.ends_with(".tar.zst") || low.ends_with(".tzst") {
        "tar.zst".to_string()
    } else if low.ends_with(".tar.bz2") || low.ends_with(".tbz2") {
        "tar.bz2".to_string()
    } else if low.ends_with(".sparseimage") {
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
    fn test_magic_bytes_including_apple_archive_and_sparsebundle() {
        let dir = tempdir().unwrap();

        let sb = dir.path().join("Backup.sparsebundle");
        fs::create_dir_all(sb.join("bands")).unwrap();
        fs::write(sb.join("Info.plist"), b"<plist/>").unwrap();
        assert_eq!(detect_image_magic(&sb).format, "sparsebundle");

        let aar = dir.path().join("payload.bin");
        fs::write(&aar, b"YAA1\x00\x00\x00\x00").unwrap();
        assert_eq!(detect_image_magic(&aar).format, "aar");

        let qcow = dir.path().join("disk.dat");
        fs::write(&qcow, b"QFI\xFB\x00\x00\x00\x03").unwrap();
        assert_eq!(detect_image_magic(&qcow).format, "qcow2");

        let mut dmg = vec![0u8; 512];
        dmg.extend_from_slice(b"koly");
        dmg.extend_from_slice(&vec![0u8; 508]);
        let dmg_p = dir.path().join("renamed_dmg.bin");
        fs::write(&dmg_p, dmg).unwrap();
        assert_eq!(detect_image_magic(&dmg_p).format, "dmg");
    }
}
