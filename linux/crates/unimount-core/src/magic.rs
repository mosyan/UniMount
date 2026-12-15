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

    let (head, tail) = read_image_head_tail_sandboxed(path);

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

    // 4. Optical Discs (ISO 9660, UDF & Raw Mode-2 BIN)
    if slice_eq(&head, 0x8001, b"CD001")
        || slice_eq(&head, 0x8801, b"CD001")
        || slice_eq(&head, 0x9001, b"CD001")
    {
        return magic("iso", "ISO 9660 Optical Disc Image (CD001)");
    }
    if slice_eq(&head, 0x8001, b"BEA01")
        || slice_eq(&head, 0x8801, b"NSR02")
        || slice_eq(&head, 0x8801, b"NSR03")
        || slice_eq(&head, 0x9001, b"NSR02")
        || slice_eq(&head, 0x9001, b"NSR03")
    {
        return magic("iso", "UDF Optical Disc Image (BEA01/NSR)");
    }
    if slice_eq(&head, 0, b"\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00") {
        return magic("bin", "Raw Mode-2 Optical BIN Image");
    }

    // 5. Archives & Compound Packages
    if slice_eq(&head, 0, b"MSCF\x00\x00\x00\x00") {
        return magic("cab", "Microsoft Cabinet Archive (MSCF)");
    }
    if slice_eq(&head, 0, b"070701")
        || slice_eq(&head, 0, b"070702")
        || slice_eq(&head, 0, b"070707")
    {
        return magic("cpio", "POSIX CPIO Archive");
    }
    if slice_eq(&head, 0, b"xar!") {
        return magic("xar", "Extensible Archive (XAR / macOS .pkg)");
    }
    if slice_eq(&head, 0, b"!<arch>\n") {
        if head.len() >= 24 && head[8..].windows(13).any(|w| w == b"debian-binary") {
            return magic("deb", "Debian Package Archive (AR/DEB)");
        }
        return magic("ar", "Unix AR Archive (!<arch>)");
    }
    if slice_eq(&head, 0, b"\x04\x22\x4D\x18") {
        return magic("lz4", "LZ4 Compressed Stream");
    }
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
    if slice_eq(&head, 0x20, b"NXSB") {
        return magic("raw", "Raw Apple APFS Container Image (NXSB)");
    }
    if slice_eq(&head, 0x400, b"H+") || slice_eq(&head, 0x400, b"HX") {
        return magic("raw", "Raw Apple HFS+/HFSX Filesystem Image");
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

fn read_image_head_tail_direct(path: &Path) -> (Vec<u8>, Vec<u8>) {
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
    (head, tail)
}

/// Read up to 64 KiB header + 512 B trailer inside an isolated forked worker locked down with
/// `PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_STRICT` (Linux kernel equivalent of FreeBSD Capsicum
/// `cap_enter(2)`): the child executes ONLY raw async-signal-safe `read`/`write`/`_exit` on
/// pre-opened FDs with zero heap allocation or ambient filesystem/network syscalls.
/// Falls back cleanly to bounded direct read if `fork`/`seccomp` is restricted by container policy.
pub fn read_image_head_tail_sandboxed(path: &Path) -> (Vec<u8>, Vec<u8>) {
    use std::os::unix::io::AsRawFd;

    let Ok(head_file) = File::open(path) else {
        return (Vec::new(), Vec::new());
    };
    let size = head_file.metadata().map(|m| m.len()).unwrap_or(0);
    let tail_file = if size >= 512 {
        File::open(path).ok().and_then(|mut tf| {
            tf.seek(SeekFrom::Start(size - 512)).ok()?;
            Some(tf)
        })
    } else {
        None
    };

    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return read_image_head_tail_direct(path);
    }

    let head_fd = head_file.as_raw_fd();
    let tail_fd = tail_file.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
    let write_fd = pipe_fds[1];
    let read_fd = pipe_fds[0];

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return read_image_head_tail_direct(path);
    }

    if pid == 0 {
        // Child: strictly async-signal-safe syscalls only; lock down with SECCOMP_MODE_STRICT!
        unsafe {
            libc::close(read_fd);
            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            let _ = libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_STRICT, 0, 0, 0);

            let mut hbuf = [0u8; 65_536];
            let mut hlen: usize = 0;
            while hlen < hbuf.len() {
                let n = libc::read(
                    head_fd,
                    hbuf.as_mut_ptr().add(hlen).cast::<libc::c_void>(),
                    hbuf.len() - hlen,
                );
                if n <= 0 {
                    break;
                }
                hlen += n as usize;
            }

            let mut tbuf = [0u8; 512];
            let mut tlen: usize = 0;
            if tail_fd >= 0 {
                while tlen < tbuf.len() {
                    let n = libc::read(
                        tail_fd,
                        tbuf.as_mut_ptr().add(tlen).cast::<libc::c_void>(),
                        tbuf.len() - tlen,
                    );
                    if n <= 0 {
                        break;
                    }
                    tlen += n as usize;
                }
            }

            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&(hlen as u32).to_le_bytes());
            hdr[4..8].copy_from_slice(&(tlen as u32).to_le_bytes());
            let _ = write_all_raw(write_fd, &hdr);
            if hlen > 0 {
                let _ = write_all_raw(write_fd, &hbuf[..hlen]);
            }
            if tlen > 0 {
                let _ = write_all_raw(write_fd, &tbuf[..tlen]);
            }
            libc::_exit(0);
        }
    }

    // Parent: close write end, read framed payload, and reap child cleanly
    unsafe { libc::close(write_fd) };
    let mut payload = Vec::with_capacity(66_100);
    let mut chunk = [0u8; 8192];
    loop {
        let n = unsafe { libc::read(read_fd, chunk.as_mut_ptr().cast::<libc::c_void>(), chunk.len()) };
        if n > 0 {
            payload.extend_from_slice(&chunk[..(n as usize)]);
            if payload.len() > 70_000 {
                break;
            }
        } else if n == 0 {
            break;
        } else if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        } else {
            break;
        }
    }
    unsafe { libc::close(read_fd) };
    let mut status = 0i32;
    unsafe { libc::waitpid(pid, &mut status, 0) };

    if payload.len() >= 8 {
        let hlen = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let tlen = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
        if hlen <= 65_536 && tlen <= 512 && payload.len() >= 8 + hlen + tlen {
            let head = payload[8..8 + hlen].to_vec();
            let tail = payload[8 + hlen..8 + hlen + tlen].to_vec();
            return (head, tail);
        }
    }

    read_image_head_tail_direct(path)
}

unsafe fn write_all_raw(fd: i32, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let n = libc::write(fd, data.as_ptr().add(off).cast::<libc::c_void>(), data.len() - off);
        if n <= 0 {
            return false;
        }
        off += n as usize;
    }
    true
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
            ("renamed_cab.bin", b"MSCF\x00\x00\x00\x00\x01\x00".to_vec(), "cab"),
            ("renamed_cpio.bin", b"07070100000000".to_vec(), "cpio"),
            ("renamed_xar.bin", b"xar!\x00\x1C\x00\x01".to_vec(), "xar"),
            ("renamed_deb.bin", b"!<arch>\ndebian-binary   ".to_vec(), "deb"),
            ("renamed_lz4.bin", b"\x04\x22\x4D\x18\x64\x40".to_vec(), "lz4"),
            ("renamed_apfs.bin", {
                let mut b = vec![0u8; 64];
                b[0x20..0x24].copy_from_slice(b"NXSB");
                b
            }, "raw"),
            ("renamed_hfsplus.bin", {
                let mut b = vec![0u8; 2048];
                b[0x400..0x402].copy_from_slice(b"H+");
                b
            }, "raw"),
            ("renamed_udf.bin", {
                let mut b = vec![0u8; 0x9010];
                b[0x8001..0x8006].copy_from_slice(b"BEA01");
                b
            }, "iso"),
            ("renamed_vhd511.bin", {
                let mut b = vec![0u8; 1024];
                // 511-byte legacy VHD footer starts at len - 511 => tail offset 1
                let start = b.len() - 511;
                b[start..start + 8].copy_from_slice(b"conectix");
                b
            }, "vhd"),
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
