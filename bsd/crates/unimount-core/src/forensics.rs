//! Pure-Rust Dual Chain-of-Custody Hasher (SHA-256 + BLAKE3) for BSD Forensics

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn hash_device_or_file(path: &str, max_bytes: Option<u64>) -> Value {
    let p = Path::new(path.trim());
    let Ok(mut f) = File::open(p) else {
        return json!({ "success": false, "message": format!("Cannot open '{}' for forensic hashing.", path) });
    };

    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total: u64 = 0;

    loop {
        let to_read = match max_bytes {
            Some(limit) => {
                let rem = limit.saturating_sub(total);
                if rem == 0 {
                    break;
                }
                (buf.len() as u64).min(rem) as usize
            }
            None => buf.len(),
        };
        match f.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                sha.update(&buf[..n]);
                b3.update(&buf[..n]);
                total += n as u64;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return json!({ "success": false, "message": format!("I/O error during hashing: {}", e) });
            }
        }
    }

    let sha_hex: String = sha.finalize().iter().map(|b| format!("{:02x}", b)).collect();
    let b3_hex = b3.finalize().to_hex().to_string();

    json!({
        "success": true,
        "path": path,
        "bytes_hashed": total,
        "sha256": sha_hex,
        "blake3": b3_hex
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_dual_hash_sha256_and_blake3() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(b"UniMount BSD Forensic Hash Test").unwrap();
        let res = hash_device_or_file(&tmp.path().to_string_lossy(), None);
        assert_eq!(res["success"], true);
        assert_eq!(res["bytes_hashed"], 31);
        assert_eq!(res["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(res["blake3"].as_str().unwrap().len(), 64);
    }
}
