//! Runtime Hardware, Chip, OS Tier (macOS 11 Big Sur → macOS 27 Golden Gate),
//! OCLP/OpenCore NVRAM & Metal GPU Capability Prober.
//!
//! Guarantees zero crashes across Apple Silicon (M1–M5 / A18 Pro), Mac Intel,
//! OCLP-patched legacy Macs, and AMD Hackintosh (where `kern.hv_support == 0`).

use crate::models::PlatformCapabilities;
use once_cell::sync::Lazy;
use std::path::Path;
use std::process::Command;
use std::sync::RwLock;

static CAP_CACHE: Lazy<RwLock<Option<PlatformCapabilities>>> = Lazy::new(|| RwLock::new(None));

pub fn get_platform_capabilities(force_refresh: bool) -> PlatformCapabilities {
    if !force_refresh {
        if let Ok(guard) = CAP_CACHE.read() {
            if let Some(ref cached) = *guard {
                return cached.clone();
            }
        }
    }
    let caps = probe_platform_capabilities();
    if let Ok(mut guard) = CAP_CACHE.write() {
        *guard = Some(caps.clone());
    }
    caps
}

fn sysctl_str(key: &str) -> String {
    Command::new("/usr/sbin/sysctl")
        .args(["-n", key])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn sysctl_u32(key: &str) -> u32 {
    sysctl_str(key).parse::<u32>().unwrap_or(0)
}

fn parse_os_version(ver: &str) -> (u32, u32) {
    let mut parts = ver.trim().split('.');
    let major = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(11);
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    (major, minor)
}

pub fn codename_for_version(major: u32) -> &'static str {
    match major {
        11 => "Big Sur",
        12 => "Monterey",
        13 => "Ventura",
        14 => "Sonoma",
        15 => "Sequoia",
        26 => "Tahoe",
        27 => "Golden Gate",
        v if v > 27 => "macOS Next",
        _ => "macOS Legacy",
    }
}

fn check_nvram_var(guid_var: &str) -> Option<String> {
    let out = Command::new("/usr/sbin/nvram")
        .arg(guid_var)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn detect_sip_enabled() -> Option<bool> {
    let out = Command::new("/usr/bin/csrutil").arg("status").output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
    if txt.contains("disabled") {
        Some(false)
    } else if txt.contains("enabled") {
        Some(true)
    } else {
        None
    }
}

fn detect_metal_gpu() -> (String, Option<String>) {
    // Instant (~10ms) IOKit IOAccelerator probe — zero WindowServer/system_profiler XPC hang risk!
    if let Ok(o) = Command::new("/usr/sbin/ioreg")
        .args(["-r", "-c", "IOAccelerator", "-d", "1"])
        .output()
    {
        if o.status.success() {
            let txt = String::from_utf8_lossy(&o.stdout);
            let mut gpu_name: Option<String> = None;
            let mut has_metal = false;
            for line in txt.lines() {
                let t = line.trim();
                if t.contains("\"MetalPluginName\"")
                    || t.contains("\"MetalStatisticsName\"")
                    || t.contains("AGXAccelerator")
                {
                    has_metal = true;
                }
                if let Some(rest) = t.strip_prefix("\"model\" = ") {
                    let cleaned = rest
                        .trim()
                        .trim_matches(|c| c == '<' || c == '>' || c == '"');
                    if !cleaned.is_empty() && gpu_name.is_none() {
                        gpu_name = Some(cleaned.to_string());
                    }
                } else if let Some(rest) = t.strip_prefix("\"MetalPluginName\" = ") {
                    let cleaned = rest.trim().trim_matches('"');
                    if !cleaned.is_empty() && gpu_name.is_none() {
                        gpu_name = Some(cleaned.to_string());
                    }
                }
            }
            if !txt.trim().is_empty() {
                return (
                    if has_metal {
                        "metal".to_string()
                    } else {
                        "legacy".to_string()
                    },
                    gpu_name,
                );
            }
        }
    }
    if cfg!(target_arch = "aarch64") {
        ("metal".to_string(), Some("Apple Silicon GPU".to_string()))
    } else {
        ("metal".to_string(), None)
    }
}

pub fn probe_platform_capabilities() -> PlatformCapabilities {
    let os_version = sysctl_str("kern.osproductversion");
    let os_version = if os_version.is_empty() {
        Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "11.0".to_string())
    } else {
        os_version
    };
    let (os_major, os_minor) = parse_os_version(&os_version);
    let os_codename = codename_for_version(os_major).to_string();

    let arch = std::env::consts::ARCH.to_string(); // "aarch64" or "x86_64"
    let is_apple_silicon = arch == "aarch64" || sysctl_u32("hw.optional.arm64") == 1;
    let cpu_brand = sysctl_str("machdep.cpu.brand_string");
    let cpu_vendor = if is_apple_silicon {
        "Apple".to_string()
    } else {
        sysctl_str("machdep.cpu.vendor")
    };

    let hv_support = sysctl_u32("kern.hv_support") == 1;

    // OpenCore & OCLP NVRAM detection
    let opencore_nvram = check_nvram_var("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:opencore-version")
        .or_else(|| check_nvram_var("4D1FDA02-38C7-4A6A-9CC6-4BCCA8B38C14:opencore-version"));
    let oclp_nvram = check_nvram_var("4D1FDA02-38C7-4A6A-9CC6-4BCCA8B38C14:OCLP-Version");
    let oclp_version = oclp_nvram.as_ref().map(|v| {
        v.split_whitespace()
            .last()
            .unwrap_or(v.as_str())
            .trim()
            .to_string()
    });
    let is_oclp = oclp_nvram.is_some();
    let is_opencore = opencore_nvram.is_some() || is_oclp;

    // Identify AMD Hackintosh strictly by AMD CPU vendor/brand (NOT `!hv_support && is_opencore`,
    // which would misclassify pre-EPT 2008-2010 Intel Macs running OpenCore Legacy Patcher!)
    let is_amd_hackintosh = !is_apple_silicon
        && (cpu_vendor.eq_ignore_ascii_case("AuthenticAMD")
            || cpu_brand.to_lowercase().contains("amd")
            || cpu_brand.to_lowercase().contains("ryzen")
            || cpu_brand.to_lowercase().contains("threadripper"));

    let hardware_class = if is_apple_silicon {
        "apple_silicon"
    } else if is_amd_hackintosh {
        "amd_hackintosh"
    } else {
        "intel_mac"
    }
    .to_string();

    // OS version capability gates (runtime, never hard-linked)
    let fskit_supported =
        (os_major > 15 || (os_major == 15 && os_minor >= 4)) && Path::new("/System/Library/Frameworks/FSKit.framework").exists();
    let sm_app_service_supported = os_major >= 13;
    let virtualization_framework_supported =
        os_major >= 13 && hv_support && !is_amd_hackintosh && Path::new("/System/Library/Frameworks/Virtualization.framework").exists();
    let liquid_glass_ui = os_major >= 26;
    let touch_friendly_ui = os_major >= 27;
    let afp_deprecated = os_major >= 26;

    let recommended_fuse_backend = if fskit_supported {
        "fskit".to_string()
    } else if is_apple_silicon {
        "fuse-t".to_string()
    } else {
        "macfuse_or_fuset".to_string()
    };

    let recommended_vm_backend = if virtualization_framework_supported {
        "virtualization_framework_virtiofs".to_string()
    } else if hv_support && !is_amd_hackintosh {
        "qemu_hvf".to_string()
    } else {
        "qemu_tcg_or_userspace_fuse".to_string()
    };

    let (mut gpu_tier, metal_device_name) = detect_metal_gpu();
    if is_oclp && gpu_tier != "metal" {
        gpu_tier = "legacy".to_string();
    }
    // Guard known legacy non-Metal GPUs patched by OCLP (Note: Intel HD Graphics 4000 IS Metal-capable)
    if let Some(ref g) = metal_device_name {
        let gl = g.to_lowercase();
        if gl.contains("hd graphics 3000")
            || gl.contains("geforce 9400")
            || gl.contains("geforce 320m")
            || gl.contains("radeon hd 5")
            || gl.contains("radeon hd 6")
        {
            gpu_tier = "legacy".to_string();
        }
    }

    let opt_hb = Path::new("/opt/homebrew").is_dir();
    let usr_hb = Path::new("/usr/local/Homebrew").is_dir() || Path::new("/usr/local/Cellar").is_dir();
    let dual_homebrew_detected = opt_hb && usr_hb;
    let preferred_homebrew_prefix = if is_apple_silicon {
        "/opt/homebrew".to_string()
    } else {
        "/usr/local".to_string()
    };

    let fda_settings_url = if os_major >= 13 {
        "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles"
            .to_string()
    } else {
        "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles".to_string()
    };

    PlatformCapabilities {
        os_name: "macOS".to_string(),
        os_version,
        os_major,
        os_minor,
        os_codename,
        arch,
        cpu_brand,
        cpu_vendor,
        hardware_class,
        is_apple_silicon,
        is_amd_hackintosh,
        is_opencore,
        is_oclp,
        oclp_version,
        hv_support,
        recommended_fuse_backend,
        recommended_vm_backend,
        fskit_supported,
        sm_app_service_supported,
        virtualization_framework_supported,
        liquid_glass_ui,
        touch_friendly_ui,
        afp_deprecated,
        gpu_tier,
        metal_device_name,
        sip_enabled: detect_sip_enabled(),
        preferred_homebrew_prefix,
        dual_homebrew_detected,
        fda_settings_url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_os_version_parsing_and_codenames() {
        assert_eq!(parse_os_version("11.7.10"), (11, 7));
        assert_eq!(parse_os_version("12.7.6"), (12, 7));
        assert_eq!(parse_os_version("15.4.1"), (15, 4));
        assert_eq!(parse_os_version("26.0"), (26, 0));
        assert_eq!(parse_os_version("27.1"), (27, 1));

        assert_eq!(codename_for_version(11), "Big Sur");
        assert_eq!(codename_for_version(12), "Monterey");
        assert_eq!(codename_for_version(15), "Sequoia");
        assert_eq!(codename_for_version(26), "Tahoe");
        assert_eq!(codename_for_version(27), "Golden Gate");
    }

    #[test]
    fn test_live_platform_probe_succeeds() {
        let caps = probe_platform_capabilities();
        assert_eq!(caps.os_name, "macOS");
        assert!(caps.os_major >= 11);
        assert!(matches!(
            caps.hardware_class.as_str(),
            "apple_silicon" | "intel_mac" | "amd_hackintosh"
        ));
        assert!(matches!(caps.gpu_tier.as_str(), "metal" | "legacy"));
        assert!(!caps.fda_settings_url.is_empty());
    }
}

