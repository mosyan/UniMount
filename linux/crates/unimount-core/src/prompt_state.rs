//! Ultra-Fast (< 2 ms) Shell Prompt State & Waybar / Hyprland JSON Formatter
//!
//! `unimountd` atomically updates `/run/unimount/prompt.state` (~100 bytes in tmpfs RAM)
//! whenever status is queried or a mount/write-blocker/CoW change happens, allowing
//! `unimount prompt` (Starship / Powerlevel10k / tmux) and `unimount status --waybar`
//! to execute in under 2 milliseconds with zero subprocess overhead.

use crate::config::atomic_write_mode;
use crate::logging::runtime_dir;
use crate::models::{MountedImage, PartitionInfo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PromptState {
    pub profile: String,
    pub mounted_count: usize,
    pub write_blocked_count: usize,
    pub cow_overlay_count: usize,
    pub alert_count: usize,
    pub usb_bottleneck_count: usize,
    pub max_temp_c: Option<i32>,
}

pub fn prompt_state_path() -> PathBuf {
    runtime_dir().join("prompt.state")
}

pub fn compute_prompt_state(
    profile: &str,
    parts: &[PartitionInfo],
    images: &[MountedImage],
    alert_count: usize,
) -> PromptState {
    let mounted_count = parts
        .iter()
        .filter(|p| p.mounted && !p.is_host_os_drive)
        .count()
        + images.len();
    let write_blocked_count = parts
        .iter()
        .filter(|p| !p.is_host_os_drive && (p.rule.write_blocker || profile == "forensic"))
        .count();
    let cow_overlay_count = images.iter().filter(|i| i.overlay).count();
    let usb_bottleneck_count = parts.iter().filter(|p| p.usb_bottleneck).count();
    let max_temp_c = parts.iter().filter_map(|p| p.smart_temp_c).max();

    PromptState {
        profile: profile.to_string(),
        mounted_count,
        write_blocked_count,
        cow_overlay_count,
        alert_count,
        usb_bottleneck_count,
        max_temp_c,
    }
}

pub fn write_prompt_state(state: &PromptState) {
    if let Ok(json_str) = serde_json::to_string(state) {
        let _ = atomic_write_mode(&prompt_state_path(), &json_str, 0o644);
    }
}

pub fn read_prompt_state() -> Option<PromptState> {
    let raw = fs::read_to_string(prompt_state_path()).ok()?;
    serde_json::from_str::<PromptState>(&raw).ok()
}

/// Recompute and atomically persist `/run/unimount/prompt.state` from live system state.
/// Called by `unimountd` on startup and after mutating actions so `unimount prompt`
/// and `unimount status --waybar` stay accurate in < 2 ms without active UI polling.
pub fn refresh_prompt_state() {
    let cfg = crate::config::load_config();
    let parts = crate::linux_disk::list_partitions(false);
    let images = crate::images::list_mounted_images();
    let alerts = crate::forensics::list_storage_alerts();
    let st = compute_prompt_state(
        &cfg.global_settings.mount_profile,
        &parts,
        &images,
        alerts.len(),
    );
    write_prompt_state(&st);
}

/// Format an ultra-compact prompt indicator for Starship, Powerlevel10k, or tmux.
/// Emits empty string when no Write-Blocker, CoW overlay, Forensic mode, or alert is active.
pub fn format_prompt_segment(state: &PromptState, fmt: &str) -> String {
    if fmt == "json" {
        return serde_json::to_string(state).unwrap_or_else(|_| "{}".to_string());
    }
    let mut parts: Vec<String> = Vec::new();
    if state.profile == "forensic" {
        parts.push("FORENSIC".to_string());
    }
    if state.write_blocked_count > 0 {
        parts.push(format!("WB:{}", state.write_blocked_count));
    }
    if state.cow_overlay_count > 0 {
        parts.push(format!("CoW:{}", state.cow_overlay_count));
    }
    if state.alert_count > 0 {
        parts.push(format!("ALERT:{}", state.alert_count));
    }
    if parts.is_empty() {
        return String::new();
    }
    if fmt == "tmux" {
        format!("#[fg=cyan][UM:{}]#[]", parts.join(" "))
    } else {
        format!("[UM:{}]", parts.join(" "))
    }
}

/// Format standard Waybar / Hyprland / Sway custom module JSON (`return-type: json`).
pub fn format_waybar_json(state: &PromptState) -> Value {
    let mut segs: Vec<String> = vec![format!("M:{}", state.mounted_count)];
    if state.profile == "forensic" || state.write_blocked_count > 0 {
        segs.push(format!("WB:{}", state.write_blocked_count));
    }
    if state.cow_overlay_count > 0 {
        segs.push(format!("CoW:{}", state.cow_overlay_count));
    }
    if let Some(t) = state.max_temp_c {
        segs.push(format!("{}°C", t));
    }
    if state.alert_count > 0 {
        segs.push(format!("!{}", state.alert_count));
    }

    let class = if state.alert_count > 0 {
        "critical"
    } else if state.profile == "forensic" || state.write_blocked_count > 0 {
        "forensic"
    } else if state.mounted_count > 0 {
        "active"
    } else {
        "idle"
    };

    let temp_line = state
        .max_temp_c
        .map(|t| format!("Max Drive Temp: {}°C", t))
        .unwrap_or_else(|| "Max Drive Temp: N/A".to_string());
    let tooltip = format!(
        "UniMount Linux ({})\nActive Mounts: {}\nWrite-Blocker Guarded: {}\nCoW / RAM Overlays: {}\nUSB Bottlenecks: {}\nKernel Alerts: {}\n{}",
        state.profile.to_uppercase(),
        state.mounted_count,
        state.write_blocked_count,
        state.cow_overlay_count,
        state.usb_bottleneck_count,
        state.alert_count,
        temp_line
    );

    json!({
        "text": format!("UniMount {}", segs.join(" | ")),
        "tooltip": tooltip,
        "class": class,
        "percentage": state.max_temp_c.unwrap_or(0).clamp(0, 100)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prompt_and_waybar_formatting() {
        let st = PromptState {
            profile: "forensic".to_string(),
            mounted_count: 2,
            write_blocked_count: 1,
            cow_overlay_count: 1,
            alert_count: 0,
            usb_bottleneck_count: 0,
            max_temp_c: Some(41),
        };
        let p = format_prompt_segment(&st, "starship");
        assert!(p.contains("FORENSIC"));
        assert!(p.contains("WB:1"));
        assert!(p.contains("CoW:1"));

        let wb = format_waybar_json(&st);
        assert_eq!(wb["class"], "forensic");
        assert!(wb["text"].as_str().unwrap().contains("41°C"));
        assert!(wb["tooltip"].as_str().unwrap().contains("Active Mounts: 2"));
    }
}
