//! Ultra-Fast (< 2 ms) Shell Prompt State & SketchyBar / Raycast / Starship / tmux Formatter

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
    pub mutation_count: usize,
    pub usb_bottleneck_count: usize,
    pub max_temp_c: Option<i32>,
    pub hardware_class: String,
}

pub fn prompt_state_path() -> PathBuf {
    runtime_dir().join("prompt.state")
}

pub fn compute_prompt_state(
    profile: &str,
    parts: &[PartitionInfo],
    images: &[MountedImage],
    mutation_count: usize,
    hardware_class: &str,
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
    let cow_overlay_count = images.iter().filter(|i| i.overlay || i.ram_overlay).count();
    let usb_bottleneck_count = parts.iter().filter(|p| p.usb_bottleneck).count();
    let max_temp_c = parts.iter().filter_map(|p| p.smart_temp_c).max();

    PromptState {
        profile: profile.to_string(),
        mounted_count,
        write_blocked_count,
        cow_overlay_count,
        mutation_count,
        usb_bottleneck_count,
        max_temp_c,
        hardware_class: hardware_class.to_string(),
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

pub fn refresh_prompt_state() {
    let cfg = crate::config::load_config();
    let caps = crate::platform_probe::get_platform_capabilities(false);
    let parts = crate::darwin_disk::list_partitions(false);
    let images = crate::images::list_mounted_images();
    let mutations = crate::forensics::list_mutation_events(50);
    let st = compute_prompt_state(
        &cfg.global_settings.mount_profile,
        &parts,
        &images,
        mutations.len(),
        &caps.hardware_class,
    );
    write_prompt_state(&st);
}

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
    if state.usb_bottleneck_count > 0 {
        parts.push(format!("USB2:{}", state.usb_bottleneck_count));
    }
    if parts.is_empty() {
        return String::new();
    }
    if fmt == "tmux" {
        format!("#[fg=cyan][UM:{}]#[default]", parts.join(" "))
    } else {
        format!("[UM:{}]", parts.join(" "))
    }
}

/// Format SketchyBar / Raycast JSON payload (`unimount status --sketchybar`).
pub fn format_sketchybar_json(state: &PromptState) -> Value {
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

    let (icon, color) = if state.profile == "forensic" || state.write_blocked_count > 0 {
        ("􀎡", "0xfff59e0b")
    } else if state.usb_bottleneck_count > 0 {
        ("􀇿", "0xffef4444")
    } else if state.mounted_count > 0 {
        ("􀥾", "0xff10b981")
    } else {
        ("􀨪", "0xff94a3b8")
    };

    json!({
        "label": segs.join(" | "),
        "icon": icon,
        "icon_color": color,
        "profile": state.profile,
        "mounted_count": state.mounted_count,
        "write_blocked_count": state.write_blocked_count,
        "cow_overlay_count": state.cow_overlay_count,
        "usb_bottleneck_count": state.usb_bottleneck_count,
        "max_temp_c": state.max_temp_c,
        "hardware_class": state.hardware_class
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prompt_and_sketchybar_json() {
        let st = PromptState {
            profile: "forensic".to_string(),
            mounted_count: 3,
            write_blocked_count: 2,
            cow_overlay_count: 1,
            mutation_count: 0,
            usb_bottleneck_count: 0,
            max_temp_c: Some(42),
            hardware_class: "apple_silicon".to_string(),
        };
        let p = format_prompt_segment(&st, "starship");
        assert!(p.contains("FORENSIC"));
        assert!(p.contains("WB:2"));
        assert!(p.contains("CoW:1"));

        let sb = format_sketchybar_json(&st);
        assert!(sb["label"].as_str().unwrap().contains("42°C"));
        assert_eq!(sb["mounted_count"], 3);
    }
}
