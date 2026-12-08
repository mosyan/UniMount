//! Dynamic Shell Completions (`zsh`, `bash`, `fish`) for UniMount macOS Rust CLI

pub fn print_completions(shell: &str) -> Result<String, String> {
    match shell.trim().to_lowercase().as_str() {
        "zsh" => Ok(ZSH_COMPLETION.to_string()),
        "bash" => Ok(BASH_COMPLETION.to_string()),
        "fish" => Ok(FISH_COMPLETION.to_string()),
        other => Err(format!(
            "Unsupported shell '{}'. Supported: zsh | bash | fish",
            other
        )),
    }
}

const ZSH_COMPLETION: &str = r#"#compdef unimount
_unimount() {
  local -a commands
  commands=(
    'ls:List detected partitions & filesystems'
    'list:List detected partitions & filesystems'
    'status:Show full UniMount status snapshot (--sketchybar for SketchyBar JSON)'
    'info:Show detailed metadata for a partition'
    'mount:Mount a partition (--rw or --ro)'
    'unmount:Safely unmount a partition (--force)'
    'eject:Safely unmount a partition (--force)'
    'mount-all:Mount all enabled partitions'
    'unmount-all:Safely unmount all managed partitions'
    'open:Reveal mounted partition in Finder'
    'write-blocker:Manage 0-bit Forensic Write-Blocker (on|off|status)'
    'doctor:Run 12-point macOS System Doctor or partition health check'
    'health:Check partition filesystem health'
    'repair:Repair dirty NTFS/EXT4 partition (blocked under write-blocker)'
    'locks:Instant (<5ms) native Darwin libproc lock detector'
    'kill-eject:Safely terminate locking non-system processes and eject'
    'unlock:Unlock BitLocker, LUKS2, VeraCrypt, or ZFS volume (supports Keychain/TouchID)'
    'image:Mount, CoW/RAM overlay, inspect, or convert 30+ disk images & archives'
    'bench:Run 64MB F_NOCACHE sequential benchmark'
    'profile:View or switch mount profile (normal|forensic|minimalist)'
    'hash:Pure-Rust Chain-of-Custody SHA-256 + BLAKE3 F_NOCACHE hasher'
    'snapshot:List or read-only mount APFS Local Snapshots'
    'sparsebundle:Time Machine .sparsebundle band doctor & lock cleaner'
    'usb-reset:Software USB/Thunderbolt port reset for hung enclosures'
    'boot:Intel bless --nextonly boot switcher & Apple Silicon APFS SSV inspector'
    'ddrescue:Bad-sector resilient disk cloning via GNU ddrescue'
    'mutations:Show FSEvents foreign-OS R/W mutation audit trail'
    'capabilities:Show macOS 11-27 hardware/chip/OCLP/AMD capability probe'
    'web:Launch Embedded Modern Web Control Center (single-use 30s ticket)'
    'tui:Launch interactive Terminal UI (ratatui)'
    'prompt:Ultra-fast (<2ms) shell prompt segment for Starship/p10k/tmux'
    'debug-bundle:Export diagnostic debug bundle (.zip) to Desktop'
    'rule:Manage per-UUID partition auto-mount and naming rules'
    'guard:Configure global multi-boot safety guard toggles'
    'logs:Tail UniMount audit logs'
    'engines:Show detected FSKit/FUSE-T/macFUSE/ZFS/VM engines'
    'setup:Run elevated macOS system/driver setup'
    'completions:Generate shell completions (zsh|bash|fish)'
    'about:Show UniMount macOS Rust edition info'
    'version:Show version'
  )
  _describe 'command' commands
}
_unimount "$@"
"#;

const BASH_COMPLETION: &str = r#"_unimount_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmds="ls list status info mount unmount eject mount-all unmount-all open write-blocker doctor health repair locks kill-eject unlock image bench profile hash snapshot sparsebundle usb-reset boot ddrescue mutations capabilities web tui prompt debug-bundle rule guard logs engines setup completions about version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
  fi
}
complete -F _unimount_completions unimount
"#;

const FISH_COMPLETION: &str = r#"complete -c unimount -f
for cmd in ls list status info mount unmount eject mount-all unmount-all open write-blocker doctor health repair locks kill-eject unlock image bench profile hash snapshot sparsebundle usb-reset boot ddrescue mutations capabilities web tui prompt debug-bundle rule guard logs engines setup completions about version help
  complete -c unimount -n "__fish_use_subcommand" -a "$cmd"
end
"#;

