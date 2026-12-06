//! Shell Completion Scripts (Bash, Zsh, Fish, PowerShell) for `unimount` Linux CLI

pub fn get_completion_script(shell: &str) -> Option<&'static str> {
    match shell.trim().to_lowercase().as_str() {
        "bash" => Some(BASH_COMPLETION),
        "zsh" => Some(ZSH_COMPLETION),
        "fish" => Some(FISH_COMPLETION),
        "powershell" | "pwsh" | "ps1" => Some(PWSH_COMPLETION),
        _ => None,
    }
}

const BASH_COMPLETION: &str = r#"_unimount_completions() {
  local cur prev cmds
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="ls list status tui prompt notify-watch info mount unmount eject mount-all unmount-all open write-blocker doctor health repair locks kill-eject unlock gaming flatpak-bridge trim fstrim rescue lvm btrfs fstab zfs oci hash raid clone alerts remote virtiofs image bench benchmark profile debug-bundle rule guard logs engines web setup completions about version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds} --json --quiet --no-color" -- "${cur}") )
    return 0
  fi
  case "${prev}" in
    image) COMPREPLY=( $(compgen -W "mount unmount detach inspect convert ls list engines" -- "${cur}") ) ;;
    rule) COMPREPLY=( $(compgen -W "ls list set" -- "${cur}") ) ;;
    lvm) COMPREPLY=( $(compgen -W "ls list activate" -- "${cur}") ) ;;
    btrfs) COMPREPLY=( $(compgen -W "ls list mount clone" -- "${cur}") ) ;;
    fstab) COMPREPLY=( $(compgen -W "sync rollback" -- "${cur}") ) ;;
    zfs) COMPREPLY=( $(compgen -W "ls list unlock mount" -- "${cur}") ) ;;
    oci) COMPREPLY=( $(compgen -W "ls list mount" -- "${cur}") ) ;;
    raid) COMPREPLY=( $(compgen -W "ls list assemble-ro stop" -- "${cur}") ) ;;
    remote) COMPREPLY=( $(compgen -W "ls list sshfs nbd iscsi rbd unmount detach" -- "${cur}") ) ;;
    virtiofs) COMPREPLY=( $(compgen -W "ls list start stop" -- "${cur}") ) ;;
    gaming) COMPREPLY=( $(compgen -W "setup-steam" -- "${cur}") ) ;;
    profile) COMPREPLY=( $(compgen -W "normal forensic minimalist" -- "${cur}") ) ;;
    completions) COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") ) ;;
    *) COMPREPLY=( $(compgen -f -- "${cur}") ) ;;
  esac
}
complete -F _unimount_completions unimount
"#;

const ZSH_COMPLETION: &str = r#"#compdef unimount
_unimount() {
  local -a commands
  commands=(
    'ls:List discovered partitions'
    'status:Show full daemon, engine, and partition status (--waybar for Waybar JSON)'
    'tui:Launch built-in interactive ratatui Terminal UI (SSH-ready)'
    'prompt:Ultra-fast (<2ms) shell prompt segment for Starship/Powerlevel10k/tmux'
    'notify-watch:Monitor hotplug disks and show interactive desktop notifications'
    'info:Show detailed metadata for a partition'
    'mount:Mount a partition (--rw or --ro)'
    'unmount:Safely unmount a partition (--force)'
    'eject:Alias for unmount'
    'mount-all:Mount all enabled auto-mount partitions'
    'unmount-all:Safely unmount all managed partitions and images'
    'open:Open mounted partition in file manager'
    'write-blocker:Toggle 0-bit kernel BLKROSET write-blocker'
    'doctor:Run global environment doctor or partition health check'
    'health:Inspect partition dirty/hibernation state'
    'repair:Run safe filesystem repair (e2fsck/ntfsfix)'
    'locks:List processes holding open files on a partition'
    'kill-eject:Safely terminate non-system locking processes and eject'
    'unlock:Unlock LUKS2, BitLocker, VeraCrypt, or FileVault volume'
    'rescue:1-Click OS Rescue & Chroot mount with automatic cleanup'
    'lvm:List or activate LVM2 Volume Groups'
    'btrfs:List, mount, or clone Btrfs subvolumes & Snapper/Timeshift snapshots'
    'fstab:Sync Per-UUID rules safely into /etc/fstab with findmnt --verify'
    'gaming:1-Click Steam/Proton NTFS Game Library Guard'
    'flatpak-bridge:Bridge Flatpak sandbox permission to mounted drive'
    'trim:Safe SSD fstrim optimizer'
    'zfs:OpenZFS Native Encryption & Boot Environment Inspector'
    'oci:Docker/Podman/OCI Container Layer Inspector'
    'hash:Live Chain-of-Custody dual hasher (SHA-256 + BLAKE3)'
    'raid:mdadm Software RAID Forensic R/O Reassembler'
    'clone:GNU ddrescue bad-sector cloning & live RO mount'
    'alerts:Show live kernel /dev/kmsg storage panic alerts'
    'remote:SSHFS, NBD, iSCSI & Ceph RBD remote storage'
    'virtiofs:1-Click QEMU/KVM virtiofsd socket bridge'
    'image:Mount, CoW/RAM overlay, inspect, convert, or unmount disk images'
    'bench:Run 64MB RW or 16MB zero-write raw RO I/O benchmark'
    'profile:Switch Mount Profile (normal | forensic | minimalist)'
    'debug-bundle:Export diagnostic .zip bundle'
    'rule:List or configure per-UUID partition rules'
    'guard:Configure global Safety Guard toggles'
    'logs:View or follow daemon audit logs'
    'engines:Show detected kernel, FUSE3, and filesystem engines'
    'web:Open Embedded Modern Web Control Center (Zero-WebKit2GTK UI)'
    'setup:Install filesystem dependencies and enable unimountd service'
    'completions:Print shell completion script (bash|zsh|fish|powershell)'
    'about:Show UniMount information'
    'version:Show version'
  )
  _describe -t commands 'unimount commands' commands
}
_unimount "$@"
"#;

const FISH_COMPLETION: &str = r#"complete -c unimount -f
for cmd in ls list status tui prompt notify-watch info mount unmount eject mount-all unmount-all open write-blocker doctor health repair locks kill-eject unlock gaming flatpak-bridge trim fstrim rescue lvm btrfs fstab zfs oci hash raid clone alerts remote virtiofs image bench benchmark profile debug-bundle rule guard logs engines web setup completions about version help
  complete -c unimount -n "__fish_use_subcommand" -a "$cmd"
end
complete -c unimount -n "__fish_seen_subcommand_from image" -a "mount unmount detach inspect convert ls list engines"
complete -c unimount -n "__fish_seen_subcommand_from rule" -a "ls list set"
complete -c unimount -n "__fish_seen_subcommand_from lvm" -a "ls list activate"
complete -c unimount -n "__fish_seen_subcommand_from btrfs" -a "ls list mount clone"
complete -c unimount -n "__fish_seen_subcommand_from fstab" -a "sync rollback"
complete -c unimount -n "__fish_seen_subcommand_from zfs" -a "ls list unlock mount"
complete -c unimount -n "__fish_seen_subcommand_from oci" -a "ls list mount"
complete -c unimount -n "__fish_seen_subcommand_from raid" -a "ls list assemble-ro stop"
complete -c unimount -n "__fish_seen_subcommand_from remote" -a "ls list sshfs nbd iscsi rbd unmount detach"
complete -c unimount -n "__fish_seen_subcommand_from virtiofs" -a "ls list start stop"
complete -c unimount -n "__fish_seen_subcommand_from gaming" -a "setup-steam"
complete -c unimount -n "__fish_seen_subcommand_from profile" -a "normal forensic minimalist"
complete -c unimount -n "__fish_seen_subcommand_from completions" -a "bash zsh fish powershell"
"#;

const PWSH_COMPLETION: &str = r#"Register-ArgumentCompleter -Native -CommandName unimount -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $cmds = @('ls','list','status','tui','prompt','notify-watch','info','mount','unmount','eject','mount-all','unmount-all','open','write-blocker','doctor','health','repair','locks','kill-eject','unlock','gaming','flatpak-bridge','trim','rescue','lvm','btrfs','fstab','zfs','oci','hash','raid','clone','alerts','remote','virtiofs','image','bench','benchmark','profile','debug-bundle','rule','guard','logs','engines','web','setup','completions','about','version','help')
    $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#;
