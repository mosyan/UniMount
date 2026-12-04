//! Shell Completions Generator (PowerShell, Bash, Zsh, Fish)

pub const POWERSHELL_COMPLETION: &str = r#"# UniMount Official PowerShell Completion
# Add to $PROFILE:  unimount completions powershell | Out-String | Invoke-Expression

Register-ArgumentCompleter -Native -CommandName unimount -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commands = @(
        'ls', 'list', 'status', 'info', 'mount', 'unmount', 'eject',
        'mount-all', 'unmount-all', 'open', 'write-blocker', 'doctor',
        'health', 'repair', 'locks', 'kill-eject', 'unlock', 'image',
        'bench', 'benchmark', 'profile', 'debug-bundle', 'rule', 'guard',
        'logs', 'engines', 'setup', 'completions', 'about', 'version', 'help'
    )

    $tokens = $commandAst.CommandElements | ForEach-Object { $_.Extent.Text }
    if ($tokens.Count -le 2) {
        $commands | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
        return
    }

    $sub = $tokens[1]
    $candidates = switch ($sub) {
        'image' { @('mount', 'unmount', 'inspect', 'convert', 'ls', 'engines') }
        'profile' { @('normal', 'forensic', 'minimalist') }
        'rule' { @('ls', 'set') }
        'completions' { @('powershell', 'bash', 'zsh', 'fish') }
        'write-blocker' { @('on', 'off', 'status') }
        default { @('--json', '--quiet', '--no-color', '--rw', '--ro', '--force') }
    }

    $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#;

pub const BASH_COMPLETION: &str = r#"_unimount_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmd="${COMP_WORDS[1]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "ls list status info mount unmount eject mount-all unmount-all open write-blocker doctor health repair locks kill-eject unlock image bench profile debug-bundle rule guard logs engines setup completions about version help" -- "$cur") )
    return
  fi
  case "$cmd" in
    image) COMPREPLY=( $(compgen -W "mount unmount inspect convert ls engines" -- "$cur") ) ;;
    profile) COMPREPLY=( $(compgen -W "normal forensic minimalist" -- "$cur") ) ;;
    rule) COMPREPLY=( $(compgen -W "ls set" -- "$cur") ) ;;
    completions) COMPREPLY=( $(compgen -W "powershell bash zsh fish" -- "$cur") ) ;;
  esac
}
complete -F _unimount_completions unimount
"#;

pub const ZSH_COMPLETION: &str = r#"#compdef unimount
_unimount() {
  local -a commands
  commands=(
    'ls:List partitions and mount status'
    'status:Show daemon, engines, and partitions summary'
    'info:Show full metadata and GPT UUID'
    'mount:Mount partition'
    'unmount:Safe unmount partition'
    'mount-all:Mount all enabled partitions'
    'unmount-all:Safe unmount all partitions'
    'open:Open mounted volume in File Explorer'
    'write-blocker:Toggle 0-bit Strict Read-Only Write-Blocker'
    'doctor:System diagnostics or partition health check'
    'repair:Safe Check and Repair'
    'locks:Show processes locking a volume'
    'kill-eject:Kill locking processes and safe eject'
    'unlock:Unlock BitLocker, LUKS2, or VeraCrypt'
    'image:Mount, unmount, inspect, or convert images/archives'
    'bench:Run Quick I/O Speed Benchmark'
    'profile:View or switch Mount Profile'
    'debug-bundle:Export diagnostic .zip bundle'
    'rule:Manage Per-UUID rules'
    'guard:View or set global safety guard toggles'
    'logs:View or stream daemon audit logs'
    'engines:Show filesystem and crypto engine status'
    'setup:Install drivers and enable Windows Service'
    'completions:Print shell completion script'
    'about:Show app info'
    'version:Show version'
  )
  _describe 'command' commands
}
_unimount "$@"
"#;

pub const FISH_COMPLETION: &str = r#"complete -c unimount -f
for cmd in ls list status info mount unmount eject mount-all unmount-all open write-blocker doctor health repair locks kill-eject unlock image bench profile debug-bundle rule guard logs engines setup completions about version help
    complete -c unimount -n "__fish_use_subcommand" -a "$cmd"
end
complete -c unimount -n "__fish_seen_subcommand_from image" -a "mount unmount inspect convert ls engines"
complete -c unimount -n "__fish_seen_subcommand_from profile" -a "normal forensic minimalist"
complete -c unimount -n "__fish_seen_subcommand_from rule" -a "ls set"
complete -c unimount -n "__fish_seen_subcommand_from completions" -a "powershell bash zsh fish"
"#;

