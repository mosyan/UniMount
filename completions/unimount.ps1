# UniMount Official PowerShell Completion
# Install: Add to your PowerShell $PROFILE:
#   unimount completions powershell | Out-String | Invoke-Expression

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

