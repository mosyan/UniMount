# Fish completions for unimount
complete -c unimount -f
set -l cmds ls list status info mount unmount mount-all unmount-all open write-blocker health doctor repair locks kill-eject unlock image rule guard logs engines setup completions about version help

complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "ls" -d "List partitions and mount status"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "status" -d "Show daemon and engine summary"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "mount" -d "Mount partition (--rw|--ro)"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "unmount" -d "Safe unmount partition"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "write-blocker" -d "Toggle 0-bit Forensic Write-Blocker"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "doctor" -d "Check filesystem health"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "repair" -d "Safe Check & Repair"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "locks" -d "Inspect locking processes (lsof)"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "kill-eject" -d "Kill locks & safe eject"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "unlock" -d "Unlock BitLocker/LUKS2/VeraCrypt"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "image" -d "Mount/unmount disk images & archives"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "rule" -d "Configure Per-UUID rules"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "guard" -d "Configure Global Safety Guard"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "logs" -d "View or follow daemon logs"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "engines" -d "Show filesystem & crypto engines"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "setup" -d "Install drivers & Root Daemon"
complete -c unimount -n "__fish_seen_subcommand_from image" -a "mount unmount ls engines"
complete -c unimount -n "__fish_seen_subcommand_from rule" -a "ls set"
complete -c unimount -n "__fish_seen_subcommand_from completions" -a "zsh bash fish"
