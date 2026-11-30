# Fish completions for unimount
complete -c unimount -f
set -l cmds ls list status info mount unmount eject mount-all unmount-all open write-blocker health doctor repair locks kill-eject unlock bench profile debug-bundle image rule guard logs engines setup completions about version help

function __unimount_parts
  unimount ls --json 2>/dev/null | /usr/bin/python3 -c 'import sys,json; [print(f"{p[\"bsd_name\"]}\t{p[\"resolved_name\"]} ({p[\"filesystem\"].upper()})") for p in json.load(sys.stdin)]' 2>/dev/null
end

complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "ls" -d "List partitions and mount status"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "status" -d "Show daemon and engine summary"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "mount" -d "Mount partition (--rw|--ro)"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "unmount" -d "Safe unmount partition"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "eject" -d "Alias for unmount"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "write-blocker" -d "Toggle 0-bit Forensic Write-Blocker"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "doctor" -d "System diagnostics or partition health check"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "repair" -d "Safe Check & Repair"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "locks" -d "Inspect locking processes (lsof)"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "kill-eject" -d "Kill locks & safe eject"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "unlock" -d "Unlock BitLocker/LUKS2/VeraCrypt"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "bench" -d "Quick I/O Speed Benchmark"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "profile" -d "View or switch Mount Profile"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "debug-bundle" -d "Export diagnostics .zip"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "image" -d "Mount/inspect/convert disk images"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "rule" -d "Configure Per-UUID rules"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "guard" -d "Configure Global Safety Guard"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "logs" -d "View or follow daemon logs"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "engines" -d "Show filesystem & crypto engines"
complete -c unimount -n "not __fish_seen_subcommand_from $cmds" -a "setup" -d "Install drivers & Root Daemon"

complete -c unimount -n "__fish_seen_subcommand_from mount unmount eject info open write-blocker health doctor repair locks kill-eject unlock bench" -a "(__unimount_parts)"
complete -c unimount -n "__fish_seen_subcommand_from profile" -a "normal forensic minimalist"
complete -c unimount -n "__fish_seen_subcommand_from image" -a "mount unmount inspect convert ls engines"
complete -c unimount -n "__fish_seen_subcommand_from rule" -a "ls set"
complete -c unimount -n "__fish_seen_subcommand_from completions" -a "zsh bash fish"
