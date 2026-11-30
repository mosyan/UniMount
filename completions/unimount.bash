_unimount_completions() {
  local cur prev cmds parts
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="ls list status info mount unmount eject mount-all unmount-all open write-blocker health doctor repair locks kill-eject unlock bench profile debug-bundle image rule guard logs engines setup completions about version help"

  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi

  case "${COMP_WORDS[1]}" in
    mount|unmount|eject|info|open|write-blocker|health|doctor|repair|locks|kill-eject|unlock|bench)
      if [[ ${COMP_CWORD} -eq 2 ]]; then
        parts=$(unimount ls --json 2>/dev/null | /usr/bin/python3 -c 'import sys,json; [print(f"{p[\"bsd_name\"]} {p[\"resolved_name\"]} {p[\"gpt_uuid\"]}") for p in json.load(sys.stdin)]' 2>/dev/null)
        COMPREPLY=( $(compgen -W "${parts}" -- "${cur}") )
      fi
      ;;
    profile)
      COMPREPLY=( $(compgen -W "normal forensic minimalist" -- "${cur}") )
      ;;
    image)
      if [[ ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "mount unmount inspect convert ls engines" -- "${cur}") )
      elif [[ "${COMP_WORDS[2]}" == "mount" || "${COMP_WORDS[2]}" == "inspect" || "${COMP_WORDS[2]}" == "convert" ]]; then
        COMPREPLY=( $(compgen -f -- "${cur}") )
      fi
      ;;
    rule)
      if [[ ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "ls set" -- "${cur}") )
      fi
      ;;
    completions)
      COMPREPLY=( $(compgen -W "zsh bash fish" -- "${cur}") )
      ;;
  esac
}
complete -F _unimount_completions unimount
