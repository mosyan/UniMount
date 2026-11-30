_unimount_completions() {
  local cur prev cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="ls list status info mount unmount mount-all unmount-all open write-blocker health doctor repair locks kill-eject unlock image rule guard logs engines setup completions about version help"

  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi

  case "${COMP_WORDS[1]}" in
    image)
      if [[ ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "mount unmount ls engines" -- "${cur}") )
      elif [[ "${COMP_WORDS[2]}" == "mount" ]]; then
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
