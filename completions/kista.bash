# bash completion for kista
_kista_completions() {
    local cur prev words cword
    _init_completion 2>/dev/null || {
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    }

    local commands="init config-check plan backup snapshots restore verify prune repack unlock doctor status mount serve version help"
    local global_opts="--json --password-file --config --help --version"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${commands} ${global_opts}" -- "${cur}") )
        return 0
    fi

    case "${prev}" in
        --repo|--source|--target|--config|--password-file|--pre-hook|--post-hook|--mountpoint)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
    esac

    case "${COMP_WORDS[1]}" in
        init)          COMPREPLY=( $(compgen -W "--repo --password-file --config --json --help" -- "${cur}") ) ;;
        config-check)  COMPREPLY=( $(compgen -W "--config --json --help" -- "${cur}") ) ;;
        plan)          COMPREPLY=( $(compgen -W "--source --password-file --config --json --help" -- "${cur}") ) ;;
        backup)        COMPREPLY=( $(compgen -W "--repo --source --one-file-system --cross-file-systems --exclude --pre-hook --post-hook --hook-timeout-secs --release-lock-before-hook --password-file --config --json --help" -- "${cur}") ) ;;
        snapshots)     COMPREPLY=( $(compgen -W "--repo --password-file --config --json --help" -- "${cur}") ) ;;
        restore)       COMPREPLY=( $(compgen -W "--repo --snapshot --target --allow-lossy-metadata --strict-metadata --password-file --config --json --help" -- "${cur}") ) ;;
        verify)        COMPREPLY=( $(compgen -W "--repo --sample --password-file --config --json --help" -- "${cur}") ) ;;
        prune)         COMPREPLY=( $(compgen -W "--repo --grace-hours --apply --password-file --config --json --help" -- "${cur}") ) ;;
        repack)        COMPREPLY=( $(compgen -W "--repo --dead-threshold --apply --password-file --config --json --help" -- "${cur}") ) ;;
        unlock)        COMPREPLY=( $(compgen -W "--repo --stale --password-file --config --json --help" -- "${cur}") ) ;;
        doctor|status) COMPREPLY=( $(compgen -W "--repo --password-file --config --json --help" -- "${cur}") ) ;;
        mount)         COMPREPLY=( $(compgen -W "--repo --snapshot --mountpoint --password-file --config --json --help" -- "${cur}") ) ;;
        serve)         COMPREPLY=( $(compgen -W "--repo --bind --token-env --print-systemd-unit --password-file --config --json --help" -- "${cur}") ) ;;
        version)       COMPREPLY=( $(compgen -W "--json --help" -- "${cur}") ) ;;
    esac
}
complete -F _kista_completions kista
