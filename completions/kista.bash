# bash completion for kista
_kista_completions() {
    local cur prev words cword
    _init_completion 2>/dev/null || {
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    }

    local commands="init config-check plan backup snapshots restore verify prune repack unlock doctor status mount serve version help"
    local global_opts="--json --password-file --help --version"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${commands} ${global_opts}" -- "${cur}") )
        return 0
    fi

    case "${prev}" in
        --repo|--source|--target|--config|--password-file|--pre-hook|--post-hook|--mountpoint|--data-dir|--token-file)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
    esac

    case "${COMP_WORDS[1]}" in
        init)          COMPREPLY=( $(compgen -W "--repo --password-file --json --help" -- "${cur}") ) ;;
        config-check)  COMPREPLY=( $(compgen -W "--config --json --help" -- "${cur}") ) ;;
        plan)          COMPREPLY=( $(compgen -W "--source --exclude --one-file-system --cross-file-systems --json --help" -- "${cur}") ) ;;
        backup)        COMPREPLY=( $(compgen -W "--repo --source --password-file --one-file-system --cross-file-systems --exclude --pre-hook --post-hook --hook-timeout-secs --release-lock-before-hook --json --help" -- "${cur}") ) ;;
        snapshots)     COMPREPLY=( $(compgen -W "--repo --password-file --json --help" -- "${cur}") ) ;;
        restore)       COMPREPLY=( $(compgen -W "--repo --snapshot --target --password-file --allow-lossy-metadata --json --help" -- "${cur}") ) ;;
        verify)        COMPREPLY=( $(compgen -W "--repo --password-file --sample --json --help" -- "${cur}") ) ;;
        prune)         COMPREPLY=( $(compgen -W "--repo --password-file --grace-hours --apply --json --help" -- "${cur}") ) ;;
        repack)        COMPREPLY=( $(compgen -W "--repo --password-file --dead-threshold-pct --apply --json --help" -- "${cur}") ) ;;
        unlock)        COMPREPLY=( $(compgen -W "--repo --stale --json --help" -- "${cur}") ) ;;
        doctor|status) COMPREPLY=( $(compgen -W "--repo --password-file --json --help" -- "${cur}") ) ;;
        mount)         COMPREPLY=( $(compgen -W "--repo --snapshot --mountpoint --password-file --cache-mib --json --help" -- "${cur}") ) ;;
        serve)         COMPREPLY=( $(compgen -W "--data-dir --bind --token-file --print-systemd-unit --json --help" -- "${cur}") ) ;;
        version)       COMPREPLY=( $(compgen -W "--json --help" -- "${cur}") ) ;;
    esac
}
complete -F _kista_completions kista
