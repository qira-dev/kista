#compdef kista

_kista() {
  local -a commands
  commands=(
    'init:Initialize a new encrypted local repository'
    'config-check:Validate a kista.toml configuration file'
    'plan:Scan a source directory and report dry-run backup size'
    'backup:Back up a local directory into an existing repository'
    'snapshots:List committed snapshots'
    'restore:Restore a snapshot into a target directory'
    'verify:Verify repository integrity (BLAKE3 + AEAD)'
    'prune:Two-phase safe prune of unreferenced packfiles (dry-run default)'
    'repack:Safe repack of packfiles exceeding dead-space threshold'
    'unlock:Remove stale advisory lock files (--stale)'
    'doctor:Inspect repository health and local permissions'
    'status:Show repository status summary'
    'mount:Mount a snapshot read-only via FUSE (--features mount)'
    'serve:Run append-only HTTP server (--features serve-append)'
    'version:Print binary version and JSON schema metadata'
  )

  _arguments -C \
    '--json[Emit deterministic JSON on stdout]' \
    '--password-file[Read passphrase from 0600 file]:file:_files' \
    '1:command:->cmd' \
    '*::arg:->args'

  case "$state" in
    cmd) _describe -t commands 'kista command' commands ;;
    args)
      case "$words[1]" in
        init) _arguments '--repo[Repository path]:dir:_directories' '--password-file[Passphrase file]:file:_files' ;;
        config-check) _arguments '--config[Config path]:file:_files' ;;
        plan) _arguments '--source[Source dir]:dir:_directories' '*--exclude[Exclude pattern]:pattern' ;;
        backup) _arguments '--repo[Repo path]:dir:_directories' '--source[Source dir]:dir:_directories' '*--exclude[Exclude pattern]:pattern' '--one-file-system' '--cross-file-systems' '--pre-hook[Pre hook]:file:_files' '--post-hook[Post hook]:file:_files' '--hook-timeout-secs[Hook timeout]:secs' '--release-lock-before-hook' ;;
        restore) _arguments '--repo[Repo path]:dir:_directories' '--snapshot[Snapshot ID]:id' '--target[Target dir]:dir:_directories' '--allow-lossy-metadata' ;;
        verify) _arguments '--repo[Repo path]:dir:_directories' '--sample[Percent 1..=100]:pct' ;;
        mount) _arguments '--repo[Repo path]:dir:_directories' '--snapshot[Snapshot ID]:id' '--mountpoint[Mountpoint]:dir:_directories' '--cache-mib[LRU cache MiB]:mib' ;;
        serve) _arguments '--data-dir[Data dir]:dir:_directories' '--bind[Bind addr]:addr' '--token-file[Token file]:file:_files' '--print-systemd-unit' ;;
      esac
      ;;
  esac
}

_kista "$@"
