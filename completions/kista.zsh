#compdef kista

_kista() {
  local -a commands
  commands=(
    'init:Initialize a new encrypted repository (local, s3://, sftp://, https://, davs://)'
    'config-check:Validate a kista.toml configuration file'
    'plan:Scan a source directory and report dry-run backup size'
    'backup:Back up a local directory into an existing repository'
    'snapshots:List committed snapshots'
    'ls:List the files inside a snapshot'
    'restore:Restore a snapshot into an empty directory'
    'forget:Remove snapshots no longer needed (preview by default)'
    'verify:Verify repository integrity (BLAKE3 + AEAD)'
    'prune:Two-phase safe prune of unreferenced packfiles (dry-run default)'
    'repack:Safe repack of packfiles exceeding dead-space threshold (dry-run default)'
    'unlock:Remove stale advisory lock files (--stale)'
    'doctor:Inspect repository health and permissions'
    'status:Show repository status summary'
    'mount:Mount a snapshot read-only via FUSE (--features mount)'
    'serve:Run append-only HTTP server (--features serve-append)'
    'version:Print binary version and JSON schema metadata'
  )

  _arguments -C \
    '--json[Emit deterministic JSON on stdout]' \
    '--password-file[Read passphrase from 0600 file]:file:_files' \
    '--config[Optional kista.toml configuration file]:file:_files' \
    '--repo[Repository path or URI]:repo:_directories' \
    '--recovery-key-file[Read recovery key from 0600 file]:file:_files' \
    '--color[When to use color]:when:(auto always never)' \
    '--theme[Color theme]:name:(ansi dark light)' \
    '--source[Folder backed up from the full-screen interface]:dir:_directories' \
    '1:command:->cmd' \
    '*::arg:->args'

  case "$state" in
    cmd) _describe -t commands 'kista command' commands ;;
    args)
      case "$words[1]" in
        init) _arguments '--repo[Repository path or URI]:repo:_directories' ;;
        config-check) _arguments '--config[Config path]:file:_files' ;;
        plan) _arguments '--source[Source dir]:dir:_directories' ;;
        backup) _arguments '--repo[Repo path or URI]:repo:_directories' '--source[Source dir]:dir:_directories' '--one-file-system' '--cross-file-systems' '*--exclude[Exclude pattern]:pattern' '*--pre-hook[Pre hook]:file:_files' '*--post-hook[Post hook]:file:_files' '--hook-timeout-secs[Hook timeout]:secs' '--release-lock-before-hook' ;;
        snapshots) _arguments '--repo[Repo path or URI]:repo:_directories' ;;
        restore) _arguments '--repo[Repo path or URI]:repo:_directories' '--snapshot[Snapshot ID]:id' '--target[Target dir]:dir:_directories' '--allow-lossy-metadata' '--strict-metadata' ;;
        verify) _arguments '--repo[Repo path or URI]:repo:_directories' '--sample[Percent 1..=100]:pct' ;;
        prune) _arguments '--repo[Repo path or URI]:repo:_directories' '--grace-hours[Minimum grace hours]:hours' '--apply' '--yes' ;;
        ls) _arguments '--repo[Repo path or URI]:repo:_directories' '--snapshot[Snapshot ID]:id' '1:path' ;;
        forget) _arguments '--repo[Repo path or URI]:repo:_directories' '--keep-last[Keep newest N per host and source]:count' '--apply' '--yes' '*:snapshot id' ;;
        repack) _arguments '--repo[Repo path or URI]:repo:_directories' '--dead-threshold[Dead byte percent 1..=100]:pct' '--apply' ;;
        unlock) _arguments '--repo[Repo path or URI]:repo:_directories' '--stale' '--yes' ;;
        doctor|status) _arguments '--repo[Repo path or URI]:repo:_directories' ;;
        mount) _arguments '--repo[Repo path or URI]:repo:_directories' '--snapshot[Snapshot ID]:id' '--mountpoint[Mountpoint]:dir:_directories' ;;
        serve) _arguments '--repo[Repo dir]:dir:_directories' '--bind[Bind addr]:addr' '--token-env[Bearer token env var]:env' '--print-systemd-unit' ;;
      esac
      ;;
  esac
}

_kista "$@"
