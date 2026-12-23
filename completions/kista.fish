# fish completion for kista
set -l commands init config-check plan backup snapshots restore verify prune repack unlock doctor status mount serve version help

complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a init -d "Initialize a new encrypted repository"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a config-check -d "Validate kista.toml"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a plan -d "Dry-run backup size scan"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a backup -d "Back up a directory"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a snapshots -d "List committed snapshots"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a restore -d "Restore a snapshot"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a verify -d "Verify repository integrity"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a prune -d "Two-phase safe prune (dry-run default)"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a repack -d "Safe repack (dry-run default)"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a unlock -d "Remove stale lock files"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a doctor -d "Inspect repository health"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a status -d "Show repository status"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a mount -d "Mount snapshot read-only via FUSE"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a serve -d "Run append-only HTTP server"
complete -c kista -f -n "not __fish_seen_subcommand_from $commands" -a version -d "Print version metadata"

complete -c kista -l json -d "Emit deterministic JSON on stdout"
complete -c kista -l password-file -r -F -d "Read passphrase from 0600 file"
