//! Single-binary `kista` CLI with structured `--json` output, `kista.toml` loading & validation,
//! remote URI dispatch (`local`, `file://`, `s3://`, `sftp://`, `https://`/`davs://`),
//! `0600` passphrase-file support, `flock` locking, direct `execve` hooks, safe `prune`/`repack`,
//! and locked exit-code matrix.

mod commands;
mod output;
mod repo;
mod ui;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};

use crate::commands::{BackupArgs, CmdResult, Ctx};
use crate::output::{out, Fail, Ui, EXIT_USAGE};
use crate::ui::symbols::Symbols;
use crate::ui::theme::{ColorChoice, ColorEnv, Theme, ThemeName};

const AFTER_HELP: &str = "\
Run kista with --repo and no command to open the full-screen interface.

Examples:
  kista init --repo /srv/backup
  kista backup --repo /srv/backup --source ~/Documents
  kista snapshots --repo /srv/backup
  kista restore --repo /srv/backup --snapshot 9f4c21a8 --target /tmp/restored

The repository can also come from KISTA_REPO or `repo` in kista.toml.
The passphrase comes from --password-file, KISTA_PASSWORD, or a prompt.

Exit codes: 0 ok, 1 error, 2 usage, 3 partial, 4 locked, 5 verify failed, 6 auth failed, 7 no space, 8 hook failed.";

#[derive(Parser)]
#[command(
    name = "kista",
    version,
    about = "Encrypted, deduplicated backups for Linux",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Repository path or URI (local, file://, s3://, sftp://, https://, davs://).
    #[arg(long, global = true, value_name = "REPO")]
    repo: Option<String>,

    /// File holding the passphrase (mode 0600).
    #[arg(long, global = true, value_name = "FILE")]
    password_file: Option<PathBuf>,

    /// File holding the recovery key printed by init (mode 0600).
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        conflicts_with = "password_file"
    )]
    recovery_key_file: Option<PathBuf>,

    /// Configuration file [default: ~/.config/kista/kista.toml, then /etc/kista/kista.toml].
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Print one JSON document on stdout.
    #[arg(long, global = true)]
    json: bool,

    /// When to use color.
    #[arg(long, global = true, value_enum, value_name = "WHEN")]
    color: Option<ColorChoice>,

    /// Color theme.
    #[arg(long, global = true, value_enum, value_name = "NAME")]
    theme: Option<ThemeName>,

    /// Folder to back up from the full-screen interface [default: current folder].
    #[arg(long, value_name = "DIR")]
    source: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new encrypted repository.
    Init,
    /// Check a kista.toml configuration file.
    ConfigCheck,
    /// Show what a backup would read, without writing anything.
    Plan {
        /// Folder to scan.
        #[arg(long, value_name = "DIR")]
        source: PathBuf,
        /// Skip paths matching this gitignore-style pattern (repeatable; `!pattern` negates).
        #[arg(long, value_name = "PATTERN")]
        exclude: Vec<String>,
        /// Keep paths matching this pattern even if excluded (repeatable).
        #[arg(long, value_name = "PATTERN")]
        include: Vec<String>,
        /// Skip directories containing a valid CACHEDIR.TAG (43-byte magic signature).
        #[arg(long)]
        exclude_caches: bool,
        /// Opt-in exclude preset (rust, node, python, go, java, os-junk; repeatable or comma-separated).
        #[arg(long, value_name = "NAME")]
        exclude_preset: Vec<String>,
        /// Override minimum free-space safety buffer (e.g., 512M, 3G).
        #[arg(long, value_name = "SIZE")]
        min_free: Option<String>,
        /// Also scan other filesystems mounted below the source.
        #[arg(long)]
        cross_file_systems: bool,
    },
    /// Save a new snapshot of a folder.
    Backup {
        /// Folder to back up.
        #[arg(long, value_name = "DIR")]
        source: PathBuf,
        /// Stay on one filesystem (this is already the default).
        #[arg(long, default_value_t = true)]
        one_file_system: bool,
        /// Also back up other filesystems mounted below the source.
        #[arg(long)]
        cross_file_systems: bool,
        /// Skip paths matching this gitignore-style pattern (repeatable; `!pattern` negates).
        #[arg(long, value_name = "PATTERN")]
        exclude: Vec<String>,
        /// Keep paths matching this pattern even if excluded (repeatable).
        #[arg(long, value_name = "PATTERN")]
        include: Vec<String>,
        /// Skip directories containing a valid CACHEDIR.TAG (43-byte magic signature).
        #[arg(long)]
        exclude_caches: bool,
        /// Opt-in exclude preset (rust, node, python, go, java, os-junk; repeatable or comma-separated).
        #[arg(long, value_name = "NAME")]
        exclude_preset: Vec<String>,
        /// Override minimum free-space safety buffer (e.g., 512M, 3G).
        #[arg(long, value_name = "SIZE")]
        min_free: Option<String>,
        /// Proceed even when pre-backup free-space check reports insufficient space.
        #[arg(long, alias = "ignore-space")]
        force: bool,
        /// Skip targeted POSIX fsync/fdatasync durability flush after writing.
        #[arg(long)]
        no_sync: bool,
        /// Run sampled integrity verification immediately after backup (1-100%, new chunks first).
        #[arg(long, value_name = "PERCENT")]
        verify_sample: Option<u8>,
        /// Show what would be backed up and excluded, without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Program to run before the backup, without a shell (repeat for its arguments).
        #[arg(long, value_name = "ARG", allow_hyphen_values = true)]
        pre_hook: Vec<String>,
        /// Program to run after the backup, without a shell (repeat for its arguments).
        #[arg(long, value_name = "ARG", allow_hyphen_values = true)]
        post_hook: Vec<String>,
        /// Time limit for each hook, in seconds.
        #[arg(long, value_name = "SECONDS")]
        hook_timeout_secs: Option<u64>,
        /// Release the repository lock before running the post-hook.
        #[arg(long)]
        release_lock_before_hook: bool,
    },
    /// List saved snapshots.
    Snapshots,
    /// List the files inside a snapshot.
    Ls {
        /// Snapshot ID, or at least its first 4 characters.
        #[arg(long, value_name = "ID")]
        snapshot: String,
        /// Only show this file or folder.
        #[arg(value_name = "PATH")]
        path: Option<String>,
    },
    /// Copy the files of a snapshot into an empty folder.
    Restore {
        /// Snapshot ID, or at least its first 4 characters.
        #[arg(long, value_name = "ID")]
        snapshot: String,
        /// Empty or new folder to restore into.
        #[arg(long, value_name = "DIR")]
        target: PathBuf,
        /// Continue when ownership or xattrs cannot be restored (this is already the default).
        #[arg(long, default_value_t = true)]
        allow_lossy_metadata: bool,
        /// Fail on any metadata that cannot be restored.
        #[arg(long)]
        strict_metadata: bool,
    },
    /// Check that stored data is intact.
    Verify {
        /// Percentage of chunks to check (all packs are always hashed).
        #[arg(long, default_value_t = 100, value_name = "PERCENT")]
        sample: u8,
    },
    /// Remove snapshots you no longer need (preview by default).
    Forget {
        /// Snapshot IDs to remove.
        #[arg(value_name = "ID")]
        ids: Vec<String>,
        /// Keep the newest N snapshots of every host and source folder.
        #[arg(long, value_name = "N")]
        keep_last: Option<usize>,
        /// Actually remove them.
        #[arg(long)]
        apply: bool,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Delete data no snapshot uses (preview by default).
    Prune {
        /// Keep unused packs younger than this many hours.
        #[arg(long, default_value_t = 48, value_name = "HOURS")]
        grace_hours: u64,
        /// Actually delete.
        #[arg(long)]
        apply: bool,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Rewrite packs that are mostly unused (preview by default).
    Repack {
        /// Repack when at least this percentage of a pack is unused.
        #[arg(long, default_value_t = 30, value_name = "PERCENT")]
        dead_threshold: u8,
        /// Actually rewrite.
        #[arg(long)]
        apply: bool,
    },
    /// Remove a stale lock file.
    Unlock {
        /// Required: only remove a lock that no process holds.
        #[arg(long)]
        stale: bool,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Check the repository setup and permissions.
    Doctor,
    /// Show how much the repository holds.
    Status,
    /// Mount a snapshot read-only (FUSE).
    #[cfg(feature = "mount")]
    Mount {
        /// Snapshot ID, or at least its first 4 characters.
        #[arg(long, value_name = "ID")]
        snapshot: String,
        /// Folder to mount on.
        #[arg(long, value_name = "DIR")]
        mountpoint: PathBuf,
    },
    /// Run the append-only HTTP repository server.
    #[cfg(feature = "serve-append")]
    Serve {
        /// Address to listen on.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Environment variable holding the bearer token.
        #[arg(long, default_value = "KISTA_SERVE_TOKEN")]
        token_env: String,
        /// Print a hardened systemd unit and exit.
        #[arg(long)]
        print_systemd_unit: bool,
    },
    /// Change the repository passphrase without rewriting backup data.
    Passwd {
        /// File holding the new passphrase (mode 0600).
        #[arg(long, value_name = "FILE")]
        new_password_file: Option<PathBuf>,
    },
    /// Print version information.
    Version,
}

fn styled_ui(cli: &Cli, cfg: Option<&repo::KistaConfig>) -> Ui {
    let name = cli
        .theme
        .or_else(|| cfg.and_then(|c| c.theme))
        .unwrap_or_default();
    let env = ColorEnv::current();
    let config_color = cfg.and_then(|c| c.color);
    let theme = |tty| Theme::resolve(name, cli.color, config_color, &env, tty);
    Ui {
        json: cli.json,
        theme: theme(io::stdout().is_terminal()),
        err_theme: theme(io::stderr().is_terminal()),
        sym: Symbols::detect(),
    }
}

fn main() -> ExitCode {
    kista_meta::disable_core_dumps();
    let cli = Cli::parse();

    let config_path = cli.config.clone().or_else(repo::discover_config);
    let cfg = match config_path
        .as_deref()
        .map(repo::validate_config_file)
        .transpose()
    {
        Ok(c) => c,
        Err(msg) => {
            styled_ui(&cli, None).fail(&Fail::usage(msg));
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let ui = styled_ui(&cli, cfg.as_ref());
    let mut ctx = Ctx {
        ui,
        cfg,
        config_path,
        repo_flag: cli.repo.clone(),
        password_file: cli.password_file.clone(),
        recovery_key_file: cli.recovery_key_file.clone(),
    };

    let result = match cli.command {
        None => interface(&ctx, cli.source),
        Some(command) => run(&mut ctx, command),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(fail) => {
            ctx.ui.fail(&fail);
            ExitCode::from(fail.code)
        }
    }
}

/// No command: open the full-screen interface when there is a terminal for it.
fn interface(ctx: &Ctx, source: Option<PathBuf>) -> CmdResult {
    let terminal = !ctx.ui.json
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var("TERM").as_deref() != Ok("dumb");
    if !terminal {
        out(Cli::command().render_help().to_string());
        return Ok(EXIT_USAGE);
    }
    let spec = repo::resolve_repo_spec(ctx.repo_flag.clone(), ctx.cfg.as_ref()).map_err(|m| {
        Fail::usage(m).hint("Example: kista --repo /srv/backup   (kista --help lists commands)")
    })?;
    // Report a wrong path before asking for the passphrase.
    repo::open_existing(&spec, ctx.cfg.as_ref())?;
    let credential = ctx.credential()?;
    ui::run(ui::Launch {
        spec,
        credential,
        cfg: ctx.cfg.clone(),
        source,
        theme: ctx.ui.theme,
        sym: ctx.ui.sym,
    })
}

fn run(ctx: &mut Ctx, command: Commands) -> CmdResult {
    repo::release_locks_on_signal();
    match command {
        Commands::Init => ctx.init(),
        Commands::ConfigCheck => ctx.config_check(),
        Commands::Plan {
            source,
            exclude,
            include,
            exclude_caches,
            exclude_preset,
            min_free,
            cross_file_systems,
        } => {
            let opts = repo::build_backup_options(
                ctx.cfg.as_ref(),
                !cross_file_systems,
                &exclude,
                &include,
                &exclude_preset,
                exclude_caches,
                false,
            )
            .map_err(Fail::usage)?;
            let min_free_bytes = min_free
                .as_deref()
                .or_else(|| ctx.cfg.as_ref().and_then(|c| c.min_free.as_deref()))
                .map(repo::parse_byte_size)
                .transpose()
                .map_err(Fail::usage)?;
            ctx.plan(&source, &opts, min_free_bytes)
        }
        Commands::Backup {
            source,
            one_file_system,
            cross_file_systems,
            exclude,
            include,
            exclude_caches,
            exclude_preset,
            min_free,
            force,
            no_sync,
            verify_sample,
            dry_run,
            pre_hook,
            post_hook,
            hook_timeout_secs,
            release_lock_before_hook,
        } => {
            let opts = repo::build_backup_options(
                ctx.cfg.as_ref(),
                one_file_system && !cross_file_systems,
                &exclude,
                &include,
                &exclude_preset,
                exclude_caches,
                no_sync,
            )
            .map_err(Fail::usage)?;
            let min_free_bytes = min_free
                .as_deref()
                .or_else(|| ctx.cfg.as_ref().and_then(|c| c.min_free.as_deref()))
                .map(repo::parse_byte_size)
                .transpose()
                .map_err(Fail::usage)?;
            if dry_run {
                return ctx.plan(&source, &opts, min_free_bytes);
            }
            let verify_sample =
                verify_sample.or_else(|| ctx.cfg.as_ref().and_then(|c| c.verify_sample));
            if let Some(s) = verify_sample {
                if !(1..=100).contains(&s) {
                    return Err(Fail::usage("--verify-sample must be between 1 and 100"));
                }
            }
            let timeout_secs = hook_timeout_secs
                .or_else(|| ctx.cfg.as_ref().and_then(|c| c.hook_timeout_secs))
                .unwrap_or(30)
                .max(1);
            let release_lock_before_hook = release_lock_before_hook
                || ctx.cfg.as_ref().is_some_and(|c| c.release_lock_before_hook);
            let (effective_post_hook, post_hook_from_config) = if !post_hook.is_empty() {
                (post_hook, false)
            } else if let Some(ref cfg) = ctx.cfg {
                (
                    cfg.post_backup_hook.clone(),
                    !cfg.post_backup_hook.is_empty(),
                )
            } else {
                (Vec::new(), false)
            };
            ctx.backup(BackupArgs {
                source,
                opts,
                min_free_bytes,
                force,
                verify_sample,
                pre_hook,
                post_hook: effective_post_hook,
                post_hook_from_config,
                hook_timeout: Duration::from_secs(timeout_secs),
                release_lock_before_hook,
            })
        }
        Commands::Snapshots => ctx.snapshots(),
        Commands::Ls { snapshot, path } => ctx.ls(&snapshot, path.as_deref()),
        Commands::Restore {
            snapshot,
            target,
            allow_lossy_metadata,
            strict_metadata,
        } => ctx.restore(&snapshot, &target, allow_lossy_metadata && !strict_metadata),
        Commands::Verify { sample } => ctx.verify(sample),
        Commands::Forget {
            ids,
            keep_last,
            apply,
            yes,
        } => ctx.forget(&ids, keep_last, apply, yes),
        Commands::Prune {
            grace_hours,
            apply,
            yes,
        } => ctx.prune(grace_hours, apply, yes),
        Commands::Repack {
            dead_threshold,
            apply,
        } => ctx.repack(dead_threshold, apply),
        Commands::Unlock { stale, yes } => ctx.unlock(stale, yes),
        Commands::Doctor => ctx.doctor(),
        Commands::Status => ctx.status(),
        #[cfg(feature = "mount")]
        Commands::Mount {
            snapshot,
            mountpoint,
        } => ctx.mount(&snapshot, &mountpoint),
        #[cfg(feature = "serve-append")]
        Commands::Serve {
            bind,
            token_env,
            print_systemd_unit,
        } => ctx.serve(&bind, &token_env, print_systemd_unit),
        Commands::Passwd { new_password_file } => ctx.passwd(new_password_file.as_deref()),
        Commands::Version => ctx.version(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn repo_flag_works_before_and_after_the_command() {
        for args in [
            ["kista", "--repo", "/r", "snapshots"],
            ["kista", "snapshots", "--repo", "/r"],
        ] {
            let cli = Cli::try_parse_from(args).expect("parse");
            assert_eq!(cli.repo.as_deref(), Some("/r"));
        }
    }

    #[test]
    fn hook_arguments_may_start_with_a_dash() {
        let cli = Cli::try_parse_from([
            "kista",
            "backup",
            "--source",
            "/s",
            "--pre-hook",
            "/bin/dump",
            "--pre-hook",
            "--all",
        ])
        .expect("parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Backup { pre_hook, .. }) if pre_hook == ["/bin/dump", "--all"]
        ));
    }
}
