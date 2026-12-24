//! Single-binary `kista` CLI with structured `--json` output, `kista.toml` validation,
//! `0600` passphrase-file support, `flock` locking, direct `execve` hooks, safe `prune`/`repack`,
//! and locked exit-code matrix.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use kista_backend::{LocalBackend, StorageBackend};
use kista_crypto::KdfParams;
use kista_meta::{acquire_repo_lock, run_hook_execve, MetaError};
use kista_repo::{BackupOptions, RepoError, Repository};
use serde::{Deserialize, Serialize};

const EXIT_OK: u8 = 0;
const EXIT_FATAL: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_PARTIAL: u8 = 3;
const EXIT_LOCK_BUSY: u8 = 4;
const EXIT_VERIFY_FAIL: u8 = 5;
const EXIT_AUTH_FAIL: u8 = 6;

const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KistaConfig {
    version: u32,
    #[serde(default)]
    packfile_size_mib: Option<u32>,
    #[serde(default)]
    release_lock_before_hook: bool,
}

#[derive(Parser)]
#[command(
    name = "kista",
    version,
    about = "Pure-Rust, encrypted, content-addressed backup CLI"
)]
struct Cli {
    /// Emit deterministic JSON on stdout (progress stays on stderr).
    #[arg(long, global = true)]
    json: bool,

    /// Read repository passphrase from a restricted (0600) file path.
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new encrypted local repository.
    Init {
        #[arg(long)]
        repo: PathBuf,
    },
    /// Validate a kista.toml configuration file.
    ConfigCheck {
        #[arg(long)]
        config: PathBuf,
    },
    /// Scan a source directory and report dry-run backup size before writing.
    Plan {
        #[arg(long)]
        source: PathBuf,
    },
    /// Back up a local directory into an existing repository.
    Backup {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        source: PathBuf,
        /// Stay on a single filesystem (default true).
        #[arg(long, default_value_t = true)]
        one_file_system: bool,
        /// Allow crossing mount points (overrides --one-file-system).
        #[arg(long)]
        cross_file_systems: bool,
        /// Exclude path/glob patterns (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
        /// Optional pre-backup hook executable (direct execve, no shell).
        #[arg(long)]
        pre_hook: Vec<String>,
        /// Optional post-backup hook executable (direct execve, no shell).
        #[arg(long)]
        post_hook: Vec<String>,
        /// Timeout in seconds for pre/post hooks.
        #[arg(long, default_value_t = 60)]
        hook_timeout_secs: u64,
        /// Opt-in: release repository flock before running --post-hook (default false).
        #[arg(long)]
        release_lock_before_hook: bool,
    },
    /// List committed snapshots.
    Snapshots {
        #[arg(long)]
        repo: PathBuf,
    },
    /// Restore a snapshot into a target directory.
    Restore {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        snapshot: String,
        #[arg(long)]
        target: PathBuf,
        /// Tolerate unprivileged/non-POSIX metadata loss (e.g. chown/xattr EPERM).
        #[arg(long, default_value_t = true)]
        allow_lossy_metadata: bool,
        /// Strict mode: fail on any metadata restoration error (overrides --allow-lossy-metadata).
        #[arg(long)]
        strict_metadata: bool,
    },
    /// Verify repository integrity (BLAKE3 pack-id + chunk AEAD + hash).
    Verify {
        #[arg(long)]
        repo: PathBuf,
        /// Percentage of indexed chunks to verify (1..=100, default 100).
        #[arg(long, default_value_t = 100)]
        sample: u8,
    },
    /// Two-phase safe prune of unreferenced packfiles (dry-run by default).
    Prune {
        #[arg(long)]
        repo: PathBuf,
        /// Minimum grace period in hours before reclaiming unreferenced packs.
        #[arg(long, default_value_t = 48)]
        grace_hours: u64,
        /// Actually delete unreferenced packfiles (omit for dry-run).
        #[arg(long)]
        apply: bool,
    },
    /// Safe repack of packfiles exceeding dead-space threshold (dry-run by default).
    Repack {
        #[arg(long)]
        repo: PathBuf,
        /// Dead byte percentage threshold (default 30%).
        #[arg(long, default_value_t = 30)]
        dead_threshold: u8,
        /// Actually rewrite candidate packfiles (omit for dry-run).
        #[arg(long)]
        apply: bool,
    },
    /// Remove stale advisory lock files (requires explicit --stale).
    Unlock {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        stale: bool,
    },
    /// Inspect repository health and local permissions.
    Doctor {
        #[arg(long)]
        repo: PathBuf,
    },
    /// Show repository status summary.
    Status {
        #[arg(long)]
        repo: PathBuf,
    },
    /// Mount a snapshot read-only via FUSE (--features mount).
    #[cfg(feature = "mount")]
    Mount {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        snapshot: String,
        #[arg(long)]
        mountpoint: PathBuf,
    },
    /// Run the append-only HTTP repository server (--features serve-append).
    #[cfg(feature = "serve-append")]
    Serve {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Env var holding bearer token for append role (default: KISTA_SERVE_TOKEN).
        #[arg(long, default_value = "KISTA_SERVE_TOKEN")]
        token_env: String,
        /// Print a hardened systemd unit file and exit.
        #[arg(long)]
        print_systemd_unit: bool,
    },
    /// Print binary version and JSON schema metadata.
    Version,
}

#[derive(Serialize)]
struct JsonEnvelope<T: Serialize> {
    schema_version: u32,
    ok: bool,
    data: T,
}

fn read_passphrase(password_file: Option<&Path>) -> Result<Vec<u8>, String> {
    if let Some(path) = password_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path).map_err(|e| format!("cannot stat password file: {e}"))?;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "password file '{}' has overly open permissions ({:#o}); require 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let raw =
            fs::read_to_string(path).map_err(|e| format!("cannot read password file: {e}"))?;
        return Ok(raw.trim_end_matches(&['\n', '\r'][..]).as_bytes().to_vec());
    }
    std::env::var("KISTA_PASSWORD")
        .map(|s| s.into_bytes())
        .map_err(|_| "provide --password-file (0600) or set KISTA_PASSWORD".to_string())
}

fn map_repo_err(e: &RepoError) -> u8 {
    match e {
        RepoError::AuthFailed | RepoError::Crypto(_) => EXIT_AUTH_FAIL,
        RepoError::CorruptPack(_) | RepoError::MissingChunk(_) => EXIT_VERIFY_FAIL,
        _ => EXIT_FATAL,
    }
}

fn emit_json<T: Serialize>(ok: bool, data: T) {
    let env = JsonEnvelope {
        schema_version: SCHEMA_VERSION,
        ok,
        data,
    };
    if let Ok(s) = serde_json::to_string_pretty(&env) {
        println!("{s}");
    }
}

fn lock_path(repo: &Path) -> PathBuf {
    repo.join("locks").join("local.flock")
}

fn ensure_lock_parent(repo: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(repo.join("locks"))
}

fn scan_source(source: &Path) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![source.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                files += 1;
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (files, bytes)
}

fn validate_config_file(path: &Path) -> Result<KistaConfig, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("failed to read config: {e}"))?;
    let cfg: KistaConfig = toml::from_str(&text).map_err(|e| format!("invalid kista.toml: {e}"))?;
    if cfg.version != 1 {
        return Err(format!(
            "unsupported config version {}; expected 1",
            cfg.version
        ));
    }
    if let Some(sz) = cfg.packfile_size_mib {
        if !(16..=64).contains(&sz) {
            return Err(format!(
                "packfile_size_mib {sz} outside safe 16..=64 MiB range"
            ));
        }
    }
    Ok(cfg)
}

fn main() -> ExitCode {
    kista_meta::disable_core_dumps();
    let cli = Cli::parse();

    let code = match cli.command {
        Commands::Version => {
            if cli.json {
                emit_json(
                    true,
                    serde_json::json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "format_version": 1,
                        "schema_version": SCHEMA_VERSION,
                    }),
                );
            } else {
                println!("kista {} (repo format v1)", env!("CARGO_PKG_VERSION"));
            }
            EXIT_OK
        }
        Commands::ConfigCheck { config } => match validate_config_file(&config) {
            Ok(cfg) => {
                if cli.json {
                    emit_json(
                        true,
                        serde_json::json!({
                            "config": config.display().to_string(),
                            "version": cfg.version,
                            "packfile_size_mib": cfg.packfile_size_mib.unwrap_or(32),
                            "release_lock_before_hook": cfg.release_lock_before_hook,
                        }),
                    );
                } else {
                    println!("config OK: {}", config.display());
                }
                EXIT_OK
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                EXIT_USAGE
            }
        },
        Commands::Plan { source } => {
            let (files, bytes) = scan_source(&source);
            if cli.json {
                emit_json(
                    true,
                    serde_json::json!({
                        "source": source.display().to_string(),
                        "files": files,
                        "logical_bytes": bytes,
                    }),
                );
            } else {
                println!(
                    "plan source={} files={} bytes={}",
                    source.display(),
                    files,
                    bytes
                );
            }
            EXIT_OK
        }
        Commands::Init { repo } => {
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let backend = LocalBackend::new(repo.clone());
            if let Err(e) = backend.ensure_root() {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_FATAL);
            }
            match Repository::init(&backend, &pass, KdfParams::default()) {
                Ok((_, recovery_key)) => {
                    if cli.json {
                        emit_json(
                            true,
                            serde_json::json!({
                                "repo": repo.display().to_string(),
                                "recovery_key": recovery_key,
                            }),
                        );
                    } else {
                        println!("Initialized encrypted repository at {}", repo.display());
                        println!("SAVE THIS RECOVERY KEY OFFLINE: {recovery_key}");
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Backup {
            repo,
            source,
            one_file_system,
            cross_file_systems,
            exclude,
            pre_hook,
            post_hook,
            hook_timeout_secs,
            release_lock_before_hook,
        } => {
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            if let Err(e) = ensure_lock_parent(&repo) {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_FATAL);
            }
            let mut lock_guard = match acquire_repo_lock(&lock_path(&repo), false) {
                Ok(l) => Some(l),
                Err(MetaError::LockBusy) => {
                    eprintln!("error: repository lock busy");
                    return ExitCode::from(EXIT_LOCK_BUSY);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let timeout = Duration::from_secs(hook_timeout_secs.max(1));
            if !pre_hook.is_empty() {
                if let Err(e) = run_hook_execve(&pre_hook, timeout, &[("KISTA_PHASE", "pre")]) {
                    eprintln!("error: pre-hook failed: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            }
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            let opts = BackupOptions {
                one_file_system: one_file_system && !cross_file_systems,
                excludes: exclude,
            };
            match r.backup_dir_with_options(&source, &opts) {
                Ok(sum) => {
                    if release_lock_before_hook {
                        lock_guard.take();
                    }
                    if !post_hook.is_empty() {
                        if let Err(e) = run_hook_execve(
                            &post_hook,
                            timeout,
                            &[
                                ("KISTA_PHASE", "post"),
                                ("KISTA_SNAPSHOT_ID", &sum.snapshot_id),
                            ],
                        ) {
                            eprintln!("error: post-hook failed: {e}");
                            return ExitCode::from(EXIT_FATAL);
                        }
                    }
                    drop(lock_guard);
                    if cli.json {
                        emit_json(
                            true,
                            serde_json::json!({
                                "snapshot_id": sum.snapshot_id,
                                "files_total": sum.files_total,
                                "logical_bytes": sum.logical_bytes,
                                "new_chunks": sum.new_chunks,
                                "reused_chunks": sum.reused_chunks,
                                "written_pack_bytes": sum.written_pack_bytes,
                                "warnings_count": sum.warnings_count,
                            }),
                        );
                    } else {
                        println!(
                            "snapshot={} files={} bytes={} new_chunks={} reused_chunks={} warnings={}",
                            sum.snapshot_id,
                            sum.files_total,
                            sum.logical_bytes,
                            sum.new_chunks,
                            sum.reused_chunks,
                            sum.warnings_count
                        );
                    }
                    if sum.warnings_count > 0 {
                        EXIT_PARTIAL
                    } else {
                        EXIT_OK
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Snapshots { repo } => {
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            match r.list_snapshots() {
                Ok(snaps) => {
                    if cli.json {
                        let list: Vec<_> = snaps
                            .iter()
                            .map(|(id, m)| {
                                serde_json::json!({
                                    "id": id,
                                    "created_at_ns": m.created_at_ns,
                                    "files_total": m.files_total,
                                    "logical_bytes": m.logical_bytes,
                                    "warnings_count": m.warnings_count,
                                })
                            })
                            .collect();
                        emit_json(true, list);
                    } else {
                        for (id, m) in snaps {
                            println!(
                                "{}  files={}  bytes={}  warnings={}",
                                &id[..12],
                                m.files_total,
                                m.logical_bytes,
                                m.warnings_count
                            );
                        }
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Restore {
            repo,
            snapshot,
            target,
            allow_lossy_metadata,
            strict_metadata,
        } => {
            let allow_lossy_metadata = allow_lossy_metadata && !strict_metadata;
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            if let Err(e) = ensure_lock_parent(&repo) {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_FATAL);
            }
            let _lock = match acquire_repo_lock(&lock_path(&repo), false) {
                Ok(l) => l,
                Err(MetaError::LockBusy) => {
                    eprintln!("error: repository lock busy");
                    return ExitCode::from(EXIT_LOCK_BUSY);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            match r.restore_with_options(&snapshot, &target, allow_lossy_metadata) {
                Ok(count) => {
                    if cli.json {
                        emit_json(true, serde_json::json!({ "restored_files": count }));
                    } else {
                        println!("Restored {} entries to {}", count, target.display());
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Verify { repo, sample } => {
            if !(1..=100).contains(&sample) {
                eprintln!("error: --sample must be between 1 and 100");
                return ExitCode::from(EXIT_USAGE);
            }
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            match r.verify_sample(sample) {
                Ok(rep) => {
                    if cli.json {
                        emit_json(
                            rep.ok,
                            serde_json::json!({
                                "packs_checked": rep.packs_checked,
                                "chunks_checked": rep.chunks_checked,
                                "snapshots_checked": rep.snapshots_checked,
                                "errors": rep.errors,
                            }),
                        );
                    } else {
                        println!(
                            "verify ok={} sample={}% packs={} chunks={} snapshots={}",
                            rep.ok,
                            sample.clamp(1, 100),
                            rep.packs_checked,
                            rep.chunks_checked,
                            rep.snapshots_checked
                        );
                        for err in &rep.errors {
                            eprintln!("  corrupt: {err}");
                        }
                    }
                    if rep.ok {
                        EXIT_OK
                    } else {
                        EXIT_VERIFY_FAIL
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Prune {
            repo,
            grace_hours,
            apply,
        } => {
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            if let Err(e) = ensure_lock_parent(&repo) {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_FATAL);
            }
            let _lock = match acquire_repo_lock(&lock_path(&repo), apply) {
                Ok(l) => l,
                Err(MetaError::LockBusy) => {
                    eprintln!("error: repository lock busy");
                    return ExitCode::from(EXIT_LOCK_BUSY);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            match r.prune(grace_hours, !apply) {
                Ok(rep) => {
                    if cli.json {
                        emit_json(
                            true,
                            serde_json::json!({
                                "dry_run": rep.dry_run,
                                "snapshots_kept": rep.snapshots_kept,
                                "packs_scanned": rep.packs_scanned,
                                "unreferenced_packs": rep.unreferenced_packs,
                                "packs_deleted": rep.packs_deleted,
                                "reclaimed_bytes": rep.reclaimed_bytes,
                            }),
                        );
                    } else {
                        println!(
                            "prune dry_run={} snaps={} scanned={} unref={} deleted={} reclaimed_bytes={}",
                            rep.dry_run,
                            rep.snapshots_kept,
                            rep.packs_scanned,
                            rep.unreferenced_packs,
                            rep.packs_deleted,
                            rep.reclaimed_bytes
                        );
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Repack {
            repo,
            dead_threshold,
            apply,
        } => {
            if !(1..=100).contains(&dead_threshold) {
                eprintln!("error: --dead-threshold must be between 1 and 100");
                return ExitCode::from(EXIT_USAGE);
            }
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            if let Err(e) = ensure_lock_parent(&repo) {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_FATAL);
            }
            let _lock = match acquire_repo_lock(&lock_path(&repo), apply) {
                Ok(l) => l,
                Err(MetaError::LockBusy) => {
                    eprintln!("error: repository lock busy");
                    return ExitCode::from(EXIT_LOCK_BUSY);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            match r.repack(dead_threshold, !apply) {
                Ok(rep) => {
                    if cli.json {
                        emit_json(
                            true,
                            serde_json::json!({
                                "dry_run": rep.dry_run,
                                "packs_scanned": rep.packs_scanned,
                                "candidate_packs": rep.candidate_packs,
                                "packs_repacked": rep.packs_repacked,
                                "new_pack_bytes": rep.new_pack_bytes,
                                "reclaimed_bytes": rep.reclaimed_bytes,
                            }),
                        );
                    } else {
                        println!(
                            "repack dry_run={} scanned={} candidates={} repacked={} new_bytes={} reclaimed_bytes={}",
                            rep.dry_run,
                            rep.packs_scanned,
                            rep.candidate_packs,
                            rep.packs_repacked,
                            rep.new_pack_bytes,
                            rep.reclaimed_bytes
                        );
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Unlock { repo, stale } => {
            if !stale {
                eprintln!("error: pass --stale explicitly to remove stale advisory lock files");
                return ExitCode::from(EXIT_USAGE);
            }
            let lp = lock_path(&repo);
            if lp.exists() {
                #[cfg(unix)]
                {
                    let lock_file = match fs::OpenOptions::new().read(true).write(true).open(&lp) {
                        Ok(f) => f,
                        Err(e) => {
                            eprintln!("error: failed to open lock file for probe: {e}");
                            return ExitCode::from(EXIT_FATAL);
                        }
                    };
                    if let Err(e) = rustix::fs::flock(
                        &lock_file,
                        rustix::fs::FlockOperation::NonBlockingLockExclusive,
                    ) {
                        if e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN {
                            eprintln!(
                                "error: lock file {} is actively held by a running process; refusing to unlink",
                                lp.display()
                            );
                            return ExitCode::from(EXIT_LOCK_BUSY);
                        }
                        eprintln!("error: failed to probe advisory lock: {e}");
                        return ExitCode::from(EXIT_FATAL);
                    }
                    // Verify inode still matches before unlinking while holding the exclusive flock.
                    let open_meta = lock_file.metadata().ok();
                    let path_meta = fs::symlink_metadata(&lp).ok();
                    use std::os::unix::fs::MetadataExt;
                    if let (Some(om), Some(pm)) = (open_meta, path_meta) {
                        if om.dev() != pm.dev() || om.ino() != pm.ino() {
                            eprintln!("error: lock file changed concurrently; refusing to unlink");
                            return ExitCode::from(EXIT_LOCK_BUSY);
                        }
                    }
                }
                if let Err(e) = fs::remove_file(&lp) {
                    eprintln!("error: failed to remove lock file: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            }
            if cli.json {
                emit_json(true, serde_json::json!({ "unlocked": true }));
            } else {
                println!("Unlocked stale local lock at {}", lp.display());
            }
            EXIT_OK
        }
        Commands::Doctor { repo } => {
            let has_config = repo.join("config").exists();
            let backend = LocalBackend::new(repo.clone());
            let packs = backend.list("packs/").map(|v| v.len()).unwrap_or(0);
            let idxs = backend.list("index/").map(|v| v.len()).unwrap_or(0);
            let snaps = backend.list("snapshots/").map(|v| v.len()).unwrap_or(0);
            let ok = has_config;
            if cli.json {
                emit_json(
                    ok,
                    serde_json::json!({
                        "repo": repo.display().to_string(),
                        "has_config": has_config,
                        "packs": packs,
                        "indexes": idxs,
                        "snapshots": snaps,
                    }),
                );
            } else {
                println!(
                    "doctor ok={} config={} packs={} indexes={} snapshots={}",
                    ok, has_config, packs, idxs, snaps
                );
            }
            if ok {
                EXIT_OK
            } else {
                EXIT_FATAL
            }
        }
        Commands::Status { repo } => {
            let backend = LocalBackend::new(repo.clone());
            let packs = backend.list("packs/").map(|v| v.len()).unwrap_or(0);
            let snaps = backend.list("snapshots/").map(|v| v.len()).unwrap_or(0);
            let idxs = backend.list("index/").map(|v| v.len()).unwrap_or(0);
            if cli.json {
                emit_json(
                    true,
                    serde_json::json!({
                        "repo": repo.display().to_string(),
                        "packs": packs,
                        "indexes": idxs,
                        "snapshots": snaps,
                    }),
                );
            } else {
                println!(
                    "repo={} packs={} indexes={} snapshots={}",
                    repo.display(),
                    packs,
                    idxs,
                    snaps
                );
            }
            EXIT_OK
        }
        #[cfg(feature = "mount")]
        Commands::Mount {
            repo,
            snapshot,
            mountpoint,
        } => {
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let backend = LocalBackend::new(repo);
            let r = match Repository::open_with_passphrase(&backend, &pass) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(map_repo_err(&e));
                }
            };
            match kista_mount::mount_snapshot_readonly(&r, &snapshot, &mountpoint) {
                Ok(()) => EXIT_OK,
                Err(e) => {
                    eprintln!("error: mount failed: {e}");
                    EXIT_FATAL
                }
            }
        }
        #[cfg(feature = "serve-append")]
        Commands::Serve {
            repo,
            bind,
            token_env,
            print_systemd_unit,
        } => {
            if print_systemd_unit {
                let exe = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "/usr/local/bin/kista".to_string());
                println!(
                    "{}",
                    kista_serve::render_systemd_unit(&exe, &repo.display().to_string(), &bind)
                );
                return ExitCode::from(EXIT_OK);
            }
            let addr: std::net::SocketAddr = match bind.parse() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("error: invalid --bind address '{bind}': {e}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let token = match std::env::var(&token_env) {
                Ok(t) if !t.is_empty() => t,
                _ => {
                    eprintln!("error: environment variable '{token_env}' is empty or unset");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let mut cfg = kista_serve::ServeConfig::localhost(repo, token);
            cfg.bind_addr = addr;
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            match kista_serve::run_server(cfg, stop) {
                Ok(()) => EXIT_OK,
                Err(e) => {
                    eprintln!("error: serve failed: {e}");
                    EXIT_FATAL
                }
            }
        }
    };

    ExitCode::from(code)
}
