//! Single-binary `kista` CLI with structured `--json` output, `kista.toml` validation,
//! `0600` passphrase-file support, `flock` locking, and locked exit-code matrix.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use kista_backend::{LocalBackend, StorageBackend};
use kista_crypto::KdfParams;
use kista_meta::{acquire_repo_lock, MetaError};
use kista_repo::{RepoError, Repository};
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
    },
    /// Verify repository integrity (BLAKE3 pack-id + chunk AEAD + hash).
    Verify {
        #[arg(long)]
        repo: PathBuf,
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
        Commands::Backup { repo, source } => {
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
            match r.backup_dir(&source) {
                Ok(sum) => {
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
            match r.restore(&snapshot, &target) {
                Ok(count) => {
                    if cli.json {
                        emit_json(true, serde_json::json!({ "restored_files": count }));
                    } else {
                        println!("Restored {} files to {}", count, target.display());
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    map_repo_err(&e)
                }
            }
        }
        Commands::Verify { repo } => {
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
            match r.verify_all() {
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
                            "verify ok={} packs={} chunks={} snapshots={}",
                            rep.ok, rep.packs_checked, rep.chunks_checked, rep.snapshots_checked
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
        Commands::Unlock { repo, stale } => {
            if !stale {
                eprintln!("error: pass --stale explicitly to remove stale advisory lock files");
                return ExitCode::from(EXIT_USAGE);
            }
            let lp = lock_path(&repo);
            if lp.exists() {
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
    };

    ExitCode::from(code)
}
