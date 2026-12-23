//! Single-binary `kista` CLI with structured `--json` output and locked exit-code matrix.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use kista_backend::{LocalBackend, StorageBackend};
use kista_crypto::KdfParams;
use kista_repo::{RepoError, Repository};
use serde::Serialize;

const EXIT_OK: u8 = 0;
const EXIT_FATAL: u8 = 1;
const EXIT_PARTIAL: u8 = 3;
const EXIT_VERIFY_FAIL: u8 = 5;
const EXIT_AUTH_FAIL: u8 = 6;

const SCHEMA_VERSION: u32 = 1;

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

fn read_passphrase() -> Result<Vec<u8>, String> {
    std::env::var("KISTA_PASSWORD")
        .map(|s| s.into_bytes())
        .map_err(|_| {
            "set KISTA_PASSWORD environment variable (TTY prompt lands in M1.1)".to_string()
        })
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
        Commands::Init { repo } => {
            let pass = match read_passphrase() {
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
            let pass = match read_passphrase() {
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
            let pass = match read_passphrase() {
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
            let pass = match read_passphrase() {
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
            let pass = match read_passphrase() {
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
