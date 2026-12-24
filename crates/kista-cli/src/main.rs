//! Single-binary `kista` CLI with structured `--json` output, `kista.toml` loading & validation,
//! remote URI dispatch (`local`, `file://`, `s3://`, `sftp://`, `https://`/`davs://`),
//! `0600` passphrase-file support, `flock` locking, direct `execve` hooks, safe `prune`/`repack`,
//! and locked exit-code matrix.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use kista_backend::s3::{S3Backend, S3Config};
use kista_backend::sftp::{SftpBackend, SftpConfig, SystemSshTransport};
#[cfg(feature = "backend-webdav")]
use kista_backend::webdav::{WebDavBackend, WebDavConfig};
use kista_backend::{BackendError, LocalBackend, StorageBackend};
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

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct S3TomlConfig {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    path_style: Option<bool>,
    #[serde(default)]
    allow_insecure_http: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SftpTomlConfig {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    remote_root: Option<String>,
    #[serde(default)]
    known_hosts_path: Option<PathBuf>,
    #[serde(default)]
    identity_file: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebDavTomlConfig {
    #[serde(default)]
    url: Option<String>,
    #[cfg_attr(not(feature = "backend-webdav"), allow(dead_code))]
    #[serde(default)]
    username: Option<String>,
    #[cfg_attr(not(feature = "backend-webdav"), allow(dead_code))]
    #[serde(default)]
    allow_insecure_http: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KistaConfig {
    version: u32,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    packfile_size_mib: Option<u32>,
    #[serde(default)]
    release_lock_before_hook: bool,
    #[serde(default)]
    s3: Option<S3TomlConfig>,
    #[serde(default)]
    sftp: Option<SftpTomlConfig>,
    #[serde(default)]
    webdav: Option<WebDavTomlConfig>,
}

enum CliBackend {
    Local(LocalBackend),
    S3(S3Backend),
    Sftp(SftpBackend<SystemSshTransport>),
    #[cfg(feature = "backend-webdav")]
    WebDav(WebDavBackend),
}

impl StorageBackend for CliBackend {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        match self {
            CliBackend::Local(b) => b.put_atomic(key, data),
            CliBackend::S3(b) => b.put_atomic(key, data),
            CliBackend::Sftp(b) => b.put_atomic(key, data),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.put_atomic(key, data),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        match self {
            CliBackend::Local(b) => b.get(key),
            CliBackend::S3(b) => b.get(key),
            CliBackend::Sftp(b) => b.get(key),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.get(key),
        }
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        match self {
            CliBackend::Local(b) => b.get_range(key, offset, len),
            CliBackend::S3(b) => b.get_range(key, offset, len),
            CliBackend::Sftp(b) => b.get_range(key, offset, len),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.get_range(key, offset, len),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        match self {
            CliBackend::Local(b) => b.list(prefix),
            CliBackend::S3(b) => b.list(prefix),
            CliBackend::Sftp(b) => b.list(prefix),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.list(prefix),
        }
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        match self {
            CliBackend::Local(b) => b.exists(key),
            CliBackend::S3(b) => b.exists(key),
            CliBackend::Sftp(b) => b.exists(key),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.exists(key),
        }
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        match self {
            CliBackend::Local(b) => b.delete(key),
            CliBackend::S3(b) => b.delete(key),
            CliBackend::Sftp(b) => b.delete(key),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.delete(key),
        }
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        match self {
            CliBackend::Local(b) => b.len(key),
            CliBackend::S3(b) => b.len(key),
            CliBackend::Sftp(b) => b.len(key),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.len(key),
        }
    }

    fn mtime_unix_secs(&self, key: &str) -> Result<Option<u64>, BackendError> {
        match self {
            CliBackend::Local(b) => b.mtime_unix_secs(key),
            CliBackend::S3(b) => b.mtime_unix_secs(key),
            CliBackend::Sftp(b) => b.mtime_unix_secs(key),
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav(b) => b.mtime_unix_secs(key),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedRepoUri {
    Local(PathBuf),
    S3 {
        bucket: String,
        prefix: String,
    },
    Sftp {
        user: Option<String>,
        host: String,
        port: Option<u16>,
        remote_root: String,
    },
    WebDav(String),
}

fn parse_repo_uri(spec: &str) -> Result<ParsedRepoUri, String> {
    if let Some(rest) = spec.strip_prefix("s3://") {
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() {
            return Err("invalid s3:// URI: missing bucket name".to_string());
        }
        let (bucket, prefix) = match rest.split_once('/') {
            Some((b, p)) => (b.to_string(), p.trim_matches('/').to_string()),
            None => (rest.to_string(), String::new()),
        };
        if bucket.is_empty() {
            return Err("invalid s3:// URI: empty bucket name".to_string());
        }
        return Ok(ParsedRepoUri::S3 { bucket, prefix });
    }
    if let Some(rest) = spec.strip_prefix("sftp://") {
        let (authority, path_part) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, "/srv/kista".to_string()),
        };
        let (user, host_port) = match authority.split_once('@') {
            Some((u, hp)) if !u.is_empty() => (Some(u.to_string()), hp),
            Some(_) => return Err("invalid sftp:// URI: empty user before '@'".to_string()),
            None => (None, authority),
        };
        let (host, port) = if let Some(hp_rest) = host_port.strip_prefix('[') {
            let Some((h, after)) = hp_rest.split_once(']') else {
                return Err("invalid sftp:// URI: unclosed IPv6 bracket".to_string());
            };
            let port = if let Some(p_str) = after.strip_prefix(':') {
                Some(
                    p_str
                        .parse::<u16>()
                        .map_err(|_| format!("invalid sftp:// port '{p_str}'"))?,
                )
            } else if after.is_empty() {
                None
            } else {
                return Err("invalid sftp:// URI: unexpected suffix after ']'".to_string());
            };
            (h.to_string(), port)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid sftp:// port '{p_str}'"))?;
            (h.to_string(), Some(port))
        } else {
            (host_port.to_string(), None)
        };
        if host.is_empty() {
            return Err("invalid sftp:// URI: missing host".to_string());
        }
        return Ok(ParsedRepoUri::Sftp {
            user,
            host,
            port,
            remote_root: path_part,
        });
    }
    if let Some(rest) = spec.strip_prefix("davs://") {
        return Ok(ParsedRepoUri::WebDav(format!("https://{rest}")));
    }
    if let Some(rest) = spec.strip_prefix("dav://") {
        return Ok(ParsedRepoUri::WebDav(format!("http://{rest}")));
    }
    if spec.starts_with("https://") || spec.starts_with("http://") {
        return Ok(ParsedRepoUri::WebDav(spec.to_string()));
    }
    if let Some(rest) = spec.strip_prefix("file://") {
        if rest.is_empty() {
            return Err("invalid file:// URI: empty path".to_string());
        }
        return Ok(ParsedRepoUri::Local(PathBuf::from(rest)));
    }
    Ok(ParsedRepoUri::Local(PathBuf::from(spec)))
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn open_backend(
    repo_spec: &str,
    cfg: Option<&KistaConfig>,
    ensure_local_root: bool,
) -> Result<(CliBackend, Option<PathBuf>), String> {
    match parse_repo_uri(repo_spec)? {
        ParsedRepoUri::Local(path) => {
            let b = LocalBackend::new(path.clone());
            if ensure_local_root {
                b.ensure_root().map_err(|e| e.to_string())?;
            }
            Ok((CliBackend::Local(b), Some(path)))
        }
        ParsedRepoUri::S3 { bucket, prefix } => {
            let sc = cfg.and_then(|c| c.s3.as_ref());
            let endpoint = std::env::var("KISTA_S3_ENDPOINT")
                .or_else(|_| std::env::var("AWS_ENDPOINT_URL"))
                .ok()
                .or_else(|| sc.and_then(|s| s.endpoint.clone()))
                .ok_or_else(|| {
                    "S3 backend requires endpoint via [s3].endpoint in kista.toml or KISTA_S3_ENDPOINT / AWS_ENDPOINT_URL".to_string()
                })?;
            let region = std::env::var("KISTA_S3_REGION")
                .or_else(|_| std::env::var("AWS_REGION"))
                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                .ok()
                .or_else(|| sc.and_then(|s| s.region.clone()))
                .unwrap_or_else(|| "auto".to_string());
            let access_key = std::env::var("AWS_ACCESS_KEY_ID")
                .map_err(|_| "S3 backend requires AWS_ACCESS_KEY_ID env var".to_string())?;
            let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY")
                .map_err(|_| "S3 backend requires AWS_SECRET_ACCESS_KEY env var".to_string())?;
            let session_token = std::env::var("AWS_SESSION_TOKEN")
                .ok()
                .filter(|s| !s.is_empty());
            let effective_prefix = if !prefix.is_empty() {
                prefix
            } else {
                sc.and_then(|s| s.prefix.clone()).unwrap_or_default()
            };
            let s3_cfg = S3Config {
                endpoint,
                bucket,
                region,
                prefix: effective_prefix,
                path_style: sc.and_then(|s| s.path_style).unwrap_or(true),
                access_key,
                secret_key,
                session_token,
                allow_insecure_http: sc.and_then(|s| s.allow_insecure_http).unwrap_or(false),
                ..S3Config::default()
            };
            let backend = S3Backend::new(s3_cfg).map_err(|e| e.to_string())?;
            Ok((CliBackend::S3(backend), None))
        }
        ParsedRepoUri::Sftp {
            user,
            host,
            port,
            remote_root,
        } => {
            let sc = cfg.and_then(|c| c.sftp.as_ref());
            let resolved_user = user
                .or_else(|| sc.and_then(|s| s.user.clone()))
                .or_else(|| std::env::var("USER").ok())
                .ok_or_else(|| {
                    "SFTP backend requires user in sftp://user@host/path or [sftp].user".to_string()
                })?;
            let resolved_port = port.or_else(|| sc.and_then(|s| s.port)).unwrap_or(22);
            let known_hosts_path = std::env::var("KISTA_SFTP_KNOWN_HOSTS")
                .ok()
                .map(PathBuf::from)
                .or_else(|| sc.and_then(|s| s.known_hosts_path.clone()))
                .unwrap_or_else(|| expand_tilde("~/.ssh/known_hosts"));
            let identity_file = std::env::var("KISTA_SFTP_IDENTITY")
                .ok()
                .map(PathBuf::from)
                .or_else(|| sc.and_then(|s| s.identity_file.clone()));
            let effective_root = if remote_root == "/srv/kista" {
                sc.and_then(|s| s.remote_root.clone())
                    .unwrap_or(remote_root)
            } else {
                remote_root
            };
            let sftp_cfg = SftpConfig {
                host,
                port: resolved_port,
                user: resolved_user,
                remote_root: effective_root.clone(),
                known_hosts_path,
                identity_file,
                ..SftpConfig::default()
            };
            let transport = SystemSshTransport::new(sftp_cfg);
            let backend = SftpBackend::new(effective_root, transport);
            Ok((CliBackend::Sftp(backend), None))
        }
        ParsedRepoUri::WebDav(url) => {
            #[cfg(feature = "backend-webdav")]
            {
                let wc = cfg.and_then(|c| c.webdav.as_ref());
                let base_url = if !url.is_empty() {
                    url
                } else {
                    wc.and_then(|w| w.url.clone()).ok_or_else(|| {
                        "WebDAV backend requires https:// or davs:// URL".to_string()
                    })?
                };
                let username = std::env::var("KISTA_WEBDAV_USER")
                    .ok()
                    .or_else(|| wc.and_then(|w| w.username.clone()));
                let password = std::env::var("KISTA_WEBDAV_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty());
                let bearer_token = std::env::var("KISTA_WEBDAV_TOKEN")
                    .ok()
                    .filter(|s| !s.is_empty());
                let wd_cfg = WebDavConfig {
                    base_url,
                    username,
                    password,
                    bearer_token,
                    allow_insecure_http: wc.and_then(|w| w.allow_insecure_http).unwrap_or(false),
                    ..WebDavConfig::default()
                };
                let backend = WebDavBackend::new(wd_cfg).map_err(|e| e.to_string())?;
                Ok((CliBackend::WebDav(backend), None))
            }
            #[cfg(not(feature = "backend-webdav"))]
            {
                let _ = (url, cfg);
                Err("WebDAV backend (https://, davs://) is not compiled in this binary; rebuild with --features backend-webdav".to_string())
            }
        }
    }
}

fn resolve_repo_spec(
    repo_arg: Option<String>,
    cfg: Option<&KistaConfig>,
) -> Result<String, String> {
    if let Some(r) = repo_arg {
        return Ok(r);
    }
    if let Some(c) = cfg {
        if let Some(ref r) = c.repo {
            return Ok(r.clone());
        }
        if let Some(ref s3) = c.s3 {
            if let Some(ref bucket) = s3.bucket {
                let prefix = s3.prefix.as_deref().unwrap_or("").trim_matches('/');
                return Ok(if prefix.is_empty() {
                    format!("s3://{bucket}")
                } else {
                    format!("s3://{bucket}/{prefix}")
                });
            }
        }
        if let Some(ref sftp) = c.sftp {
            if let Some(ref host) = sftp.host {
                let user = sftp
                    .user
                    .as_deref()
                    .map(|u| format!("{u}@"))
                    .unwrap_or_default();
                let port = sftp.port.map(|p| format!(":{p}")).unwrap_or_default();
                let root = sftp
                    .remote_root
                    .as_deref()
                    .unwrap_or("/srv/kista")
                    .trim_start_matches('/');
                return Ok(format!("sftp://{user}{host}{port}/{root}"));
            }
        }
        if let Some(ref wd) = c.webdav {
            if let Some(ref url) = wd.url {
                return Ok(url.clone());
            }
        }
    }
    Err(
        "missing --repo (or set `repo = \"...\"` / backend section in --config kista.toml)"
            .to_string(),
    )
}

#[derive(Parser)]
#[command(
    name = "kista",
    version,
    before_help = "[k] kista",
    about = "Pure-Rust, zero-rsync, content-addressed, end-to-end encrypted backup CLI"
)]
struct Cli {
    /// Emit deterministic JSON on stdout (progress stays on stderr).
    #[arg(long, global = true)]
    json: bool,

    /// Read repository passphrase from a restricted (0600) file path.
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,

    /// Optional kista.toml configuration file (defaults for repo and remote backends).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new encrypted repository (local path, file://, s3://, sftp://, https://, davs://).
    Init {
        #[arg(long)]
        repo: Option<String>,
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
        repo: Option<String>,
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
        repo: Option<String>,
    },
    /// Restore a snapshot into a target directory.
    Restore {
        #[arg(long)]
        repo: Option<String>,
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
        repo: Option<String>,
        /// Percentage of indexed chunks to verify (1..=100, default 100).
        #[arg(long, default_value_t = 100)]
        sample: u8,
    },
    /// Two-phase safe prune of unreferenced packfiles (dry-run by default).
    Prune {
        #[arg(long)]
        repo: Option<String>,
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
        repo: Option<String>,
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
        repo: Option<String>,
        #[arg(long)]
        stale: bool,
    },
    /// Inspect repository health and local permissions.
    Doctor {
        #[arg(long)]
        repo: Option<String>,
    },
    /// Show repository status summary.
    Status {
        #[arg(long)]
        repo: Option<String>,
    },
    /// Mount a snapshot read-only via FUSE (--features mount).
    #[cfg(feature = "mount")]
    Mount {
        #[arg(long)]
        repo: Option<String>,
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
    if let Some(ref r) = cfg.repo {
        let _ = parse_repo_uri(r)?;
    }
    Ok(cfg)
}

fn main() -> ExitCode {
    kista_meta::disable_core_dumps();
    let cli = Cli::parse();

    let loaded_cfg = match cli.config.as_deref() {
        Some(path) => match validate_config_file(path) {
            Ok(c) => Some(c),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(EXIT_USAGE);
            }
        },
        None => None,
    };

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
                            "repo": cfg.repo,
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, _) = match open_backend(&repo_spec, loaded_cfg.as_ref(), true) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            match Repository::init(&backend, &pass, KdfParams::default()) {
                Ok((_, recovery_key)) => {
                    if cli.json {
                        emit_json(
                            true,
                            serde_json::json!({
                                "repo": repo_spec,
                                "recovery_key": recovery_key,
                            }),
                        );
                    } else {
                        println!("Initialized encrypted repository at {repo_spec}");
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let release_lock_before_hook = release_lock_before_hook
                || loaded_cfg
                    .as_ref()
                    .is_some_and(|c| c.release_lock_before_hook);
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, local_path) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let mut lock_guard = if let Some(ref lp) = local_path {
                if let Err(e) = ensure_lock_parent(lp) {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
                match acquire_repo_lock(&lock_path(lp), false) {
                    Ok(l) => Some(l),
                    Err(MetaError::LockBusy) => {
                        eprintln!("error: repository lock busy");
                        return ExitCode::from(EXIT_LOCK_BUSY);
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(EXIT_FATAL);
                    }
                }
            } else {
                None
            };
            let timeout = Duration::from_secs(hook_timeout_secs.max(1));
            if !pre_hook.is_empty() {
                if let Err(e) = run_hook_execve(&pre_hook, timeout, &[("KISTA_PHASE", "pre")]) {
                    eprintln!("error: pre-hook failed: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
            }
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, _) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let allow_lossy_metadata = allow_lossy_metadata && !strict_metadata;
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, local_path) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let _lock = if let Some(ref lp) = local_path {
                if let Err(e) = ensure_lock_parent(lp) {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
                match acquire_repo_lock(&lock_path(lp), false) {
                    Ok(l) => Some(l),
                    Err(MetaError::LockBusy) => {
                        eprintln!("error: repository lock busy");
                        return ExitCode::from(EXIT_LOCK_BUSY);
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(EXIT_FATAL);
                    }
                }
            } else {
                None
            };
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, _) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, local_path) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let _lock = if let Some(ref lp) = local_path {
                if let Err(e) = ensure_lock_parent(lp) {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
                match acquire_repo_lock(&lock_path(lp), apply) {
                    Ok(l) => Some(l),
                    Err(MetaError::LockBusy) => {
                        eprintln!("error: repository lock busy");
                        return ExitCode::from(EXIT_LOCK_BUSY);
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(EXIT_FATAL);
                    }
                }
            } else {
                None
            };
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, local_path) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let _lock = if let Some(ref lp) = local_path {
                if let Err(e) = ensure_lock_parent(lp) {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_FATAL);
                }
                match acquire_repo_lock(&lock_path(lp), apply) {
                    Ok(l) => Some(l),
                    Err(MetaError::LockBusy) => {
                        eprintln!("error: repository lock busy");
                        return ExitCode::from(EXIT_LOCK_BUSY);
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(EXIT_FATAL);
                    }
                }
            } else {
                None
            };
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let local_path = match parse_repo_uri(&repo_spec) {
                Ok(ParsedRepoUri::Local(p)) => p,
                Ok(_) => {
                    eprintln!("error: unlock --stale currently applies only to local repositories");
                    return ExitCode::from(EXIT_USAGE);
                }
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let lp = lock_path(&local_path);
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let (backend, _) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let has_config = backend.exists("config").unwrap_or(false);
            let packs = backend.list("packs/").map(|v| v.len()).unwrap_or(0);
            let idxs = backend.list("index/").map(|v| v.len()).unwrap_or(0);
            let snaps = backend.list("snapshots/").map(|v| v.len()).unwrap_or(0);
            let ok = has_config;
            if cli.json {
                emit_json(
                    ok,
                    serde_json::json!({
                        "repo": repo_spec,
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
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let (backend, _) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
            let packs = backend.list("packs/").map(|v| v.len()).unwrap_or(0);
            let snaps = backend.list("snapshots/").map(|v| v.len()).unwrap_or(0);
            let idxs = backend.list("index/").map(|v| v.len()).unwrap_or(0);
            if cli.json {
                emit_json(
                    true,
                    serde_json::json!({
                        "repo": repo_spec,
                        "packs": packs,
                        "indexes": idxs,
                        "snapshots": snaps,
                    }),
                );
            } else {
                println!("repo={repo_spec} packs={packs} indexes={idxs} snapshots={snaps}");
            }
            EXIT_OK
        }
        #[cfg(feature = "mount")]
        Commands::Mount {
            repo,
            snapshot,
            mountpoint,
        } => {
            let repo_spec = match resolve_repo_spec(repo, loaded_cfg.as_ref()) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let pass = match read_passphrase(cli.password_file.as_deref()) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_AUTH_FAIL);
                }
            };
            let (backend, _) = match open_backend(&repo_spec, loaded_cfg.as_ref(), false) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(EXIT_FATAL);
                }
            };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_repo_uri_handles_all_schemes() {
        assert_eq!(
            parse_repo_uri("/var/backup/kista").expect("local"),
            ParsedRepoUri::Local(PathBuf::from("/var/backup/kista"))
        );
        assert_eq!(
            parse_repo_uri("file:///mnt/repo").expect("file"),
            ParsedRepoUri::Local(PathBuf::from("/mnt/repo"))
        );
        assert_eq!(
            parse_repo_uri("s3://my-bucket/prod/host1/").expect("s3"),
            ParsedRepoUri::S3 {
                bucket: "my-bucket".to_string(),
                prefix: "prod/host1".to_string(),
            }
        );
        assert_eq!(
            parse_repo_uri("sftp://backup@box.example.com:2222/srv/kista").expect("sftp"),
            ParsedRepoUri::Sftp {
                user: Some("backup".to_string()),
                host: "box.example.com".to_string(),
                port: Some(2222),
                remote_root: "/srv/kista".to_string(),
            }
        );
        assert_eq!(
            parse_repo_uri("davs://dav.example.com/kista").expect("davs"),
            ParsedRepoUri::WebDav("https://dav.example.com/kista".to_string())
        );
        assert_eq!(
            parse_repo_uri("https://dav.example.com/kista").expect("https"),
            ParsedRepoUri::WebDav("https://dav.example.com/kista".to_string())
        );
        assert!(parse_repo_uri("s3://").is_err());
        assert!(parse_repo_uri("sftp://@host/path").is_err());
    }

    #[test]
    fn kista_toml_parses_remote_sections() {
        let raw = r#"
version = 1
repo = "s3://my-bucket/daily"
packfile_size_mib = 32
release_lock_before_hook = true

[s3]
endpoint = "https://s3.us-east-1.amazonaws.com"
region = "us-east-1"
path_style = true
"#;
        let cfg: KistaConfig = toml::from_str(raw).expect("parse toml");
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.repo.as_deref(), Some("s3://my-bucket/daily"));
        assert_eq!(cfg.packfile_size_mib, Some(32));
        assert!(cfg.release_lock_before_hook);
        assert_eq!(
            cfg.s3.expect("s3").endpoint.as_deref(),
            Some("https://s3.us-east-1.amazonaws.com")
        );
    }
}
