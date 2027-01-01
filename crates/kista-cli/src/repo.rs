//! Repository access shared by the plain CLI and the TUI: URI and config handling, backends,
//! credentials, and advisory locks.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kista_backend::s3::{S3Backend, S3Config};
use kista_backend::sftp::{SftpBackend, SftpConfig, SystemSshTransport};
#[cfg(feature = "backend-webdav")]
use kista_backend::webdav::{WebDavBackend, WebDavConfig};
use kista_backend::{BackendError, LocalBackend, StorageBackend};
use kista_meta::{
    acquire_repo_lock, exclude_preset_patterns, MetaError, RepoLock, KNOWN_EXCLUDE_PRESETS,
};
use kista_repo::remote_lock::{
    acquire_remote_lock, list_remote_locks, refresh_remote_lock, release_remote_lock, RemoteLock,
    DEFAULT_LOCK_TTL_SECS,
};
use kista_repo::{BackupOptions, RepoError, Repository};
use serde::Deserialize;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use zeroize::Zeroizing;

use crate::output::{Fail, EXIT_AUTH_FAIL, EXIT_LOCK_BUSY};
use crate::ui::symbols::{clean, current_utc_year, format_utc_ns};
use crate::ui::theme::{ColorChoice, ThemeName};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct S3TomlConfig {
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SftpTomlConfig {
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebDavTomlConfig {
    #[serde(default)]
    url: Option<String>,
    #[cfg_attr(not(feature = "backend-webdav"), allow(dead_code))]
    #[serde(default)]
    username: Option<String>,
    #[cfg_attr(not(feature = "backend-webdav"), allow(dead_code))]
    #[serde(default)]
    allow_insecure_http: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KistaConfig {
    pub(crate) version: u32,
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) packfile_size_mib: Option<u32>,
    #[serde(default)]
    pub(crate) release_lock_before_hook: bool,
    #[serde(default)]
    pub(crate) color: Option<ColorChoice>,
    #[serde(default)]
    pub(crate) theme: Option<ThemeName>,
    #[serde(default)]
    pub(crate) excludes: Vec<String>,
    #[serde(default)]
    pub(crate) includes: Vec<String>,
    #[serde(default)]
    pub(crate) exclude_caches: bool,
    #[serde(default)]
    pub(crate) exclude_presets: Vec<String>,
    #[serde(default)]
    pub(crate) min_free: Option<String>,
    #[serde(default)]
    pub(crate) verify_sample: Option<u8>,
    #[serde(default)]
    pub(crate) sync: Option<bool>,
    /// Direct argv array executed without a shell after backup succeeds.
    #[serde(default)]
    pub(crate) post_backup_hook: Vec<String>,
    #[serde(default)]
    pub(crate) hook_timeout_secs: Option<u64>,
    #[serde(default)]
    s3: Option<S3TomlConfig>,
    #[serde(default)]
    sftp: Option<SftpTomlConfig>,
    #[serde(default)]
    webdav: Option<WebDavTomlConfig>,
}

/// Minimum clamped safety buffer: 512 MiB.
pub(crate) const MIN_SAFETY_BUFFER_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum clamped safety buffer: 5 GiB.
pub(crate) const MAX_SAFETY_BUFFER_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Default destination safety buffer: 1% of capacity, clamped to `[512 MiB, 5 GiB]`.
pub(crate) fn default_safety_buffer(total_bytes: u64) -> u64 {
    (total_bytes / 100).clamp(MIN_SAFETY_BUFFER_BYTES, MAX_SAFETY_BUFFER_BYTES)
}

/// Parse a human-friendly byte size such as `"512M"`, `"512MiB"`, `"3G"`, `"3GiB"`, `"1T"`, or raw bytes.
pub(crate) fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty byte size".to_string());
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit_str) = s.split_at(split);
    let num: f64 = num_str
        .parse()
        .map_err(|_| format!("invalid byte size '{raw}'"))?;
    if !num.is_finite() || num < 0.0 {
        return Err(format!("invalid byte size '{raw}'"));
    }
    let mult: f64 = match unit_str.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "ki" | "kib" => 1024.0,
        "m" | "mb" => 1_000_000.0,
        "mi" | "mib" => (1024.0_f64).powi(2),
        "g" | "gb" => 1_000_000_000.0,
        "gi" | "gib" => (1024.0_f64).powi(3),
        "t" | "tb" => 1_000_000_000_000.0,
        "ti" | "tib" => (1024.0_f64).powi(4),
        _ => return Err(format!("unknown byte size unit in '{raw}'")),
    };
    Ok((num * mult).round() as u64)
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub(crate) struct SpaceCheck {
    pub(crate) available_bytes: u64,
    pub(crate) total_bytes: u64,
    pub(crate) estimated_new_bytes: u64,
    pub(crate) buffer_bytes: u64,
    pub(crate) required_bytes: u64,
    pub(crate) sufficient: bool,
}

/// Check available non-root space (`f_bavail * f_frsize`) on the local filesystem containing `path`.
/// Returns `None` if `statvfs` is unsupported or unavailable.
pub(crate) fn check_local_free_space(
    path: &Path,
    estimated_new_bytes: u64,
    min_free_override: Option<u64>,
) -> Option<SpaceCheck> {
    #[cfg(unix)]
    {
        // Walk up until an existing path is found (for freshly chosen paths).
        let mut probe = path;
        while !probe.exists() {
            probe = probe.parent()?;
        }
        let st = rustix::fs::statvfs(probe).ok()?;
        if st.f_frsize == 0 || st.f_blocks == 0 {
            return None;
        }
        let total_bytes = st.f_blocks.saturating_mul(st.f_frsize);
        let available_bytes = st.f_bavail.saturating_mul(st.f_frsize);
        let buffer_bytes = min_free_override.unwrap_or_else(|| default_safety_buffer(total_bytes));
        let required_bytes = estimated_new_bytes.saturating_add(buffer_bytes);
        Some(SpaceCheck {
            available_bytes,
            total_bytes,
            estimated_new_bytes,
            buffer_bytes,
            required_bytes,
            sufficient: available_bytes >= required_bytes,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (path, estimated_new_bytes, min_free_override);
        None
    }
}

/// Combine `kista.toml` settings, opt-in presets, and CLI flags using union precedence
/// with explicit `!pattern` / `--include` overrides.
pub(crate) fn build_backup_options(
    cfg: Option<&KistaConfig>,
    one_file_system: bool,
    cli_excludes: &[String],
    cli_includes: &[String],
    cli_presets: &[String],
    cli_exclude_caches: bool,
    cli_no_sync: bool,
) -> Result<BackupOptions, String> {
    let mut excludes = Vec::new();
    let mut includes = Vec::new();
    let mut presets: Vec<String> = Vec::new();
    let mut exclude_caches = cli_exclude_caches;
    let mut sync_on_commit = !cli_no_sync;

    if let Some(c) = cfg {
        excludes.extend(c.excludes.iter().cloned());
        includes.extend(c.includes.iter().cloned());
        presets.extend(c.exclude_presets.iter().cloned());
        exclude_caches = exclude_caches || c.exclude_caches;
        if let Some(s) = c.sync {
            if !cli_no_sync {
                sync_on_commit = s;
            }
        }
    }
    presets.extend(cli_presets.iter().cloned());

    // Expand opt-in presets (comma-separated allowed on CLI too).
    let mut preset_patterns = Vec::new();
    for raw in presets {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some(pats) = exclude_preset_patterns(part) else {
                return Err(format!(
                    "unknown exclude preset '{part}' (valid: {})",
                    KNOWN_EXCLUDE_PRESETS.join(", ")
                ));
            };
            for pat in pats {
                preset_patterns.push((*pat).to_string());
            }
        }
    }

    let mut final_excludes = preset_patterns;
    final_excludes.extend(excludes);
    final_excludes.extend(cli_excludes.iter().cloned());
    includes.extend(cli_includes.iter().cloned());

    Ok(BackupOptions {
        one_file_system,
        excludes: final_excludes,
        includes,
        exclude_caches,
        sync_on_commit,
    })
}

pub(crate) enum CliBackend {
    Local(LocalBackend),
    S3(S3Backend),
    Sftp(SftpBackend<SystemSshTransport>),
    #[cfg(feature = "backend-webdav")]
    WebDav(WebDavBackend),
}

macro_rules! dispatch {
    ($self:ident, $b:ident => $call:expr) => {
        match $self {
            CliBackend::Local($b) => $call,
            CliBackend::S3($b) => $call,
            CliBackend::Sftp($b) => $call,
            #[cfg(feature = "backend-webdav")]
            CliBackend::WebDav($b) => $call,
        }
    };
}

impl StorageBackend for CliBackend {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        dispatch!(self, b => b.put_atomic(key, data))
    }
    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        dispatch!(self, b => b.get(key))
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        dispatch!(self, b => b.get_range(key, offset, len))
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        dispatch!(self, b => b.list(prefix))
    }
    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        dispatch!(self, b => b.exists(key))
    }
    fn delete(&self, key: &str) -> Result<(), BackendError> {
        dispatch!(self, b => b.delete(key))
    }
    fn len(&self, key: &str) -> Result<u64, BackendError> {
        dispatch!(self, b => b.len(key))
    }
    fn mtime_unix_secs(&self, key: &str) -> Result<Option<u64>, BackendError> {
        dispatch!(self, b => b.mtime_unix_secs(key))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParsedRepoUri {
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

pub(crate) fn parse_repo_uri(spec: &str) -> Result<ParsedRepoUri, String> {
    if spec.is_empty() {
        return Err("the repository path is empty".to_string());
    }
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

pub(crate) fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

pub(crate) fn open_backend(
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
            let session_token = env_nonempty("AWS_SESSION_TOKEN");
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
                let wd_cfg = WebDavConfig {
                    base_url,
                    username,
                    password: env_nonempty("KISTA_WEBDAV_PASSWORD"),
                    bearer_token: env_nonempty("KISTA_WEBDAV_TOKEN"),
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

/// `--repo`, then `KISTA_REPO`, then the configuration file.
pub(crate) fn resolve_repo_spec(
    repo_arg: Option<String>,
    cfg: Option<&KistaConfig>,
) -> Result<String, String> {
    if let Some(r) = repo_arg.or_else(|| env_nonempty("KISTA_REPO")) {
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
    Err("no repository given: use --repo, set KISTA_REPO, or add `repo` to kista.toml".to_string())
}

/// The first of `$XDG_CONFIG_HOME/kista/kista.toml`, `~/.config/kista/kista.toml` and
/// `/etc/kista/kista.toml` that exists. Used when `--config` is not given.
pub(crate) fn discover_config() -> Option<PathBuf> {
    let user = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| d.join("kista/kista.toml"));
    user.into_iter()
        .chain([PathBuf::from("/etc/kista/kista.toml")])
        .find(|p| p.is_file())
}

pub(crate) fn validate_config_file(path: &Path) -> Result<KistaConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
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
    if let Some(ref mf) = cfg.min_free {
        let _ = parse_byte_size(mf)?;
    }
    if let Some(s) = cfg.verify_sample {
        if !(1..=100).contains(&s) {
            return Err(format!("verify_sample {s} must be between 1 and 100"));
        }
    }
    for raw in &cfg.exclude_presets {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if exclude_preset_patterns(part).is_none() {
                return Err(format!(
                    "unknown exclude_preset '{part}' (valid: {})",
                    KNOWN_EXCLUDE_PRESETS.join(", ")
                ));
            }
        }
    }
    Ok(cfg)
}

/// Open the backend of an existing repository. A mistyped local path is reported here, before
/// any passphrase prompt and before anything (such as a lock directory) is created.
pub(crate) fn open_existing(
    spec: &str,
    cfg: Option<&KistaConfig>,
) -> Result<(CliBackend, Option<PathBuf>), Fail> {
    let (backend, local) = open_backend(spec, cfg, false).map_err(Fail::fatal)?;
    if let Some(ref path) = local {
        if !path.join("config").is_file() {
            return Err(Fail::fatal(format!("No kista repository at {spec}"))
                .hint("Check the --repo path, or create one with kista init."));
        }
    }
    Ok((backend, local))
}

/// The name the user types to confirm a destructive action: the last part of the spec.
pub(crate) fn repo_name(spec: &str) -> &str {
    spec.trim_end_matches('/')
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or(spec)
}

/// What unlocks the repository.
#[derive(Clone)]
pub(crate) enum Credential {
    Passphrase(Zeroizing<Vec<u8>>),
    RecoveryKey(Zeroizing<String>),
}

impl Credential {
    pub(crate) fn open<'a, B: StorageBackend>(
        &self,
        backend: &'a B,
    ) -> Result<Repository<'a, B>, RepoError> {
        match self {
            Credential::Passphrase(p) => Repository::open_with_passphrase(backend, p),
            Credential::RecoveryKey(k) => Repository::open_with_recovery_key(backend, k),
        }
    }
}

/// Read one line-terminated value from a file that only its owner can access.
pub(crate) fn read_private_file(path: &Path) -> Result<Zeroizing<String>, Fail> {
    let fail = |m: String| Fail::new(EXIT_AUTH_FAIL, m);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta =
            fs::metadata(path).map_err(|e| fail(format!("cannot stat {}: {e}", path.display())))?;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(fail(format!(
                "file '{}' has overly open permissions ({:#o}); require 0600",
                path.display(),
                mode & 0o777
            )));
        }
    }
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?,
    );
    Ok(Zeroizing::new(
        raw.trim_end_matches(&['\n', '\r'][..]).to_string(),
    ))
}

pub(crate) fn lock_path(repo: &Path) -> PathBuf {
    repo.join("locks").join("local.flock")
}

const HEARTBEAT: Duration = Duration::from_secs(60);

/// The lock held while a command works on a repository. Released when dropped.
pub(crate) enum LockGuard {
    /// Reading where no lock can be written.
    Unlocked,
    Local(#[allow(dead_code)] RepoLock),
    Remote(RemoteLease),
}

impl LockGuard {
    /// Turns true when a remote lease could not be kept: the work must not commit.
    pub(crate) fn lost(&self) -> Arc<AtomicBool> {
        match self {
            LockGuard::Remote(lease) => Arc::clone(&lease.lost),
            _ => Arc::new(AtomicBool::new(false)),
        }
    }
}

/// A lock object in a remote repository, kept alive by a heartbeat thread.
pub(crate) struct RemoteLease {
    lost: Arc<AtomicBool>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for RemoteLease {
    fn drop(&mut self) {
        // Closing the channel tells the thread to release the lock and end.
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Remote locks this process holds, for release when a signal ends it.
static HELD: Mutex<Vec<(Arc<CliBackend>, RemoteLock)>> = Mutex::new(Vec::new());

/// Plain commands only (the interface handles signals itself): on Ctrl+C, `kill` or a closed
/// terminal, release remote locks first and then end the way the signal would have.
pub(crate) fn release_locks_on_signal() {
    let Ok(mut signals) = Signals::new([SIGINT, SIGTERM, SIGHUP]) else {
        return;
    };
    thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            if let Ok(held) = HELD.lock() {
                for (backend, lock) in held.iter() {
                    let _ = release_remote_lock(backend.as_ref(), lock);
                }
            }
            let _ = signal_hook::low_level::emulate_default_handler(signal);
        }
    });
}

fn start_lease(backend: Arc<CliBackend>, mut lock: RemoteLock) -> RemoteLease {
    let lost = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&lost);
    let (stop, stopped) = mpsc::channel::<()>();
    if let Ok(mut held) = HELD.lock() {
        held.push((Arc::clone(&backend), lock.clone()));
    }
    let thread = thread::spawn(move || {
        let ttl = Duration::from_secs(lock.ttl_secs);
        let mut refreshed = Instant::now();
        while stopped.recv_timeout(HEARTBEAT) == Err(mpsc::RecvTimeoutError::Timeout) {
            match refresh_remote_lock(backend.as_ref(), &mut lock) {
                Ok(()) => refreshed = Instant::now(),
                Err(e) => {
                    let why = e.to_string();
                    // A network blip is retried; a removed or expired lease is final.
                    if why.contains("removed externally")
                        || why.contains("already expired")
                        || refreshed.elapsed() > ttl / 2
                    {
                        flag.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        // An append-only server refuses the delete; the lease then simply expires.
        let _ = release_remote_lock(backend.as_ref(), &lock);
        if let Ok(mut held) = HELD.lock() {
            held.retain(|(_, l)| l.lock_id != lock.lock_id);
        }
    });
    RemoteLease {
        lost,
        stop: Some(stop),
        thread: Some(thread),
    }
}

/// The same name the engine records in snapshots.
pub(crate) fn host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

/// Lock the repository for `command`: `flock` on disk, a lock object on a remote.
/// Readers carry on without one where nothing can be written, so disaster recovery still
/// works from read-only media.
pub(crate) fn lock_repo(
    spec: &str,
    cfg: Option<&KistaConfig>,
    backend: &CliBackend,
    local: Option<&Path>,
    exclusive: bool,
    command: &str,
) -> Result<LockGuard, Fail> {
    let Some(repo) = local else {
        let acquired = acquire_remote_lock(
            backend,
            &host_name(),
            command,
            exclusive,
            DEFAULT_LOCK_TTL_SECS,
        );
        return match acquired {
            Ok(lock) => {
                let (own, _) = open_backend(spec, cfg, false).map_err(Fail::fatal)?;
                Ok(LockGuard::Remote(start_lease(Arc::new(own), lock)))
            }
            Err(RepoError::Backend(BackendError::PermissionDenied(_))) if !exclusive => {
                Ok(LockGuard::Unlocked)
            }
            Err(e) => Err(e.into()),
        };
    };
    lock_local(repo, exclusive)
}

fn lock_local(repo: &Path, exclusive: bool) -> Result<LockGuard, Fail> {
    let locks_dir = repo.join("locks");
    let flock_file = lock_path(repo);
    let taken = fs::create_dir_all(&locks_dir)
        .map_err(MetaError::from)
        .and_then(|()| {
            LocalBackend::inherit_owner_for_repo(repo, &locks_dir);
            let lock = acquire_repo_lock(&flock_file, exclusive)?;
            LocalBackend::inherit_owner_for_repo(repo, &flock_file);
            Ok(lock)
        });
    match taken {
        Ok(lock) => Ok(LockGuard::Local(lock)),
        Err(MetaError::LockBusy) => Err(locked_by(lock_holder(repo))),
        Err(MetaError::LockIo(e))
            if !exclusive
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::ReadOnlyFilesystem | std::io::ErrorKind::PermissionDenied
                ) =>
        {
            Ok(LockGuard::Unlocked)
        }
        Err(e) => Err(Fail::fatal(format!("cannot lock the repository: {e}"))),
    }
}

/// The "locked" error, naming the holder when it is known.
pub(crate) fn locked_by(holder: Option<LockHolder>) -> Fail {
    let who = holder.as_ref().map_or_else(
        || "Another kista process holds it.".to_string(),
        |h| {
            let since = h.since_ns.map_or_else(String::new, |ns| {
                format!(" since {} UTC", format_utc_ns(ns, current_utc_year()))
            });
            format!("Held by {h} on {}{since}.", clean(&h.host))
        },
    );
    let mut fail = Fail::new(
        EXIT_LOCK_BUSY,
        "The repository is locked by another process",
    )
    .hint(format!("{who} Wait for it to finish, then run this again."));
    fail.holder = holder.map(Box::new);
    fail
}

pub(crate) fn remote_holder(lock: &RemoteLock) -> LockHolder {
    LockHolder {
        pid: lock.pid,
        command: if lock.command.is_empty() {
            "kista".to_string()
        } else {
            clean(&lock.command)
        },
        exclusive: lock.exclusive,
        host: clean(&lock.host),
        since_ns: Some(lock.acquired_at_ns),
    }
}

/// The live lock on a remote repository, an exclusive one first.
pub(crate) fn remote_lock_holder(backend: &CliBackend) -> Result<Option<LockHolder>, Fail> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    let mut live: Vec<_> = list_remote_locks(backend)?
        .into_iter()
        .filter(|l| !l.is_stale(now))
        .collect();
    live.sort_by_key(|l| !l.exclusive);
    Ok(live.first().map(remote_holder))
}

/// Another process that holds the repository lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockHolder {
    pub pid: u32,
    pub command: String,
    pub exclusive: bool,
    pub host: String,
    /// For a local lock, when the holding process started.
    pub since_ns: Option<i64>,
}

impl std::fmt::Display for LockHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (pid {})", self.command, self.pid)
    }
}

/// Who holds the lock right now, read from `/proc/locks`. Unlike probing with `flock`, this
/// never takes the lock, so it cannot make another process fail. This process is ignored.
pub(crate) fn lock_holder(repo: &Path) -> Option<LockHolder> {
    use std::os::unix::fs::MetadataExt;
    let path = lock_path(repo);
    let meta = fs::metadata(&path).ok()?;
    let canonical = fs::canonicalize(&path).ok()?;
    let device = (rustix::fs::major(meta.dev()), rustix::fs::minor(meta.dev()));
    let table = fs::read_to_string("/proc/locks").ok()?;
    let mut found = None;
    for (pid, exclusive, dev, inode) in table.lines().filter_map(parse_lock_line) {
        if inode != meta.ino() || pid == std::process::id() {
            continue;
        }
        // Some filesystems (btrfs) report another device here: then look at the open files.
        let same_file = dev == device
            || fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|fds| {
                fds.filter_map(Result::ok)
                    .any(|fd| fs::read_link(fd.path()).is_ok_and(|t| t == canonical))
            });
        if same_file {
            let holder = LockHolder {
                pid,
                command: command_of(pid),
                exclusive,
                host: host_name(),
                since_ns: started_ns(pid),
            };
            if exclusive {
                return Some(holder);
            }
            found = Some(holder);
        }
    }
    found
}

/// `1: FLOCK  ADVISORY  WRITE 4182 08:02:131 0 EOF` -> pid, exclusive, device, inode.
fn parse_lock_line(line: &str) -> Option<(u32, bool, (u32, u32), u64)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [_, "FLOCK", _, access, pid, id, ..] = fields[..] else {
        return None;
    };
    let mut id = id.split(':');
    let major = u32::from_str_radix(id.next()?, 16).ok()?;
    let minor = u32::from_str_radix(id.next()?, 16).ok()?;
    let inode = id.next()?.parse().ok()?;
    Some((pid.parse().ok()?, access == "WRITE", (major, minor), inode))
}

/// When a process started: boot time plus its start offset in 1/100 s ticks (`USER_HZ`).
fn started_ns(pid: u32) -> Option<i64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name in parentheses may itself contain spaces.
    let ticks: i64 = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()?;
    let boot: i64 = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    Some(boot * 1_000_000_000 + ticks * 10_000_000)
}

/// `kista backup`: the program and subcommand only, never the other arguments.
fn command_of(pid: u32) -> String {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut args = raw
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned());
    let program = args
        .next()
        .and_then(|p| p.rsplit('/').next().map(str::to_string))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "another process".to_string());
    let verbs = [
        "backup",
        "restore",
        "verify",
        "prune",
        "repack",
        "forget",
        "mount",
        "snapshots",
        "ls",
        "serve",
    ];
    match args.find(|a| verbs.contains(&a.as_str())) {
        Some(verb) => format!("{program} {verb}"),
        None => program,
    }
}

/// Remove a lock file that no process holds. Returns `false` when there was none.
pub(crate) fn remove_stale_lock(local_path: &Path) -> Result<bool, Fail> {
    let lp = lock_path(local_path);
    if !lp.exists() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lp)
            .map_err(|e| Fail::fatal(format!("failed to open lock file for probe: {e}")))?;
        if let Err(e) = rustix::fs::flock(
            &lock_file,
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        ) {
            if e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN {
                return Err(Fail::new(
                    EXIT_LOCK_BUSY,
                    format!(
                        "lock file {} is actively held by a running process; refusing to unlink",
                        lp.display()
                    ),
                ));
            }
            return Err(Fail::fatal(format!("failed to probe advisory lock: {e}")));
        }
        // Verify the inode still matches before unlinking while holding the exclusive flock.
        if let (Ok(om), Ok(pm)) = (lock_file.metadata(), fs::symlink_metadata(&lp)) {
            if om.dev() != pm.dev() || om.ino() != pm.ino() {
                return Err(Fail::new(
                    EXIT_LOCK_BUSY,
                    "lock file changed concurrently; refusing to unlink",
                ));
            }
        }
    }
    fs::remove_file(&lp)
        .map(|()| true)
        .map_err(|e| Fail::fatal(format!("failed to remove lock file: {e}")))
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
        assert!(parse_repo_uri("").is_err());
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
color = "never"
theme = "light"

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
        assert_eq!(cfg.color, Some(ColorChoice::Never));
        assert_eq!(cfg.theme, Some(ThemeName::Light));
        assert_eq!(
            cfg.s3.expect("s3").endpoint.as_deref(),
            Some("https://s3.us-east-1.amazonaws.com")
        );
    }

    #[test]
    fn proc_locks_lines_are_parsed() {
        assert_eq!(
            parse_lock_line("1: FLOCK  ADVISORY  WRITE 4182 08:02:131 0 EOF"),
            Some((4182, true, (8, 2), 131))
        );
        assert_eq!(
            parse_lock_line("2: FLOCK  ADVISORY  READ 7 fd:00:9 0 EOF"),
            Some((7, false, (253, 0), 9))
        );
        assert_eq!(
            parse_lock_line("3: POSIX  ADVISORY  WRITE 1 08:02:1 0 EOF"),
            None
        );
    }

    #[test]
    fn repo_name_is_the_last_segment() {
        assert_eq!(repo_name("s3://bucket/prod-host1/"), "prod-host1");
        assert_eq!(repo_name("/srv/repo"), "repo");
        assert_eq!(repo_name("repo"), "repo");
    }

    #[test]
    fn safety_buffer_clamps_one_percent_between_512m_and_5g() {
        let gib = 1024_u64 * 1024 * 1024;
        assert_eq!(default_safety_buffer(16 * gib), MIN_SAFETY_BUFFER_BYTES);
        assert_eq!(default_safety_buffer(32 * gib), MIN_SAFETY_BUFFER_BYTES);
        assert_eq!(default_safety_buffer(128 * gib), (128 * gib) / 100);
        assert_eq!(default_safety_buffer(500 * gib), 5 * gib);
        assert_eq!(default_safety_buffer(2048 * gib), MAX_SAFETY_BUFFER_BYTES);
    }

    #[test]
    fn parse_byte_size_handles_units_and_rejects_bad_input() {
        assert_eq!(parse_byte_size("512MiB").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_byte_size("3G").unwrap(), 3_000_000_000);
        assert_eq!(parse_byte_size("1024").unwrap(), 1024);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("10XB").is_err());
    }

    #[test]
    fn v55_config_is_backwards_compatible_and_rejects_unknown_keys() {
        let minimal: KistaConfig = toml::from_str("version = 1\n").expect("minimal v1");
        assert!(minimal.excludes.is_empty());
        assert!(!minimal.exclude_caches);
        assert!(minimal.post_backup_hook.is_empty());

        let unknown: Result<KistaConfig, _> = toml::from_str("version = 1\nbogus_key = true\n");
        assert!(unknown.is_err());

        let full: KistaConfig = toml::from_str(
            r#"
version = 1
excludes = ["*.tmp", "build/"]
includes = ["keep.tmp"]
exclude_caches = true
exclude_presets = ["rust", "node"]
min_free = "2GiB"
verify_sample = 10
sync = true
post_backup_hook = ["/usr/bin/true", "--ok"]
hook_timeout_secs = 20
"#,
        )
        .expect("full v5.5 config");
        let opts =
            build_backup_options(Some(&full), true, &["extra".into()], &[], &[], false, false)
                .expect("build opts");
        assert!(opts.exclude_caches);
        assert!(opts.sync_on_commit);
        assert!(opts.excludes.iter().any(|e| e == "target/"));
        assert!(opts.excludes.iter().any(|e| e == "node_modules/"));
        assert!(opts.excludes.iter().any(|e| e == "extra"));
        assert_eq!(opts.includes, vec!["keep.tmp".to_string()]);
    }
}
