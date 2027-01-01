#![forbid(unsafe_code)]
//! Pluggable storage backend trait, atomic local adapter, S3 (`rustls`/SigV4),
//! SFTP (`known_hosts` strict), retry/backoff policy, and shared conformance suite.

pub mod conformance;
pub mod retry;
pub mod s3;
pub mod sftp;
#[cfg(feature = "backend-webdav")]
pub mod webdav;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("insufficient storage space: {0}")]
    NoSpace(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("transient network error: {0}")]
    TransientNetwork(String),
    #[error("integrity mismatch: {0}")]
    IntegrityMismatch(String),
    #[error("object already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid storage key '{0}': {1}")]
    InvalidKey(String, String),
    #[error("I/O error on '{path}': {source}")]
    Io { path: String, source: io::Error },
}

pub trait StorageBackend: Send + Sync {
    /// Atomically commit `data` at `key`. On local filesystems writes `.tmp` (mode 0600),
    /// calls `fsync`, renames without overwriting immutable objects, and `fsync`s parent dir.
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError>;

    /// Fetch the complete object bytes.
    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError>;

    /// Fetch a byte slice `[offset, offset + len)` without reading the entire packfile.
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError>;

    /// Return all object keys starting with `prefix` (relative slash-separated paths).
    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError>;

    /// Return whether an object exists at `key`.
    fn exists(&self, key: &str) -> Result<bool, BackendError>;

    /// Remove an object at `key`.
    fn delete(&self, key: &str) -> Result<(), BackendError>;

    /// Query the physical byte length of an object.
    fn len(&self, key: &str) -> Result<u64, BackendError>;

    /// Optional helper: returns `true` if the object is empty.
    fn is_empty(&self, key: &str) -> Result<bool, BackendError> {
        Ok(self.len(key)? == 0)
    }

    /// Return the object's last-modified timestamp in Unix seconds, if supported.
    fn mtime_unix_secs(&self, _key: &str) -> Result<Option<u64>, BackendError> {
        Ok(None)
    }
}

/// Strictly validate a relative slash-separated repository key (no leading `/`, no `..`, no `\0`,
/// strict safe charset `[a-zA-Z0-9._-/]`, max 512 bytes).
pub fn validate_key(key: &str) -> Result<(), BackendError> {
    if key.is_empty() || key.len() > 512 || key.starts_with('/') || key.ends_with('/') {
        return Err(BackendError::InvalidKey(
            key.to_string(),
            "empty, too long, or leading/trailing slash".to_string(),
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(BackendError::InvalidKey(
            key.to_string(),
            "contains disallowed character outside [a-zA-Z0-9._-/]".to_string(),
        ));
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(BackendError::InvalidKey(
                key.to_string(),
                "empty or path traversal component".to_string(),
            ));
        }
    }
    for comp in Path::new(key).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(BackendError::InvalidKey(
                    key.to_string(),
                    "path traversal or non-normal component".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// `Sun, 06 Nov 1994 08:49:37 GMT` -> Unix seconds.
pub(crate) fn http_date_secs(value: &str) -> Option<u64> {
    httpdate::parse_http_date(value)
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn map_io_err(path: &str, err: io::Error) -> BackendError {
    match err.kind() {
        io::ErrorKind::NotFound => BackendError::NotFound(path.to_string()),
        io::ErrorKind::PermissionDenied => BackendError::PermissionDenied(path.to_string()),
        io::ErrorKind::AlreadyExists => BackendError::AlreadyExists(path.to_string()),
        _ => {
            if err.raw_os_error() == Some(28) {
                BackendError::NoSpace(path.to_string())
            } else {
                BackendError::Io {
                    path: path.to_string(),
                    source: err,
                }
            }
        }
    }
}

pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// When running as root on Unix (e.g. `sudo kista backup --source /`) against an existing
    /// non-root-owned repository, return the repository root's `(uid, gid)` so newly created
    /// packs, indexes, snapshots, and lock files never become `root:root 0600` and lock out
    /// subsequent non-root `kista` invocations.
    #[cfg(unix)]
    fn inherited_owner(&self) -> Option<(rustix::fs::Uid, rustix::fs::Gid)> {
        Self::repo_inherited_owner(&self.root)
    }

    #[cfg(unix)]
    fn repo_inherited_owner(repo_root: &Path) -> Option<(rustix::fs::Uid, rustix::fs::Gid)> {
        use std::os::unix::fs::MetadataExt;
        if !rustix::process::geteuid().is_root() {
            return None;
        }
        let meta = fs::metadata(repo_root).ok()?;
        let uid = meta.uid();
        if uid == 0 {
            return None;
        }
        Some((
            rustix::fs::Uid::from_raw(uid),
            rustix::fs::Gid::from_raw(meta.gid()),
        ))
    }

    /// Best-effort ownership inheritance for a path under `repo_root` when running as root
    /// against an existing non-root-owned repository. No-op for non-root callers, root-owned
    /// repositories, or non-POSIX filesystems.
    pub fn inherit_owner_for_repo(repo_root: &Path, target: &Path) {
        #[cfg(unix)]
        {
            if let Some((uid, gid)) = Self::repo_inherited_owner(repo_root) {
                let _ = rustix::fs::chown(target, Some(uid), Some(gid));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (repo_root, target);
        }
    }

    #[cfg(unix)]
    fn inherit_dir_chain(&self, dir: &Path) {
        use std::os::unix::fs::MetadataExt;
        let Some((uid, gid)) = self.inherited_owner() else {
            return;
        };
        let mut cur = dir;
        while cur != self.root && cur.starts_with(&self.root) {
            if let Ok(meta) = fs::metadata(cur) {
                if meta.uid() == 0 {
                    let _ = rustix::fs::chown(cur, Some(uid), Some(gid));
                }
            }
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
    }

    /// Ensure repository root exists with strict `0700` permissions on Unix.
    pub fn ensure_root(&self) -> Result<(), BackendError> {
        fs::create_dir_all(&self.root)
            .map_err(|e| map_io_err(&self.root.display().to_string(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = fs::Permissions::from_mode(0o700);
            fs::set_permissions(&self.root, perm)
                .map_err(|e| map_io_err(&self.root.display().to_string(), e))?;
        }
        Ok(())
    }

    fn resolve(&self, key: &str) -> Result<PathBuf, BackendError> {
        validate_key(key)?;
        Ok(self.root.join(key))
    }

    fn sync_dir(dir: &Path) -> Result<(), BackendError> {
        let f = File::open(dir).map_err(|e| map_io_err(&dir.display().to_string(), e))?;
        f.sync_all()
            .map_err(|e| map_io_err(&dir.display().to_string(), e))
    }
}

impl StorageBackend for LocalBackend {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        let dest = self.resolve(key)?;
        let parent = dest.parent().ok_or_else(|| {
            BackendError::InvalidKey(key.to_string(), "missing parent dir".to_string())
        })?;
        fs::create_dir_all(parent).map_err(|e| map_io_err(&parent.display().to_string(), e))?;
        #[cfg(unix)]
        self.inherit_dir_chain(parent);

        let tmp_name = format!(
            ".{}.{:x}.tmp",
            dest.file_name().and_then(|s| s.to_str()).unwrap_or("obj"),
            std::process::id()
        );
        let tmp_path = parent.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| map_io_err(&tmp_path.display().to_string(), e))?;
        #[cfg(unix)]
        if let Some((uid, gid)) = self.inherited_owner() {
            let _ = rustix::fs::fchown(&file, Some(uid), Some(gid));
        }
        file.write_all(data)
            .map_err(|e| map_io_err(&tmp_path.display().to_string(), e))?;
        file.sync_all()
            .map_err(|e| map_io_err(&tmp_path.display().to_string(), e))?;
        drop(file);

        fs::rename(&tmp_path, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            map_io_err(key, e)
        })?;
        Self::sync_dir(parent)?;
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        let path = self.resolve(key)?;
        fs::read(&path).map_err(|e| map_io_err(key, e))
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        let path = self.resolve(key)?;
        let mut f = File::open(&path).map_err(|e| map_io_err(key, e))?;
        let file_len = f.metadata().map_err(|e| map_io_err(key, e))?.len();
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| BackendError::IntegrityMismatch("get_range offset overflow".into()))?;
        if end > file_len {
            return Err(BackendError::IntegrityMismatch(format!(
                "get_range out of bounds for {key}: {offset}+{len} > {file_len}"
            )));
        }
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| map_io_err(key, e))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf).map_err(|e| map_io_err(key, e))?;
        Ok(buf)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let base = if prefix.is_empty() {
            self.root.clone()
        } else {
            validate_key(prefix.trim_end_matches('/'))?;
            self.root.join(prefix.trim_end_matches('/'))
        };
        if !base.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => return Err(map_io_err(&dir.display().to_string(), e)),
            };
            for entry in entries {
                let entry = entry.map_err(|e| map_io_err(&dir.display().to_string(), e))?;
                let p = entry.path();
                let name = entry.file_name();
                if name.to_string_lossy().ends_with(".tmp") {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(rel) = p.strip_prefix(&self.root) {
                    let key = rel.to_string_lossy().replace('\\', "/");
                    if key.starts_with(prefix) {
                        out.push(key);
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        let path = self.resolve(key)?;
        Ok(path.exists())
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        let path = self.resolve(key)?;
        fs::remove_file(&path).map_err(|e| map_io_err(key, e))
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        let path = self.resolve(key)?;
        let meta = fs::metadata(&path).map_err(|e| map_io_err(key, e))?;
        Ok(meta.len())
    }

    fn mtime_unix_secs(&self, key: &str) -> Result<Option<u64>, BackendError> {
        let path = self.resolve(key)?;
        let meta = fs::metadata(&path).map_err(|e| map_io_err(key, e))?;
        let secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        Ok(secs)
    }
}

/// Deterministic in-memory backend for unit and fault-injection tests.
#[derive(Default)]
pub struct MemoryBackend {
    objects: RwLock<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl StorageBackend for MemoryBackend {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        validate_key(key)?;
        let mut map = self
            .objects
            .write()
            .map_err(|_| BackendError::IntegrityMismatch("lock poisoned".to_string()))?;
        map.insert(key.to_string(), data.to_vec());
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        validate_key(key)?;
        let map = self
            .objects
            .read()
            .map_err(|_| BackendError::IntegrityMismatch("lock poisoned".to_string()))?;
        map.get(key)
            .cloned()
            .ok_or_else(|| BackendError::NotFound(key.to_string()))
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        let full = self.get(key)?;
        let start = usize::try_from(offset)
            .map_err(|_| BackendError::IntegrityMismatch("offset overflow".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| BackendError::IntegrityMismatch("range overflow".to_string()))?;
        if end > full.len() {
            return Err(BackendError::IntegrityMismatch(format!(
                "range {}..{} exceeds object len {}",
                start,
                end,
                full.len()
            )));
        }
        Ok(full[start..end].to_vec())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let map = self
            .objects
            .read()
            .map_err(|_| BackendError::IntegrityMismatch("lock poisoned".to_string()))?;
        Ok(map
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        validate_key(key)?;
        let map = self
            .objects
            .read()
            .map_err(|_| BackendError::IntegrityMismatch("lock poisoned".to_string()))?;
        Ok(map.contains_key(key))
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        validate_key(key)?;
        let mut map = self
            .objects
            .write()
            .map_err(|_| BackendError::IntegrityMismatch("lock poisoned".to_string()))?;
        if map.remove(key).is_none() {
            return Err(BackendError::NotFound(key.to_string()));
        }
        Ok(())
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        Ok(self.get(key)?.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_blocks_traversal() {
        assert!(validate_key("../etc/passwd").is_err());
        assert!(validate_key("/abs/path").is_err());
        assert!(validate_key("a/../b").is_err());
        assert!(validate_key("").is_err());
        assert!(validate_key("a\\b").is_err());
        assert!(validate_key("packs/ab/abcdef").is_ok());
    }

    #[test]
    fn memory_backend_roundtrip_and_range() {
        let b = MemoryBackend::new();
        b.put_atomic("packs/00/test", b"0123456789").expect("put");
        assert!(b.exists("packs/00/test").expect("exists"));
        assert_eq!(b.get_range("packs/00/test", 3, 4).expect("range"), b"3456");
        assert_eq!(b.list("packs/").expect("list"), vec!["packs/00/test"]);
        b.delete("packs/00/test").expect("del");
        assert!(!b.exists("packs/00/test").expect("exists"));
        conformance::run_conformance_suite(&b);
    }

    #[test]
    fn local_backend_passes_conformance_suite() {
        let tmp = std::env::temp_dir().join(format!("kista_local_conf_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let b = LocalBackend::new(tmp.clone());
        b.ensure_root().expect("ensure root");
        conformance::run_conformance_suite(&b);
        let _ = fs::remove_dir_all(&tmp);
    }
}
