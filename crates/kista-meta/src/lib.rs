//! Linux/POSIX metadata, path validation, and process hardening helpers for `kista`.
//!
//! All OS-specific syscall bindings are isolated in this crate via `rustix`.

use std::ffi::OsStr;
use std::fs::Metadata;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub const MAX_NAME_LEN: usize = 255; // Linux NAME_MAX
pub const MAX_MODE: u32 = 0o177777;

#[derive(Debug, Error)]
pub enum MetaError {
    #[error("invalid entry name: {0}")]
    InvalidEntryName(String),
    #[error("invalid Unix mode: {0:#o}")]
    InvalidMode(u32),
    #[error("invalid nanosecond timestamp: {0}")]
    InvalidNsec(u32),
    #[error("repository lock is busy (held by another process)")]
    LockBusy,
    #[error("lock I/O error: {0}")]
    LockIo(#[from] std::io::Error),
}

/// Advisory local repository lock guard backed by Linux `flock(2)`.
pub struct RepoLock {
    _file: std::fs::File,
}

#[cfg(unix)]
pub fn acquire_repo_lock(path: &std::path::Path, exclusive: bool) -> Result<RepoLock, MetaError> {
    use rustix::fs::{flock, FlockOperation};
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    let op = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    flock(&file, op).map_err(|_| MetaError::LockBusy)?;
    Ok(RepoLock { _file: file })
}

#[cfg(not(unix))]
pub fn acquire_repo_lock(path: &std::path::Path, _exclusive: bool) -> Result<RepoLock, MetaError> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    Ok(RepoLock { _file: file })
}

/// Disable core dumps on Linux (`prctl(PR_SET_DUMPABLE, 0)`) to prevent decrypted
/// master keys from ever hitting crash-dump storage. Best-effort no-op on non-Linux.
pub fn disable_core_dumps() {
    #[cfg(target_os = "linux")]
    {
        let _ =
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    }
}

/// Strictly validate a single raw directory entry name (rejects empty, `.`, `..`, `/`, `\0`, `> 255` bytes).
pub fn validate_entry_name(name: &[u8]) -> Result<(), MetaError> {
    if name.is_empty() {
        return Err(MetaError::InvalidEntryName("empty".to_string()));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(MetaError::InvalidEntryName(format!(
            "exceeds NAME_MAX ({})",
            MAX_NAME_LEN
        )));
    }
    if name == b"." || name == b".." {
        return Err(MetaError::InvalidEntryName("dot segment".to_string()));
    }
    if name.contains(&b'/') || name.contains(&0) {
        return Err(MetaError::InvalidEntryName(
            "contains '/' or NUL byte".to_string(),
        ));
    }
    Ok(())
}

/// Convert an `OsStr` to raw Unix bytes losslessly.
pub fn os_str_to_bytes(s: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().as_bytes().to_vec()
    }
}

/// Basic POSIX metadata snapshot (expanded in M2 with xattr, ACL, sparse extents, special nodes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub size: u64,
}

impl FileMeta {
    pub fn from_std(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            Self {
                mode: meta.mode(),
                uid: meta.uid(),
                gid: meta.gid(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec().clamp(0, 999_999_999) as u32,
                size: meta.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                mode: 0o100644,
                uid: 0,
                gid: 0,
                mtime_sec: 0,
                mtime_nsec: 0,
                size: meta.len(),
            }
        }
    }

    pub fn validate(&self) -> Result<(), MetaError> {
        if self.mode > MAX_MODE {
            return Err(MetaError::InvalidMode(self.mode));
        }
        if self.mtime_nsec >= 1_000_000_000 {
            return Err(MetaError::InvalidNsec(self.mtime_nsec));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_name_validation() {
        assert!(validate_entry_name(b"hello.txt").is_ok());
        assert!(validate_entry_name(b"\xff\xfe").is_ok()); // non-UTF-8 allowed!
        assert!(validate_entry_name(b"").is_err());
        assert!(validate_entry_name(b".").is_err());
        assert!(validate_entry_name(b"..").is_err());
        assert!(validate_entry_name(b"a/b").is_err());
        assert!(validate_entry_name(b"a\0b").is_err());
        assert!(validate_entry_name(&vec![b'a'; 256]).is_err());
    }
}
