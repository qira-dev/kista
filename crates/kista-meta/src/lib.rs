//! Linux/POSIX metadata, path validation, xattr/ACL, sparse extents, direct execve hooks,
//! and process hardening helpers for `kista`.
//!
//! All OS-specific syscall bindings are isolated in this crate via `rustix`.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};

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
    #[error("hook failed: {0}")]
    HookFailed(String),
    #[error("metadata error: {0}")]
    Metadata(String),
}

/// Canonical filesystem entry type stored in snapshot manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryKind {
    Regular = 0,
    Directory = 1,
    Symlink = 2,
    Fifo = 3,
    Socket = 4,
    BlockDevice = 5,
    CharDevice = 6,
}

impl EntryKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Directory,
            2 => Self::Symlink,
            3 => Self::Fifo,
            4 => Self::Socket,
            5 => Self::BlockDevice,
            6 => Self::CharDevice,
            _ => Self::Regular,
        }
    }

    pub fn from_metadata(meta: &Metadata) -> Self {
        let ft = meta.file_type();
        if ft.is_dir() {
            return Self::Directory;
        }
        if ft.is_symlink() {
            return Self::Symlink;
        }
        #[cfg(unix)]
        {
            if ft.is_fifo() {
                return Self::Fifo;
            }
            if ft.is_socket() {
                return Self::Socket;
            }
            if ft.is_block_device() {
                return Self::BlockDevice;
            }
            if ft.is_char_device() {
                return Self::CharDevice;
            }
        }
        Self::Regular
    }
}

/// Data extent inside a sparse file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseExtent {
    pub offset: u64,
    pub len: u64,
}

/// Advisory local repository lock guard backed by Linux `flock(2)`.
pub struct RepoLock {
    _file: File,
}

#[cfg(unix)]
pub fn acquire_repo_lock(path: &Path, exclusive: bool) -> Result<RepoLock, MetaError> {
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
pub fn acquire_repo_lock(path: &Path, _exclusive: bool) -> Result<RepoLock, MetaError> {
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

/// Open a regular file safely with `O_NOFOLLOW | O_CLOEXEC`, preferring `O_NOATIME`
/// and cleanly falling back if the caller does not own the file (`EPERM`).
#[cfg(unix)]
pub fn open_nofollow_read(path: &Path) -> Result<File, std::io::Error> {
    use rustix::fs::{open, Mode, OFlags};
    let base = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(target_os = "linux")]
    {
        if let Ok(fd) = open(path, base | OFlags::NOATIME, Mode::empty()) {
            return Ok(File::from(fd));
        }
    }
    let fd = open(path, base, Mode::empty())?;
    Ok(File::from(fd))
}

#[cfg(not(unix))]
pub fn open_nofollow_read(path: &Path) -> Result<File, std::io::Error> {
    File::open(path)
}

/// Detect Linux pseudo/virtual filesystems (`/proc`, `/sys`, `/dev/pts`, `cgroup2`, `debugfs`,
/// `tracefs`, `securityfs`) via `statfs(2)` so backups never hang on synthetic kernel files.
#[cfg(target_os = "linux")]
pub fn is_virtual_fs(path: &Path) -> bool {
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    const SYSFS_MAGIC: i64 = 0x6265_6572;
    const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
    const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
    const DEBUGFS_MAGIC: i64 = 0x6462_6720;
    const TRACEFS_MAGIC: i64 = 0x7472_6163;
    const SECURITYFS_MAGIC: i64 = 0x7363_6673;

    let Ok(stat) = rustix::fs::statfs(path) else {
        return false;
    };
    let f_type = stat.f_type;
    matches!(
        f_type,
        PROC_SUPER_MAGIC
            | SYSFS_MAGIC
            | DEVPTS_SUPER_MAGIC
            | CGROUP2_SUPER_MAGIC
            | DEBUGFS_MAGIC
            | TRACEFS_MAGIC
            | SECURITYFS_MAGIC
    )
}

#[cfg(not(target_os = "linux"))]
pub fn is_virtual_fs(_path: &Path) -> bool {
    false
}

/// Detect sparse data extents using Linux `SEEK_DATA` / `SEEK_HOLE`.
/// Always falls back cleanly to a single dense extent `[0, file_size)` when unsupported.
#[cfg(target_os = "linux")]
pub fn detect_sparse_extents(file: &File, file_size: u64) -> Vec<SparseExtent> {
    use rustix::fs::{seek, SeekFrom};
    if file_size == 0 {
        return Vec::new();
    }
    let mut extents = Vec::new();
    let mut pos = 0u64;
    while pos < file_size {
        let data_start = match seek(file, SeekFrom::Data(pos)) {
            Ok(off) => off.min(file_size),
            Err(rustix::io::Errno::NXIO) => break, // rest of file is a hole
            Err(_) => {
                // Filesystem doesn't support SEEK_DATA/SEEK_HOLE — rewind to 0 and treat as dense.
                let _ = seek(file, SeekFrom::Start(0));
                return vec![SparseExtent {
                    offset: 0,
                    len: file_size,
                }];
            }
        };
        if data_start >= file_size {
            break;
        }
        let data_end = match seek(file, SeekFrom::Hole(data_start)) {
            Ok(off) => off.min(file_size),
            Err(_) => file_size,
        };
        if data_end <= data_start {
            // Guard against misbehaving filesystems returning non-advancing SEEK_HOLE.
            break;
        }
        extents.push(SparseExtent {
            offset: data_start,
            len: data_end - data_start,
        });
        pos = data_end;
    }
    let _ = seek(file, SeekFrom::Start(0));
    extents
}

#[cfg(not(target_os = "linux"))]
pub fn detect_sparse_extents(_file: &File, file_size: u64) -> Vec<SparseExtent> {
    if file_size == 0 {
        Vec::new()
    } else {
        vec![SparseExtent {
            offset: 0,
            len: file_size,
        }]
    }
}

/// Read all extended attributes (including Linux POSIX ACL xattrs) without following symlinks.
#[cfg(target_os = "linux")]
pub fn read_xattrs(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    use rustix::fs::{lgetxattr, llistxattr};
    let mut names_buf = vec![0u8; 4096];
    let list_len = match llistxattr(path, &mut names_buf) {
        Ok(n) => n,
        Err(rustix::io::Errno::RANGE) => {
            names_buf.resize(65536, 0);
            match llistxattr(path, &mut names_buf) {
                Ok(n) => n,
                Err(_) => return Vec::new(),
            }
        }
        Err(_) => return Vec::new(),
    };
    if list_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_name in names_buf[..list_len].split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        let mut c_name = raw_name.to_vec();
        c_name.push(0);
        let Ok(cstr) = std::ffi::CStr::from_bytes_with_nul(&c_name) else {
            continue;
        };
        let mut val_buf = vec![0u8; 4096];
        match lgetxattr(path, cstr, &mut val_buf) {
            Ok(n) => {
                val_buf.truncate(n);
                out.push((raw_name.to_vec(), val_buf));
            }
            Err(rustix::io::Errno::RANGE) => {
                val_buf.resize(65536, 0);
                if let Ok(n) = lgetxattr(path, cstr, &mut val_buf) {
                    val_buf.truncate(n);
                    out.push((raw_name.to_vec(), val_buf));
                }
            }
            Err(_) => {}
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[cfg(not(target_os = "linux"))]
pub fn read_xattrs(_path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    Vec::new()
}

/// Apply ownership, mode, and extended attributes strictly in **`chown -> chmod -> xattr`** order
/// (Linux clears `setuid`/`setgid` bits on `chown`, and xattrs/ACLs may depend on final ownership).
#[cfg(unix)]
pub fn restore_ownership_mode_xattr(
    path: &Path,
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: &[(Vec<u8>, Vec<u8>)],
    is_symlink: bool,
    allow_lossy: bool,
) -> Result<(), MetaError> {
    use rustix::fs::{chownat, AtFlags, Gid, Mode, Uid, CWD};
    // 1. chown first (do not follow symlinks)
    let chown_res = chownat(
        CWD,
        path,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    );
    if let Err(e) = chown_res {
        if !allow_lossy {
            return Err(MetaError::Metadata(format!(
                "chown '{}' failed: {e}",
                path.display()
            )));
        }
    }
    // 2. chmod second (symlinks do not carry independent POSIX mode on Linux;
    //    open with O_NOFOLLOW + fchmod avoids Linux fchmodat(AT_SYMLINK_NOFOLLOW) EOPNOTSUPP).
    if !is_symlink {
        use rustix::fs::{fchmod, openat, OFlags};
        let chmod_res = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .and_then(|fd| fchmod(&fd, Mode::from_raw_mode((mode & 0o7777) as _)));
        if let Err(e) = chmod_res {
            if !allow_lossy {
                return Err(MetaError::Metadata(format!(
                    "chmod '{}' failed: {e}",
                    path.display()
                )));
            }
        }
    }
    // 3. xattrs last (includes POSIX ACL xattrs)
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{lsetxattr, XattrFlags};
        for (k, v) in xattrs {
            let mut c_name = k.clone();
            c_name.push(0);
            let Ok(cstr) = std::ffi::CStr::from_bytes_with_nul(&c_name) else {
                continue;
            };
            if let Err(e) = lsetxattr(path, cstr, v, XattrFlags::empty()) {
                if !allow_lossy {
                    return Err(MetaError::Metadata(format!(
                        "setxattr '{}' failed: {e}",
                        path.display()
                    )));
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = xattrs;
    Ok(())
}

#[cfg(not(unix))]
pub fn restore_ownership_mode_xattr(
    _path: &Path,
    _uid: u32,
    _gid: u32,
    _mode: u32,
    _xattrs: &[(Vec<u8>, Vec<u8>)],
    _is_symlink: bool,
    _allow_lossy: bool,
) -> Result<(), MetaError> {
    Ok(())
}

/// Set nanosecond-precision `atime` and `mtime` without following symlinks.
#[cfg(unix)]
pub fn set_file_times_ns(
    path: &Path,
    atime_sec: i64,
    atime_nsec: u32,
    mtime_sec: i64,
    mtime_nsec: u32,
    allow_lossy: bool,
) -> Result<(), MetaError> {
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};
    let times = Timestamps {
        last_access: Timespec {
            tv_sec: atime_sec,
            tv_nsec: atime_nsec.min(999_999_999) as _,
        },
        last_modification: Timespec {
            tv_sec: mtime_sec,
            tv_nsec: mtime_nsec.min(999_999_999) as _,
        },
    };
    if let Err(e) = utimensat(CWD, path, &times, AtFlags::SYMLINK_NOFOLLOW) {
        if !allow_lossy {
            return Err(MetaError::Metadata(format!(
                "utimensat '{}' failed: {e}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn set_file_times_ns(
    _path: &Path,
    _atime_sec: i64,
    _atime_nsec: u32,
    _mtime_sec: i64,
    _mtime_nsec: u32,
    _allow_lossy: bool,
) -> Result<(), MetaError> {
    Ok(())
}

/// Create a FIFO (named pipe) at `path` for metadata-only restore.
#[cfg(unix)]
pub fn create_fifo(path: &Path, mode: u32) -> Result<(), MetaError> {
    use rustix::fs::{mknodat, FileType, Mode, CWD};
    mknodat(
        CWD,
        path,
        FileType::Fifo,
        Mode::from_raw_mode((mode & 0o777) as _),
        0,
    )
    .map_err(|e| MetaError::Metadata(format!("mknod fifo '{}' failed: {e}", path.display())))
}

#[cfg(not(unix))]
pub fn create_fifo(_path: &Path, _mode: u32) -> Result<(), MetaError> {
    Ok(())
}

/// Execute a pre/post backup hook directly (no shell interpolation!) with a strict
/// environment allowlist (zero secret leakage) and process-group timeout termination.
pub fn run_hook_execve(
    argv: &[String],
    timeout: Duration,
    extra_env: &[(&str, &str)],
) -> Result<(), MetaError> {
    let Some((prog, args)) = argv.split_first() else {
        return Ok(());
    };
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env_clear();

    // Strict allowlist: never leak KISTA_*, AWS_*, S3_*, SSH_*, WEBDAV_*, or other secrets.
    for var in ["PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR"] {
        if let Ok(val) = std::env::var(var) {
            cmd.env(var, val);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| MetaError::HookFailed(format!("spawn '{prog}': {e}")))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(MetaError::HookFailed(format!(
                    "'{prog}' exited with status {status}"
                )));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    #[cfg(unix)]
                    {
                        if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                            let _ = rustix::process::kill_process_group(
                                pid,
                                rustix::process::Signal::TERM,
                            );
                            std::thread::sleep(Duration::from_millis(200));
                            let _ = rustix::process::kill_process_group(
                                pid,
                                rustix::process::Signal::KILL,
                            );
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(MetaError::HookFailed(format!(
                        "'{prog}' timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(MetaError::HookFailed(format!("wait '{prog}': {e}"))),
        }
    }
}

#[cfg(test)]
mod v55_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn cachedir_tag_requires_exact_43_byte_signature() {
        let base = std::env::temp_dir().join(format!("kista-ctag-{}", std::process::id()));
        let valid_dir = base.join("valid");
        let spoof_dir = base.join("spoof");
        let empty_dir = base.join("empty");
        fs::create_dir_all(&valid_dir).unwrap();
        fs::create_dir_all(&spoof_dir).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();

        fs::write(
            valid_dir.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n# cache\n",
        )
        .unwrap();
        fs::write(spoof_dir.join("CACHEDIR.TAG"), b"Signature: deadbeef").unwrap();
        fs::write(empty_dir.join("CACHEDIR.TAG"), b"").unwrap();

        assert!(is_valid_cachedir_tag(&valid_dir));
        assert!(!is_valid_cachedir_tag(&spoof_dir));
        assert!(!is_valid_cachedir_tag(&empty_dir));
        assert!(!is_valid_cachedir_tag(&base));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gitignore_glob_negation_and_include_override() {
        let excludes = vec![
            "target/".to_string(),
            "**/*.log".to_string(),
            "!important.log".to_string(),
        ];
        assert!(match_exclude_rule(b"app/target/debug/bin", false, &excludes, &[]).is_some());
        assert!(match_exclude_rule(b"a/b/c.log", false, &excludes, &[]).is_some());
        assert!(match_exclude_rule(b"a/b/important.log", false, &excludes, &[]).is_none());
        assert!(match_exclude_rule(
            b"app/target/keep.bin",
            false,
            &excludes,
            &["**/keep.bin".to_string()]
        )
        .is_none());
    }

    #[test]
    fn presets_are_strictly_known_and_safe() {
        for name in KNOWN_EXCLUDE_PRESETS {
            let pats = exclude_preset_patterns(name).expect("known preset");
            assert!(!pats.is_empty());
        }
        assert!(exclude_preset_patterns("browser-profiles").is_none());
    }

    #[test]
    fn config_perm_guard_rejects_world_or_group_writable() {
        let p = std::env::temp_dir().join(format!("kista-perm-{}.toml", std::process::id()));
        fs::write(&p, "version = 1\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(verify_config_safe_for_hook(&p).is_ok());

        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_config_safe_for_hook(&p).is_ok());

        fs::set_permissions(&p, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(verify_config_safe_for_hook(&p).is_err());

        fs::set_permissions(&p, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(verify_config_safe_for_hook(&p).is_err());

        let _ = fs::remove_file(&p);
    }
}

/// Canonical default exclude patterns for Linux system backups.
pub fn default_excludes() -> Vec<String> {
    vec![
        ".cache".to_string(),
        "lost+found".to_string(),
        ".kista-tmp".to_string(),
    ]
}

/// Official Bryan Ford `CACHEDIR.TAG` 43-byte magic header signature.
pub const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Supported opt-in exclude preset names (strictly regenerable build/cache/OS-junk only).
pub const KNOWN_EXCLUDE_PRESETS: &[&str] = &["rust", "node", "python", "go", "java", "os-junk"];

/// Return the exclude patterns for a named opt-in preset, or `None` if unknown.
/// Presets NEVER include user data folders, browser profiles, or database/container volumes.
pub fn exclude_preset_patterns(name: &str) -> Option<&'static [&'static str]> {
    match name.trim().to_ascii_lowercase().as_str() {
        "rust" => Some(&["target/"]),
        "node" => Some(&["node_modules/", ".next/", ".nuxt/", ".pnpm-store/"]),
        "python" => Some(&[
            "__pycache__/",
            "*.pyc",
            ".pytest_cache/",
            ".mypy_cache/",
            ".ruff_cache/",
            ".venv/",
        ]),
        "go" => Some(&["pkg/mod/"]),
        "java" => Some(&[".gradle/", "build/", "target/", "*.class"]),
        "os-junk" => Some(&[
            ".DS_Store",
            "Thumbs.db",
            "desktop.ini",
            "*.swp",
            "*.tmp",
            "*~",
        ]),
        _ => None,
    }
}

/// Strictly verify that `dir/CACHEDIR.TAG` exists (not a symlink) and begins with the
/// exact 43-byte official `CACHEDIR.TAG` magic signature.
pub fn is_valid_cachedir_tag(dir: &Path) -> bool {
    use std::io::Read;
    let tag_path = dir.join("CACHEDIR.TAG");
    let Ok(mut file) = open_nofollow_read(&tag_path) else {
        return false;
    };
    let mut header = [0u8; 43];
    if file.read_exact(&mut header).is_err() {
        return false;
    }
    header == CACHEDIR_TAG_SIGNATURE
}

/// Verify that a config file is safe for loading a `post_backup_hook`:
/// owned by the current effective user and not group/world-writable (`mode & 0o022 == 0`).
pub fn verify_config_safe_for_hook(path: &Path) -> Result<(), MetaError> {
    #[cfg(unix)]
    {
        let meta = std::fs::metadata(path)?;
        let mode = meta.mode() & 0o777;
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(MetaError::HookFailed(format!(
                "refusing post_backup_hook: '{}' is owned by uid {}, expected {euid}",
                path.display(),
                meta.uid()
            )));
        }
        if mode & 0o022 != 0 {
            return Err(MetaError::HookFailed(format!(
                "refusing post_backup_hook: '{}' is group/world-writable (mode {mode:#o})",
                path.display()
            )));
        }
    }
    let _ = path;
    Ok(())
}

/// Match a single glob pattern against a text segment (`*` matches any chars except `/`,
/// `**` matches across `/`, `?` matches any single char except `/`).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_p: Option<(usize, usize)> = None;
    let mut star_d: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
            pi += 2;
            if pi < p.len() && p[pi] == '/' {
                pi += 1;
            }
            star_d = Some((pi, ti));
            star_p = None;
        } else if pi < p.len() && (p[pi] == '?' && t[ti] != '/' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            pi += 1;
            star_p = Some((pi, ti));
        } else if let Some((sp, st)) = star_p {
            if t[st] == '/' {
                if let Some((dp, dt)) = star_d {
                    star_d = Some((dp, dt + 1));
                    pi = dp;
                    ti = dt + 1;
                    star_p = None;
                } else {
                    return false;
                }
            } else {
                star_p = Some((sp, st + 1));
                pi = sp;
                ti = st + 1;
            }
        } else if let Some((dp, dt)) = star_d {
            star_d = Some((dp, dt + 1));
            pi = dp;
            ti = dt + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
        if pi < p.len() && p[pi] == '/' {
            pi += 1;
        }
    }
    pi == p.len()
}

/// Match a single gitignore-style relative rule against `rel_path` (slash-separated).
fn single_rule_matches(raw_rule: &str, rel_path: &str, is_dir: bool) -> bool {
    let rule = raw_rule.trim();
    if rule.is_empty() || rule.starts_with('#') {
        return false;
    }
    let dir_only = rule.ends_with('/');
    let pat = rule.trim_start_matches('/').trim_end_matches('/');
    if pat.is_empty() {
        return false;
    }
    if pat.contains('/') {
        if glob_match(pat, rel_path) {
            return !dir_only || is_dir;
        }
        // Check if any ancestor directory matched the rule (so children are also excluded).
        let mut idx = 0usize;
        while let Some(pos) = rel_path[idx..].find('/') {
            let prefix = &rel_path[..idx + pos];
            if glob_match(pat, prefix) {
                return true;
            }
            idx += pos + 1;
        }
        return false;
    }
    // Unanchored pattern: match any path segment (or directory ancestor segment).
    let segments: Vec<&str> = rel_path.split('/').collect();
    for (i, seg) in segments.iter().enumerate() {
        if glob_match(pat, seg) {
            let seg_is_dir = is_dir || i + 1 < segments.len();
            if !dir_only || seg_is_dir {
                return true;
            }
        }
    }
    false
}

/// Evaluate `.gitignore`-style `excludes` (supporting `!pattern` negation) and explicit
/// `includes` overrides. Returns `Some(winning_pattern)` if the path should be excluded.
pub fn match_exclude_rule(
    rel_path: &[u8],
    is_dir: bool,
    excludes: &[String],
    includes: &[String],
) -> Option<String> {
    if excludes.is_empty() {
        return None;
    }
    let lossy = String::from_utf8_lossy(rel_path);
    let mut matched: Option<String> = None;
    for pat in excludes {
        let trimmed = pat.trim();
        if let Some(neg) = trimmed.strip_prefix('!') {
            if single_rule_matches(neg, &lossy, is_dir) {
                matched = None;
            }
        } else if single_rule_matches(trimmed, &lossy, is_dir) {
            matched = Some(trimmed.to_string());
        }
    }
    if matched.is_some() {
        for inc in includes {
            if single_rule_matches(inc, &lossy, is_dir) {
                return None;
            }
        }
    }
    matched
}

/// Match a relative path (slash-separated raw bytes) against `.gitignore`-style excludes.
pub fn matches_exclude(rel_path: &[u8], excludes: &[String]) -> bool {
    match_exclude_rule(rel_path, false, excludes, &[]).is_some()
}

/// Full POSIX metadata snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    pub kind: EntryKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub atime_sec: i64,
    pub atime_nsec: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub size: u64,
}

impl FileMeta {
    pub fn from_std(meta: &Metadata) -> Self {
        let kind = EntryKind::from_metadata(meta);
        #[cfg(unix)]
        {
            let rdev = meta.rdev();
            let major = ((rdev >> 8) & 0xfff) as u32 | ((rdev >> 32) & !0xfff) as u32;
            let minor = (rdev & 0xff) as u32 | ((rdev >> 12) & !0xff) as u32;
            Self {
                kind,
                mode: meta.mode(),
                uid: meta.uid(),
                gid: meta.gid(),
                dev: meta.dev(),
                ino: meta.ino(),
                nlink: meta.nlink(),
                rdev_major: major,
                rdev_minor: minor,
                atime_sec: meta.atime(),
                atime_nsec: meta.atime_nsec().clamp(0, 999_999_999) as u32,
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec().clamp(0, 999_999_999) as u32,
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec().clamp(0, 999_999_999) as u32,
                size: meta.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                kind,
                mode: 0o100644,
                uid: 0,
                gid: 0,
                dev: 0,
                ino: 0,
                nlink: 1,
                rdev_major: 0,
                rdev_minor: 0,
                atime_sec: 0,
                atime_nsec: 0,
                mtime_sec: 0,
                mtime_nsec: 0,
                ctime_sec: 0,
                ctime_nsec: 0,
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

    #[test]
    fn exclude_matching_works() {
        let ex = vec![".cache".to_string(), "*.tmp".to_string()];
        assert!(matches_exclude(b".cache", &ex));
        assert!(matches_exclude(b"home/user/.cache", &ex));
        assert!(matches_exclude(b"foo/bar.tmp", &ex));
        assert!(!matches_exclude(b"home/user/doc.txt", &ex));
    }

    #[test]
    fn hook_execve_scrubs_secrets_and_times_out() {
        let ok = run_hook_execve(
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test -z \"$KISTA_PASSWORD\"".to_string(),
            ],
            Duration::from_secs(5),
            &[("KISTA_PHASE", "post")],
        );
        assert!(ok.is_ok());

        let timeout = run_hook_execve(
            &["sleep".to_string(), "5".to_string()],
            Duration::from_millis(120),
            &[],
        );
        assert!(timeout.is_err());

        // Strict allowlist blocks AWS_ACCESS_KEY_ID and KISTA_SERVE_TOKEN even when set in parent env.
        std::env::set_var("AWS_ACCESS_KEY_ID", "test-secret-aws");
        std::env::set_var("KISTA_SERVE_TOKEN", "test-secret-serve");
        let env_check = run_hook_execve(
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test -z \"$AWS_ACCESS_KEY_ID\" && test -z \"$KISTA_SERVE_TOKEN\"".to_string(),
            ],
            Duration::from_secs(5),
            &[],
        );
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("KISTA_SERVE_TOKEN");
        assert!(env_check.is_ok());
    }
}
