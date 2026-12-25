//! SFTP storage backend adapter with strict `known_hosts` verification, fingerprint-diff
//! rotation errors, lazy shard directory cache, and atomic temp+rename writes.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::RwLock;

use crate::{validate_key, BackendError, StorageBackend};

#[derive(Debug, Clone)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub remote_root: String,
    pub known_hosts_path: PathBuf,
    pub identity_file: Option<PathBuf>,
    pub keepalive_secs: u32,
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 22,
            user: String::new(),
            remote_root: "/srv/kista".to_string(),
            known_hosts_path: PathBuf::from("~/.ssh/known_hosts"),
            identity_file: None,
            keepalive_secs: 30,
        }
    }
}

/// Strictly verify a remote host key entry against `known_hosts` text.
/// Never auto-accepts unknown keys or silently trusts rotated keys (returns a fingerprint diff).
pub fn verify_known_host(
    known_hosts_contents: &str,
    host: &str,
    key_type: &str,
    presented_key_b64: &str,
) -> Result<(), BackendError> {
    let mut saw_host_mismatch: Option<(String, String)> = None;
    for line in known_hosts_contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hosts_field), Some(kt), Some(key_b64)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let host_matches = hosts_field.split(',').any(|h| h == host);
        if host_matches && kt == key_type {
            if key_b64 == presented_key_b64 {
                return Ok(());
            }
            saw_host_mismatch = Some((key_b64.to_string(), presented_key_b64.to_string()));
        }
    }
    if let Some((expected, got)) = saw_host_mismatch {
        return Err(BackendError::PermissionDenied(format!(
            "SSH host key rotation/mismatch for '{host}' ({key_type}): expected '{expected}', got '{got}'"
        )));
    }
    Err(BackendError::PermissionDenied(format!(
        "SSH host '{host}' ({key_type}) is missing from known_hosts; refusing untrusted connection"
    )))
}

/// Pluggable transport abstraction so `SftpBackend` can run over direct `execve` `/usr/bin/ssh`
/// in production and an in-memory/loopback transport in CI conformance tests.
pub trait SftpTransport: Send + Sync {
    fn mkdir_p(&self, dir: &str) -> Result<(), BackendError>;
    fn write_atomic(&self, remote_path: &str, data: &[u8]) -> Result<(), BackendError>;
    fn read_all(&self, remote_path: &str) -> Result<Vec<u8>, BackendError>;
    fn read_range(
        &self,
        remote_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BackendError>;
    fn list_recursive(&self, prefix: &str) -> Result<Vec<String>, BackendError>;
    fn exists(&self, remote_path: &str) -> Result<bool, BackendError>;
    fn remove(&self, remote_path: &str) -> Result<(), BackendError>;
    /// Last-modified time in Unix seconds, when the server can tell.
    fn stat_mtime(&self, _remote_path: &str) -> Result<Option<u64>, BackendError> {
        Ok(None)
    }
    fn stat_len(&self, remote_path: &str) -> Result<u64, BackendError>;
}

/// Production transport invoking the system `ssh` binary directly (no shell interpolation,
/// `StrictHostKeyChecking=yes`, `BatchMode=yes`, keepalive enabled).
pub struct SystemSshTransport {
    config: SftpConfig,
}

/// POSIX single-quote escaping: wraps in `'...'` and replaces each `'` with `'\''`.
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn validate_remote_root(root: &str) -> Result<(), BackendError> {
    if root.is_empty() || root.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(BackendError::InvalidKey(
            root.to_string(),
            "remote_root is empty or contains control/NUL characters".to_string(),
        ));
    }
    Ok(())
}

impl SystemSshTransport {
    pub fn new(config: SftpConfig) -> Self {
        Self { config }
    }

    fn base_cmd(&self, remote_argv: &str) -> Command {
        let mut cmd = Command::new("ssh");
        cmd.arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg("ConnectTimeout=15")
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                self.config.known_hosts_path.display()
            ))
            .arg("-o")
            .arg(format!(
                "ServerAliveInterval={}",
                self.config.keepalive_secs
            ))
            .arg("-p")
            .arg(self.config.port.to_string());
        if let Some(id) = &self.config.identity_file {
            cmd.arg("-o").arg("IdentitiesOnly=yes").arg("-i").arg(id);
        }
        let target = if self.config.user.is_empty() {
            self.config.host.clone()
        } else {
            format!("{}@{}", self.config.user, self.config.host)
        };
        cmd.arg(target).arg(remote_argv);
        cmd
    }
}

fn check_ssh_transport_err(
    status: std::process::ExitStatus,
    stderr: &[u8],
    ctx: &str,
) -> BackendError {
    let msg = String::from_utf8_lossy(stderr);
    let trimmed = msg.trim();
    if status.code() == Some(255) {
        BackendError::TransientNetwork(format!(
            "ssh transport/auth error (exit 255) during {ctx}: {trimmed}"
        ))
    } else if trimmed.is_empty() {
        BackendError::TransientNetwork(format!("ssh command failed ({status}) during {ctx}"))
    } else {
        BackendError::TransientNetwork(format!(
            "ssh command failed ({status}) during {ctx}: {trimmed}"
        ))
    }
}

impl SftpTransport for SystemSshTransport {
    fn mkdir_p(&self, dir: &str) -> Result<(), BackendError> {
        let qdir = shell_quote(dir);
        let out = self
            .base_cmd(&format!("mkdir -p -- {qdir}"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh spawn failed: {e}")))?;
        if out.status.success() {
            Ok(())
        } else if out.status.code() == Some(255) {
            Err(check_ssh_transport_err(out.status, &out.stderr, dir))
        } else {
            Err(BackendError::PermissionDenied(format!(
                "remote mkdir failed: {dir}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    fn write_atomic(&self, remote_path: &str, data: &[u8]) -> Result<(), BackendError> {
        use std::io::{Read, Write};
        let tmp_path = format!("{remote_path}.{}.tmp", std::process::id());
        let qtmp = shell_quote(&tmp_path);
        let qdest = shell_quote(remote_path);
        let mut child = self
            .base_cmd(&format!(
                "umask 077 && cat > {qtmp} && mv -f -- {qtmp} {qdest}"
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh spawn failed: {e}")))?;

        let stderr_handle = child.stderr.take().map(|mut err_pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err_pipe.by_ref().take(64 * 1024).read_to_end(&mut buf);
                buf
            })
        });

        let write_err = child
            .stdin
            .take()
            .and_then(|mut stdin| stdin.write_all(data).err());
        let status = child
            .wait()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh wait failed: {e}")))?;
        let stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        if let Some(e) = write_err {
            return Err(BackendError::TransientNetwork(format!(
                "ssh stdin write failed for {remote_path}: {e}; stderr={}",
                String::from_utf8_lossy(&stderr).trim()
            )));
        }
        if status.success() {
            Ok(())
        } else {
            Err(check_ssh_transport_err(status, &stderr, remote_path))
        }
    }

    fn read_all(&self, remote_path: &str) -> Result<Vec<u8>, BackendError> {
        let qpath = shell_quote(remote_path);
        let out = self
            .base_cmd(&format!("cat -- {qpath}"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh read failed: {e}")))?;
        if out.status.success() {
            Ok(out.stdout)
        } else if out.status.code() == Some(255) {
            Err(check_ssh_transport_err(
                out.status,
                &out.stderr,
                remote_path,
            ))
        } else {
            Err(BackendError::NotFound(remote_path.to_string()))
        }
    }

    fn read_range(
        &self,
        remote_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BackendError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let qpath = shell_quote(remote_path);
        let start_1based = offset
            .checked_add(1)
            .ok_or_else(|| BackendError::IntegrityMismatch("range offset overflow".to_string()))?;
        let out = self
            .base_cmd(&format!(
                "tail -c +{start_1based} -- {qpath} | head -c {len}"
            ))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh range failed: {e}")))?;
        if out.status.code() == Some(255) {
            return Err(check_ssh_transport_err(
                out.status,
                &out.stderr,
                remote_path,
            ));
        }
        if out.status.success() && out.stdout.len() == len {
            Ok(out.stdout)
        } else {
            Err(BackendError::IntegrityMismatch(format!(
                "remote range failed for {remote_path} (got {} of {len} bytes)",
                out.stdout.len()
            )))
        }
    }

    fn list_recursive(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let qprefix = shell_quote(prefix);
        let out = self
            .base_cmd(&format!(
                "if test -d {qprefix}; then find {qprefix} -type f; fi"
            ))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh list failed: {e}")))?;
        if !out.status.success() {
            return Err(check_ssh_transport_err(out.status, &out.stderr, prefix));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        Ok(s.lines()
            .filter(|l| !l.is_empty() && !l.ends_with(".tmp"))
            .map(|l| l.to_string())
            .collect())
    }

    fn exists(&self, remote_path: &str) -> Result<bool, BackendError> {
        let qpath = shell_quote(remote_path);
        let out = self
            .base_cmd(&format!("test -e {qpath}"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh exists failed: {e}")))?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            Some(255) | None => Err(check_ssh_transport_err(
                out.status,
                &out.stderr,
                remote_path,
            )),
            _ => Err(check_ssh_transport_err(
                out.status,
                &out.stderr,
                remote_path,
            )),
        }
    }

    fn remove(&self, remote_path: &str) -> Result<(), BackendError> {
        let qpath = shell_quote(remote_path);
        let out = self
            .base_cmd(&format!("rm -f -- {qpath}"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh rm failed: {e}")))?;
        if out.status.success() {
            Ok(())
        } else if out.status.code() == Some(255) {
            Err(check_ssh_transport_err(
                out.status,
                &out.stderr,
                remote_path,
            ))
        } else {
            Err(BackendError::NotFound(remote_path.to_string()))
        }
    }

    fn stat_mtime(&self, remote_path: &str) -> Result<Option<u64>, BackendError> {
        let qpath = shell_quote(remote_path);
        let out = self
            .base_cmd(&format!("stat -c %Y -- {qpath}"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh stat failed: {e}")))?;
        if out.status.code() == Some(255) {
            return Err(check_ssh_transport_err(
                out.status,
                &out.stderr,
                remote_path,
            ));
        }
        Ok(out
            .status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().parse().ok())
            .flatten())
    }

    fn stat_len(&self, remote_path: &str) -> Result<u64, BackendError> {
        let qpath = shell_quote(remote_path);
        let out = self
            .base_cmd(&format!("stat -c %s -- {qpath}"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh stat failed: {e}")))?;
        if !out.status.success() {
            return if out.status.code() == Some(255) {
                Err(check_ssh_transport_err(
                    out.status,
                    &out.stderr,
                    remote_path,
                ))
            } else {
                Err(BackendError::NotFound(remote_path.to_string()))
            };
        }
        let s = String::from_utf8_lossy(&out.stdout);
        s.trim()
            .parse::<u64>()
            .map_err(|_| BackendError::IntegrityMismatch("invalid stat output".to_string()))
    }
}

pub struct SftpBackend<T: SftpTransport> {
    remote_root: String,
    transport: T,
    known_dirs: RwLock<BTreeSet<String>>,
}

impl<T: SftpTransport> SftpBackend<T> {
    pub fn new(remote_root: String, transport: T) -> Self {
        Self {
            remote_root: remote_root.trim_end_matches('/').to_string(),
            transport,
            known_dirs: RwLock::new(BTreeSet::new()),
        }
    }

    fn full_path(&self, key: &str) -> Result<String, BackendError> {
        validate_remote_root(&self.remote_root)?;
        validate_key(key)?;
        Ok(format!("{}/{key}", self.remote_root))
    }

    fn ensure_parent_cached(&self, key: &str) -> Result<(), BackendError> {
        let Some((parent, _)) = key.rsplit_once('/') else {
            return Ok(());
        };
        if let Ok(guard) = self.known_dirs.read() {
            if guard.contains(parent) {
                return Ok(());
            }
        }
        let remote_dir = format!("{}/{parent}", self.remote_root);
        self.transport.mkdir_p(&remote_dir)?;
        if let Ok(mut guard) = self.known_dirs.write() {
            guard.insert(parent.to_string());
        }
        Ok(())
    }
}

impl<T: SftpTransport> StorageBackend for SftpBackend<T> {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        let full = self.full_path(key)?;
        self.ensure_parent_cached(key)?;
        self.transport.write_atomic(&full, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        let full = self.full_path(key)?;
        self.transport.read_all(&full)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        let full = self.full_path(key)?;
        self.transport.read_range(&full, offset, len)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let trimmed = prefix.trim_end_matches('/');
        if !trimmed.is_empty() {
            validate_key(trimmed)?;
        }
        let full_prefix = if trimmed.is_empty() {
            self.remote_root.clone()
        } else {
            format!("{}/{trimmed}", self.remote_root)
        };
        let root_slash = format!("{}/", self.remote_root);
        let raw = self.transport.list_recursive(&full_prefix)?;
        let mut out: Vec<String> = raw
            .into_iter()
            .filter_map(|p| p.strip_prefix(&root_slash).map(|s| s.to_string()))
            .filter(|k| k.starts_with(prefix))
            .collect();
        out.sort();
        Ok(out)
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        let full = self.full_path(key)?;
        self.transport.exists(&full)
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        let full = self.full_path(key)?;
        self.transport.remove(&full)
    }

    fn mtime_unix_secs(&self, key: &str) -> Result<Option<u64>, BackendError> {
        let full = self.full_path(key)?;
        self.transport.stat_mtime(&full)
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        let full = self.full_path(key)?;
        self.transport.stat_len(&full)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::run_conformance_suite;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MockSftpTransport {
        files: RwLock<BTreeMap<String, Vec<u8>>>,
    }

    impl SftpTransport for MockSftpTransport {
        fn mkdir_p(&self, _dir: &str) -> Result<(), BackendError> {
            Ok(())
        }
        fn write_atomic(&self, remote_path: &str, data: &[u8]) -> Result<(), BackendError> {
            self.files
                .write()
                .expect("write")
                .insert(remote_path.to_string(), data.to_vec());
            Ok(())
        }
        fn read_all(&self, remote_path: &str) -> Result<Vec<u8>, BackendError> {
            self.files
                .read()
                .expect("read")
                .get(remote_path)
                .cloned()
                .ok_or_else(|| BackendError::NotFound(remote_path.to_string()))
        }
        fn read_range(
            &self,
            remote_path: &str,
            offset: u64,
            len: usize,
        ) -> Result<Vec<u8>, BackendError> {
            let v = self.read_all(remote_path)?;
            let s = offset as usize;
            Ok(v[s..s + len].to_vec())
        }
        fn list_recursive(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
            Ok(self
                .files
                .read()
                .expect("read")
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
        fn exists(&self, remote_path: &str) -> Result<bool, BackendError> {
            Ok(self.files.read().expect("read").contains_key(remote_path))
        }
        fn remove(&self, remote_path: &str) -> Result<(), BackendError> {
            self.files.write().expect("write").remove(remote_path);
            Ok(())
        }
        fn stat_len(&self, remote_path: &str) -> Result<u64, BackendError> {
            Ok(self.read_all(remote_path)?.len() as u64)
        }
    }

    #[test]
    fn sftp_known_hosts_strict_and_rotation_diff() {
        let kh = "backup.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExpectedKey\n";
        assert!(verify_known_host(
            kh,
            "backup.example.org",
            "ssh-ed25519",
            "AAAAC3NzaC1lZDI1NTE5AAAAIExpectedKey"
        )
        .is_ok());

        let err = verify_known_host(
            kh,
            "backup.example.org",
            "ssh-ed25519",
            "AAAAC3NzaC1lZDI1NTE5AAAAIRotatedKey",
        )
        .expect_err("must reject rotated key");
        let msg = err.to_string();
        assert!(msg.contains("AAAAC3NzaC1lZDI1NTE5AAAAIExpectedKey"));
        assert!(msg.contains("AAAAC3NzaC1lZDI1NTE5AAAAIRotatedKey"));

        assert!(verify_known_host(kh, "unknown.host", "ssh-ed25519", "AAA").is_err());
    }

    #[test]
    fn sftp_backend_passes_conformance_suite() {
        let backend = SftpBackend::new("/srv/kista".to_string(), MockSftpTransport::default());
        run_conformance_suite(&backend);
    }

    #[test]
    fn sftp_shell_quote_and_key_injection_rejected() {
        assert_eq!(shell_quote("/srv/kista's;id"), "'/srv/kista'\\''s;id'");
        assert_eq!(shell_quote("$(whoami)"), "'$(whoami)'");
        assert!(validate_key("packs/aa/bb'cc").is_err());
        assert!(validate_key("packs/aa/$(id)").is_err());
        assert!(validate_key("packs/aa/bb;rm -rf /").is_err());
        assert!(validate_key("packs/aa/bb cc").is_err());
    }
}
