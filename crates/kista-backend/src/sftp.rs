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
    fn stat_len(&self, remote_path: &str) -> Result<u64, BackendError>;
}

/// Production transport invoking the system `ssh` binary directly (no shell interpolation,
/// `StrictHostKeyChecking=yes`, `BatchMode=yes`, keepalive enabled).
pub struct SystemSshTransport {
    config: SftpConfig,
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

impl SftpTransport for SystemSshTransport {
    fn mkdir_p(&self, dir: &str) -> Result<(), BackendError> {
        let status = self
            .base_cmd(&format!("mkdir -p -- '{dir}'"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh spawn failed: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(BackendError::PermissionDenied(format!(
                "remote mkdir failed: {dir}"
            )))
        }
    }

    fn write_atomic(&self, remote_path: &str, data: &[u8]) -> Result<(), BackendError> {
        use std::io::Write;
        let tmp_path = format!("{remote_path}.{}.tmp", std::process::id());
        let mut child = self
            .base_cmd(&format!(
                "umask 077 && cat > '{tmp_path}' && mv -f -- '{tmp_path}' '{remote_path}'"
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data)
                .map_err(|e| BackendError::TransientNetwork(format!("ssh stdin write: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh wait failed: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(BackendError::TransientNetwork(format!(
                "remote atomic put failed: {remote_path}"
            )))
        }
    }

    fn read_all(&self, remote_path: &str) -> Result<Vec<u8>, BackendError> {
        let out = self
            .base_cmd(&format!("cat -- '{remote_path}'"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh read failed: {e}")))?;
        if out.status.success() {
            Ok(out.stdout)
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
        let out = self
            .base_cmd(&format!(
                "dd if='{remote_path}' bs=1 skip={offset} count={len} status=none"
            ))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh range failed: {e}")))?;
        if out.status.success() && out.stdout.len() == len {
            Ok(out.stdout)
        } else {
            Err(BackendError::IntegrityMismatch(format!(
                "remote range failed for {remote_path}"
            )))
        }
    }

    fn list_recursive(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let out = self
            .base_cmd(&format!("find '{prefix}' -type f 2>/dev/null || true"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh list failed: {e}")))?;
        if !out.status.success() {
            return Err(BackendError::TransientNetwork(
                "remote list failed".to_string(),
            ));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        Ok(s.lines()
            .filter(|l| !l.is_empty() && !l.ends_with(".tmp"))
            .map(|l| l.to_string())
            .collect())
    }

    fn exists(&self, remote_path: &str) -> Result<bool, BackendError> {
        let status = self
            .base_cmd(&format!("test -e '{remote_path}'"))
            .status()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh exists failed: {e}")))?;
        Ok(status.success())
    }

    fn remove(&self, remote_path: &str) -> Result<(), BackendError> {
        let status = self
            .base_cmd(&format!("rm -f -- '{remote_path}'"))
            .status()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh rm failed: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(BackendError::NotFound(remote_path.to_string()))
        }
    }

    fn stat_len(&self, remote_path: &str) -> Result<u64, BackendError> {
        let out = self
            .base_cmd(&format!("stat -c %s -- '{remote_path}'"))
            .output()
            .map_err(|e| BackendError::TransientNetwork(format!("ssh stat failed: {e}")))?;
        if !out.status.success() {
            return Err(BackendError::NotFound(remote_path.to_string()));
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
}
