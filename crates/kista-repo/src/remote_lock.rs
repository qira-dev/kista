//! Multi-host remote repository lock leases, heartbeat refresh (`abort_before_commit`),
//! NTP clock-drift warning, and `--group-by host,path` retention grouping.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use kista_backend::{BackendError, StorageBackend};
use kista_crypto::fill_random;
use serde::{Deserialize, Serialize};

use crate::{cbor_decode, cbor_encode, RepoError, SnapshotManifest};

pub const DEFAULT_LOCK_TTL_SECS: u64 = 1800; // 30 minutes
pub const DEFAULT_NTP_DRIFT_WARN_SECS: i64 = 300; // 5 minutes
pub const MAX_REMOTE_LOCK_BYTES: usize = 64 * 1024; // 64 KiB cap

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteLock {
    pub lock_id: String,
    pub host: String,
    pub pid: u32,
    pub acquired_at_ns: i64,
    pub heartbeat_at_ns: i64,
    pub ttl_secs: u64,
    pub exclusive: bool,
    /// Identifies this boot and process namespace; empty when unknown.
    #[serde(default)]
    pub machine: String,
    /// What holds it, such as `kista backup`.
    #[serde(default)]
    pub command: String,
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn lock_key(lock_id: &str) -> String {
    format!("locks/{lock_id}")
}

/// Two processes share this only when their PIDs mean the same thing: same machine, same
/// boot, same PID namespace. A host name alone would not be enough to call a PID dead.
pub fn machine_id() -> String {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let boot = read("/proc/sys/kernel/random/boot_id");
    let namespace = std::fs::read_link("/proc/self/ns/pid")
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    if boot.trim().is_empty() || namespace.is_empty() {
        String::new()
    } else {
        format!("{} {namespace}", boot.trim())
    }
}

impl RemoteLock {
    pub fn is_expired(&self, current_ns: i64) -> bool {
        let ttl_ns = (self.ttl_secs as i64).saturating_mul(1_000_000_000);
        current_ns.saturating_sub(self.heartbeat_at_ns) > ttl_ns
    }

    /// Nobody holds it any more: the lease ran out, or its process on this machine is gone.
    pub fn is_stale(&self, current_ns: i64) -> bool {
        self.is_expired(current_ns)
            || (!self.machine.is_empty()
                && self.machine == machine_id()
                && !std::path::Path::new(&format!("/proc/{}", self.pid)).exists())
    }
}

/// Every lock object in the repository, stale ones included. A corrupt or oversized lock is
/// an error: nobody can tell what it protects.
pub fn list_remote_locks<B: StorageBackend>(backend: &B) -> Result<Vec<RemoteLock>, RepoError> {
    let mut locks = Vec::new();
    for key in backend.list("locks/")? {
        // `locks/` also holds the local backend's flock file and temporary files.
        let id = key.trim_start_matches("locks/");
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let raw = match backend.get(&key) {
            Ok(raw) => raw,
            // Released between the listing and the read.
            Err(BackendError::NotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        if raw.len() > MAX_REMOTE_LOCK_BYTES {
            return Err(RepoError::UnsafeReclaim(format!(
                "remote lock '{key}' exceeds {MAX_REMOTE_LOCK_BYTES} byte cap; failing closed"
            )));
        }
        let lock: RemoteLock = cbor_decode(&raw).map_err(|e| {
            RepoError::UnsafeReclaim(format!("corrupt remote lock '{key}'; failing closed: {e}"))
        })?;
        locks.push(lock);
    }
    Ok(locks)
}

/// The live lock that stops a `exclusive` request, if any. Stale locks are removed on the way
/// (best effort: an append-only server refuses, and they are ignored anyway).
fn conflict<B: StorageBackend>(
    backend: &B,
    exclusive: bool,
    own_id: &str,
) -> Result<Option<RemoteLock>, RepoError> {
    let now = now_ns();
    for lock in list_remote_locks(backend)? {
        if lock.lock_id == own_id {
            continue;
        }
        if lock.is_stale(now) {
            let _ = backend.delete(&lock_key(&lock.lock_id));
        } else if exclusive || lock.exclusive {
            return Ok(Some(lock));
        }
    }
    Ok(None)
}

/// Remove stale locks. Returns how many were removed and which are still held.
pub fn remove_stale_remote_locks<B: StorageBackend>(
    backend: &B,
) -> Result<(usize, Vec<RemoteLock>), RepoError> {
    let now = now_ns();
    let mut removed = 0;
    let mut active = Vec::new();
    for lock in list_remote_locks(backend)? {
        if lock.is_stale(now) {
            backend.delete(&lock_key(&lock.lock_id))?;
            removed += 1;
        } else {
            active.push(lock);
        }
    }
    Ok((removed, active))
}

/// Acquire a multi-host remote lock lease under `locks/<lock_id>`.
/// Fails if a live exclusive lock (or any live lock when requesting exclusive) exists.
///
/// Object stores have no atomic test-and-set, so the lock is written first and the others
/// are read again: of two processes racing each other, at least one sees the other and backs
/// off.
pub fn acquire_remote_lock<B: StorageBackend>(
    backend: &B,
    host: &str,
    command: &str,
    exclusive: bool,
    ttl_secs: u64,
) -> Result<RemoteLock, RepoError> {
    if let Some(held) = conflict(backend, exclusive, "")? {
        return Err(RepoError::LockBusy(Box::new(held)));
    }
    let now = now_ns();
    let mut id_bytes = [0u8; 16];
    fill_random(&mut id_bytes)?;
    let lock = RemoteLock {
        lock_id: hex::encode(id_bytes),
        host: host.to_string(),
        pid: std::process::id(),
        acquired_at_ns: now,
        heartbeat_at_ns: now,
        ttl_secs: ttl_secs.max(30),
        exclusive,
        machine: machine_id(),
        command: command.to_string(),
    };
    let key = lock_key(&lock.lock_id);
    backend.put_atomic(&key, &cbor_encode(&lock)?)?;
    match conflict(backend, exclusive, &lock.lock_id) {
        Ok(None) => Ok(lock),
        Ok(Some(held)) => {
            let _ = backend.delete(&key);
            Err(RepoError::LockBusy(Box::new(held)))
        }
        Err(e) => {
            let _ = backend.delete(&key);
            Err(e)
        }
    }
}

/// Refresh a remote lock heartbeat. Returns `Err(RepoError::UnsafeReclaim("abort_before_commit..."))`
/// if the lease disappeared, already expired, or could not be refreshed — callers MUST abort before committing snapshots.
pub fn refresh_remote_lock<B: StorageBackend>(
    backend: &B,
    lock: &mut RemoteLock,
) -> Result<(), RepoError> {
    let key = lock_key(&lock.lock_id);
    if !backend.exists(&key)? {
        return Err(RepoError::UnsafeReclaim(format!(
            "abort_before_commit: remote lock '{}' was removed externally",
            lock.lock_id
        )));
    }
    let now = now_ns();
    if lock.is_expired(now) {
        return Err(RepoError::UnsafeReclaim(format!(
            "abort_before_commit: remote lock '{}' already expired; refusing to resurrect lease",
            lock.lock_id
        )));
    }
    lock.heartbeat_at_ns = now;
    backend
        .put_atomic(&key, &cbor_encode(lock)?)
        .map_err(|e| RepoError::UnsafeReclaim(format!("abort_before_commit: refresh failed: {e}")))
}

/// Release a previously acquired remote lock lease only if ownership matches.
pub fn release_remote_lock<B: StorageBackend>(
    backend: &B,
    lock: &RemoteLock,
) -> Result<(), RepoError> {
    let key = lock_key(&lock.lock_id);
    if !backend.exists(&key)? {
        return Ok(());
    }
    let raw = backend.get(&key)?;
    if raw.len() <= MAX_REMOTE_LOCK_BYTES {
        let existing: RemoteLock = cbor_decode(&raw)?;
        if existing.lock_id != lock.lock_id
            || existing.host != lock.host
            || existing.pid != lock.pid
        {
            return Err(RepoError::UnsafeReclaim(format!(
                "refusing to release lock '{}': owned by host='{}' pid={}",
                lock.lock_id, existing.host, existing.pid
            )));
        }
    }
    backend.delete(&key)?;
    Ok(())
}

/// Check clock drift between local host and remote storage timestamp.
/// Returns `Some(warning)` when absolute skew exceeds `threshold_secs`.
pub fn check_ntp_drift_warning(
    local_ns: i64,
    remote_ns: i64,
    threshold_secs: i64,
) -> Option<String> {
    let diff_secs = local_ns.saturating_sub(remote_ns).abs() / 1_000_000_000;
    if diff_secs > threshold_secs {
        Some(format!(
            "NTP clock drift detected: local/remote skew is {diff_secs}s (threshold {threshold_secs}s)"
        ))
    } else {
        None
    }
}

/// Group snapshots by `(host, source_root)` for safe multi-host retention (`--group-by host,path`).
pub fn group_snapshots_by_host_path(
    snapshots: Vec<(String, SnapshotManifest)>,
) -> BTreeMap<(String, String), Vec<(String, SnapshotManifest)>> {
    let mut groups: BTreeMap<(String, String), Vec<(String, SnapshotManifest)>> = BTreeMap::new();
    for (id, manifest) in snapshots {
        // Older snapshots may hold a relative path such as `.`, which can mean any folder.
        // Each of those stays in its own group, so a retention rule never removes it.
        let source = if manifest.source_root.starts_with('/') {
            manifest.source_root.clone()
        } else {
            format!("{}\0{id}", manifest.source_root)
        };
        let key = (manifest.host.clone(), source);
        groups.entry(key).or_default().push((id, manifest));
    }
    for v in groups.values_mut() {
        v.sort_by_key(|(_, m)| m.created_at_ns);
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use kista_backend::MemoryBackend;

    #[test]
    fn remote_lock_acquire_conflict_refresh_and_abort() {
        let backend = MemoryBackend::new();
        let mut excl = acquire_remote_lock(&backend, "host-a", "kista prune", true, 300)
            .expect("acquire exclusive");
        // Second writer must be rejected while exclusive lease is alive
        assert!(acquire_remote_lock(&backend, "host-b", "kista backup", false, 300).is_err());

        // Refresh succeeds while lock exists
        assert!(refresh_remote_lock(&backend, &mut excl).is_ok());

        // Simulate external removal -> refresh MUST abort_before_commit
        release_remote_lock(&backend, &excl).expect("release");
        let err = refresh_remote_lock(&backend, &mut excl).expect_err("must abort");
        assert!(err.to_string().contains("abort_before_commit"));
    }

    #[test]
    fn stale_locks_do_not_block_and_are_removed() {
        let backend = MemoryBackend::new();
        let mut dead =
            acquire_remote_lock(&backend, "here", "kista backup", true, 300).expect("first lock");
        assert!(matches!(
            acquire_remote_lock(&backend, "here", "kista prune", true, 300),
            Err(RepoError::LockBusy(held)) if held.command == "kista backup"
        ));
        // A PID above the kernel's limit can never be running.
        dead.pid = u32::MAX;
        backend.delete(&lock_key(&dead.lock_id)).expect("delete");
        backend
            .put_atomic(&lock_key(&dead.lock_id), &cbor_encode(&dead).expect("cbor"))
            .expect("put");
        // The same PID on another machine says nothing, so that lock stays.
        let mut elsewhere = dead.clone();
        elsewhere.machine = "another boot".into();
        assert!(!elsewhere.is_stale(now_ns()));
        assert!(dead.is_stale(now_ns()));
        let (removed, active) = remove_stale_remote_locks(&backend).expect("remove");
        assert_eq!((removed, active.len()), (1, 0));
        acquire_remote_lock(&backend, "here", "kista prune", true, 300).expect("free again");
    }

    #[test]
    fn readers_share_and_the_local_flock_file_is_ignored() {
        let backend = MemoryBackend::new();
        backend
            .put_atomic("locks/local.flock", b"")
            .expect("flock file");
        acquire_remote_lock(&backend, "a", "kista backup", false, 300).expect("shared");
        acquire_remote_lock(&backend, "b", "kista restore", false, 300).expect("shared");
        assert_eq!(list_remote_locks(&backend).expect("list").len(), 2);
        assert!(acquire_remote_lock(&backend, "c", "kista prune", true, 300).is_err());
    }

    #[test]
    fn ntp_drift_warning_threshold() {
        let base = 1_700_000_000_000_000_000i64;
        assert!(check_ntp_drift_warning(base, base + 60_000_000_000, 300).is_none());
        assert!(check_ntp_drift_warning(base, base + 600_000_000_000, 300).is_some());
    }

    #[test]
    fn group_by_host_and_path_separates_hosts() {
        let mk = |host: &str, path: &str, ts: i64| SnapshotManifest {
            version: 1,
            created_at_ns: ts,
            host: host.to_string(),
            source_root: path.to_string(),
            files: Vec::new(),
            files_total: 0,
            logical_bytes: 0,
            warnings_count: 0,
            stats: None,
        };
        let grouped = group_snapshots_by_host_path(vec![
            ("a1".to_string(), mk("laptop", "/home", 1)),
            ("b1".to_string(), mk("server", "/home", 2)),
            ("a2".to_string(), mk("laptop", "/home", 3)),
        ]);
        assert_eq!(grouped.len(), 2);
        assert_eq!(
            grouped[&("laptop".to_string(), "/home".to_string())].len(),
            2
        );
        assert_eq!(
            grouped[&("server".to_string(), "/home".to_string())].len(),
            1
        );
    }
}
