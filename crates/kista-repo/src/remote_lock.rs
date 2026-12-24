//! Multi-host remote repository lock leases, heartbeat refresh (`abort_before_commit`),
//! NTP clock-drift warning, and `--group-by host,path` retention grouping.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use kista_backend::StorageBackend;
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

impl RemoteLock {
    pub fn is_expired(&self, current_ns: i64) -> bool {
        let ttl_ns = (self.ttl_secs as i64).saturating_mul(1_000_000_000);
        current_ns.saturating_sub(self.heartbeat_at_ns) > ttl_ns
    }
}

/// Acquire a multi-host remote lock lease under `locks/<lock_id>`.
/// Fails if an unexpired exclusive lock (or any unexpired lock when requesting exclusive) exists.
pub fn acquire_remote_lock<B: StorageBackend>(
    backend: &B,
    host: &str,
    exclusive: bool,
    ttl_secs: u64,
) -> Result<RemoteLock, RepoError> {
    let now = now_ns();
    for key in backend.list("locks/")? {
        let raw = backend.get(&key)?;
        if raw.len() > MAX_REMOTE_LOCK_BYTES {
            return Err(RepoError::UnsafeReclaim(format!(
                "remote lock '{key}' exceeds {MAX_REMOTE_LOCK_BYTES} byte cap; failing closed"
            )));
        }
        let existing: RemoteLock = cbor_decode(&raw).map_err(|e| {
            RepoError::UnsafeReclaim(format!("corrupt remote lock '{key}'; failing closed: {e}"))
        })?;
        if !existing.is_expired(now) && (exclusive || existing.exclusive) {
            return Err(RepoError::UnsafeReclaim(format!(
                "remote lock busy: held by host='{}' pid={} (exclusive={})",
                existing.host, existing.pid, existing.exclusive
            )));
        }
    }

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
    };
    backend.put_atomic(&lock_key(&lock.lock_id), &cbor_encode(&lock)?)?;
    Ok(lock)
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
        let key = (manifest.host.clone(), manifest.source_root.clone());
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
        let mut excl =
            acquire_remote_lock(&backend, "host-a", true, 300).expect("acquire exclusive");
        // Second writer must be rejected while exclusive lease is alive
        assert!(acquire_remote_lock(&backend, "host-b", false, 300).is_err());

        // Refresh succeeds while lock exists
        assert!(refresh_remote_lock(&backend, &mut excl).is_ok());

        // Simulate external removal -> refresh MUST abort_before_commit
        release_remote_lock(&backend, &excl).expect("release");
        let err = refresh_remote_lock(&backend, &mut excl).expect_err("must abort");
        assert!(err.to_string().contains("abort_before_commit"));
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
