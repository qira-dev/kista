#![forbid(unsafe_code)]
//! OS-agnostic repository engine for `kista`.
//!
//! Uses immutable packfiles with deterministic chunk ordering, a fixed 20-byte
//! little-endian EOF footer (`KEND`), `16 MiB` trailer cap, and strict commit ordering:
//! `packs/<ab>/<pack-id>` -> `index/<index-id>` -> `snapshots/<snapshot-id>`.

pub mod progress;
pub mod remote_lock;

pub use progress::{Observer, Phase, Silent, Update};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kista_backend::{BackendError, StorageBackend};
use kista_chunker::{
    blake3_hash, chunk_reader, compress_if_smaller, decompress_exact, ChunkConfig, ChunkerError,
    DEFAULT_ZSTD_LEVEL,
};
use kista_crypto::{
    derive_kek, fill_random, open, seal, unwrap_master_key, wrap_master_key, BlobKind, CryptoError,
    KdfParams, SecretKey, FLAG_METADATA, FLAG_ZSTD, SALT_LEN,
};
use kista_meta::{
    create_fifo, detect_sparse_extents, is_valid_cachedir_tag, is_virtual_fs, match_exclude_rule,
    open_nofollow_read, os_str_to_bytes, read_xattrs, restore_ownership_mode_xattr,
    set_file_times_ns, validate_entry_name, EntryKind, FileMeta, MetaError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

pub const FOOTER_MAGIC: [u8; 4] = *b"KEND";
pub const FOOTER_LEN: usize = 20;
pub const TRAILER_VERSION: u16 = 1;
pub const MAX_TRAILER_LEN: usize = 16 * 1024 * 1024; // 16 MiB hard cap
pub const DEFAULT_PACK_TARGET_BYTES: usize = 32 * 1024 * 1024; // 32 MiB

#[derive(Debug, Error)]
pub enum RepoError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Chunker(#[from] ChunkerError),
    #[error(transparent)]
    Backend(#[from] BackendError),
    #[error(transparent)]
    Meta(#[from] MetaError),
    #[error("CBOR encoding/decoding error: {0}")]
    Cbor(String),
    #[error("repository already initialized at backend")]
    AlreadyInitialized,
    #[error("repository not initialized or missing config")]
    NotInitialized,
    #[error("invalid passphrase or key slot")]
    AuthFailed,
    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),
    #[error("chunk missing from index: {0}")]
    MissingChunk(String),
    #[error("packfile corruption: {0}")]
    CorruptPack(String),
    #[error("unsafe prune aborted: {0}")]
    UnsafeReclaim(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("operation cancelled")]
    Cancelled,
    #[error("the repository is locked by {} (pid {}) on {}", .0.command, .0.pid, .0.host)]
    LockBusy(Box<remote_lock::RemoteLock>),
}

// ==================== CBOR SCHEMAS ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfig {
    pub format_version: u16,
    #[serde(with = "serde_bytes_32")]
    pub repo_id: [u8; 32],
    pub created_at_ns: i64,
    pub chunk_min: u32,
    pub chunk_avg: u32,
    pub chunk_max: u32,
    pub pack_target_bytes: u32,
    pub zstd_level: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySlotFile {
    pub version: u16,
    #[serde(with = "serde_bytes_16")]
    pub slot_id: [u8; 16],
    pub slot_kind: u8, // 1 = passphrase, 2 = recovery
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    #[serde(with = "serde_bytes_32")]
    pub salt: [u8; SALT_LEN],
    pub wrapped_master: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackTrailerEntry {
    #[serde(with = "serde_bytes_32")]
    pub chunk_id: [u8; 32],
    pub offset: u64,
    pub stored_len: u32,
    pub plain_len: u32,
    pub flags: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackTrailer {
    pub version: u16,
    pub entries: Vec<PackTrailerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexChunkRecord {
    #[serde(with = "serde_bytes_32")]
    pub chunk_id: [u8; 32],
    pub pack_index: u32,
    pub offset: u64,
    pub stored_len: u32,
    pub plain_len: u32,
    pub flags: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexFile {
    pub version: u16,
    pub created_at_ns: i64,
    pub packs: Vec<[u8; 32]>,
    pub chunks: Vec<IndexChunkRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    /// Raw Unix relative path segments (never forced into UTF-8).
    pub segments: Vec<Vec<u8>>,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub chunks: Vec<[u8; 32]>,
    // --- M2 Linux fidelity fields (serde defaults keep M1 snapshots readable) ---
    #[serde(default)]
    pub kind: u8,
    #[serde(default)]
    pub atime_sec: i64,
    #[serde(default)]
    pub atime_nsec: u32,
    #[serde(default)]
    pub rdev_major: u32,
    #[serde(default)]
    pub rdev_minor: u32,
    #[serde(default)]
    pub symlink_target: Option<Vec<u8>>,
    #[serde(default)]
    pub hardlink_target: Option<Vec<Vec<u8>>>,
    #[serde(default)]
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    /// `(offset, len)` data extents for sparse files. Empty means dense `[0, size)`.
    #[serde(default)]
    pub sparse_extents: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub version: u16,
    pub created_at_ns: i64,
    #[serde(default)]
    pub host: String,
    pub source_root: String,
    pub files: Vec<SnapshotFileEntry>,
    pub files_total: u64,
    pub logical_bytes: u64,
    pub warnings_count: u64,
    /// What the backup that made this snapshot did. Missing in older snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<SnapshotStats>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStats {
    /// Encrypted bytes written to new packs.
    pub added_bytes: u64,
    pub new_chunks: u64,
    pub reused_chunks: u64,
    /// Time from the start of the backup until the snapshot was written.
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct BackupOptions {
    pub one_file_system: bool,
    pub excludes: Vec<String>,
    pub includes: Vec<String>,
    pub exclude_caches: bool,
    pub sync_on_commit: bool,
}

/// What a backup of `source` would read, using the same selection rules as the backup itself.
#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub files: u64,
    pub bytes: u64,
    pub unreadable: u64,
    pub excluded_files: u64,
    pub excluded_bytes: u64,
    pub cachedir_tags: Vec<String>,
    pub matched_rules: BTreeMap<String, (u64, u64)>,
}

fn tally_excluded_dir(
    dir: &Path,
    rule: &str,
    root_dev: u64,
    one_file_system: bool,
    out: &mut ScanSummary,
) {
    let mut stack = vec![dir.to_path_buf()];
    let mut files = 0u64;
    let mut bytes = 0u64;
    while let Some(d) = stack.pop() {
        if is_virtual_fs(&d) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.filter_map(|r| r.ok()) {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let fm = FileMeta::from_std(&meta);
            if one_file_system && fm.dev != root_dev && fm.kind != EntryKind::Symlink {
                continue;
            }
            match fm.kind {
                EntryKind::Directory => stack.push(path),
                EntryKind::Regular => {
                    files += 1;
                    bytes = bytes.saturating_add(fm.size);
                }
                _ => {}
            }
        }
    }
    out.excluded_files = out.excluded_files.saturating_add(files);
    out.excluded_bytes = out.excluded_bytes.saturating_add(bytes);
    let slot = out.matched_rules.entry(rule.to_string()).or_insert((0, 0));
    slot.0 = slot.0.saturating_add(files);
    slot.1 = slot.1.saturating_add(bytes);
}

pub fn scan_tree(source: &Path, opts: &BackupOptions) -> Result<ScanSummary, RepoError> {
    let root_dev = FileMeta::from_std(&fs::metadata(source)?).dev;
    let mut out = ScanSummary::default();
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut stack: Vec<(PathBuf, Vec<Vec<u8>>)> = vec![(source.to_path_buf(), Vec::new())];
    while let Some((dir, rel_segs)) = stack.pop() {
        if is_virtual_fs(&dir) {
            continue;
        }
        if opts.exclude_caches && !rel_segs.is_empty() && is_valid_cachedir_tag(&dir) {
            let label = String::from_utf8_lossy(&segments_to_rel_bytes(&rel_segs)).into_owned();
            out.cachedir_tags.push(label);
            tally_excluded_dir(
                &dir,
                "CACHEDIR.TAG",
                root_dev,
                opts.one_file_system,
                &mut out,
            );
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            out.unreadable += 1;
            continue;
        };
        for entry in entries.filter_map(|r| r.ok()) {
            let raw_name = os_str_to_bytes(&entry.file_name());
            if validate_entry_name(&raw_name).is_err() {
                out.unreadable += 1;
                continue;
            }
            let mut child_segs = rel_segs.clone();
            child_segs.push(raw_name);
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                out.unreadable += 1;
                continue;
            };
            let fm = FileMeta::from_std(&meta);
            let is_dir = fm.kind == EntryKind::Directory;
            if let Some(rule) = match_exclude_rule(
                &segments_to_rel_bytes(&child_segs),
                is_dir,
                &opts.excludes,
                &opts.includes,
            ) {
                if is_dir {
                    tally_excluded_dir(&path, &rule, root_dev, opts.one_file_system, &mut out);
                } else if fm.kind == EntryKind::Regular {
                    out.excluded_files = out.excluded_files.saturating_add(1);
                    out.excluded_bytes = out.excluded_bytes.saturating_add(fm.size);
                    let slot = out.matched_rules.entry(rule).or_insert((0, 0));
                    slot.0 = slot.0.saturating_add(1);
                    slot.1 = slot.1.saturating_add(fm.size);
                }
                continue;
            }
            if opts.one_file_system && fm.dev != root_dev && fm.kind != EntryKind::Symlink {
                continue;
            }
            match fm.kind {
                EntryKind::Directory => stack.push((path, child_segs)),
                EntryKind::Regular => {
                    out.files += 1;
                    if fm.nlink <= 1 || seen_inodes.insert((fm.dev, fm.ino)) {
                        out.bytes = out.bytes.saturating_add(fm.size);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            one_file_system: true,
            excludes: Vec::new(),
            includes: Vec::new(),
            exclude_caches: false,
            sync_on_commit: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BackupSummary {
    pub snapshot_id: String,
    pub files_total: u64,
    pub logical_bytes: u64,
    pub new_chunks: u64,
    pub reused_chunks: u64,
    pub written_pack_bytes: u64,
    pub warnings_count: u64,
    /// Regular files in the snapshot (`files_total` also counts directories and links).
    pub regular_files: u64,
    /// Chunk IDs newly written during this backup (used to prioritize `--verify-sample`).
    pub new_chunk_ids: Vec<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub packs_checked: usize,
    pub chunks_checked: usize,
    /// Live chunks in the repository; `chunks_checked` is smaller when sampling.
    pub chunks_total: usize,
    pub snapshots_checked: usize,
    pub ok: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PruneReport {
    pub dry_run: bool,
    pub snapshots_kept: usize,
    pub packs_scanned: usize,
    pub unreferenced_packs: usize,
    pub packs_deleted: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RepackReport {
    pub dry_run: bool,
    pub packs_scanned: usize,
    pub candidate_packs: usize,
    pub packs_repacked: usize,
    pub new_pack_bytes: u64,
    pub reclaimed_bytes: u64,
}

// ==================== SERIALIZATION HELPERS ====================

pub(crate) fn cbor_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, RepoError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| RepoError::Cbor(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn cbor_decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, RepoError> {
    let mut cursor = std::io::Cursor::new(bytes);
    let val: T =
        ciborium::de::from_reader(&mut cursor).map_err(|e| RepoError::Cbor(e.to_string()))?;
    if cursor.position() != bytes.len() as u64 {
        return Err(RepoError::Cbor(
            "trailing garbage bytes after CBOR payload".to_string(),
        ));
    }
    Ok(val)
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn pack_key(pack_id: &[u8; 32]) -> String {
    let hex_id = hex::encode(pack_id);
    format!("packs/{}/{}", &hex_id[0..2], hex_id)
}

fn segments_to_rel_bytes(segs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, seg) in segs.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(seg);
    }
    out
}

fn segments_to_pathbuf(segs: &[Vec<u8>]) -> Result<PathBuf, RepoError> {
    let mut rel = PathBuf::new();
    for seg in segs {
        validate_entry_name(seg)?;
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            rel.push(OsStr::from_bytes(seg));
        }
        #[cfg(not(unix))]
        {
            rel.push(String::from_utf8_lossy(seg).as_ref());
        }
    }
    Ok(rel)
}

// ==================== PACKFILE FOOTER (20B LE "KEND") ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFooter {
    pub trailer_version: u16,
    pub trailer_offset: u64,
    pub trailer_len: u32,
}

pub fn encode_footer(footer: PackFooter) -> [u8; FOOTER_LEN] {
    let mut buf = [0u8; FOOTER_LEN];
    buf[0..4].copy_from_slice(&FOOTER_MAGIC);
    buf[4..6].copy_from_slice(&footer.trailer_version.to_le_bytes());
    buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    buf[8..16].copy_from_slice(&footer.trailer_offset.to_le_bytes());
    buf[16..20].copy_from_slice(&footer.trailer_len.to_le_bytes());
    buf
}

pub fn decode_footer(buf: &[u8], physical_len: u64) -> Result<PackFooter, RepoError> {
    if buf.len() != FOOTER_LEN {
        return Err(RepoError::CorruptPack(format!(
            "footer must be {} bytes, got {}",
            FOOTER_LEN,
            buf.len()
        )));
    }
    if buf[0..4] != FOOTER_MAGIC {
        return Err(RepoError::CorruptPack(
            "invalid KEND footer magic".to_string(),
        ));
    }
    let trailer_version = u16::from_le_bytes([buf[4], buf[5]]);
    if trailer_version != TRAILER_VERSION {
        return Err(RepoError::CorruptPack(format!(
            "unsupported trailer version {}",
            trailer_version
        )));
    }
    let reserved = u16::from_le_bytes([buf[6], buf[7]]);
    if reserved != 0 {
        return Err(RepoError::CorruptPack(
            "non-zero footer reserved bytes".to_string(),
        ));
    }
    let trailer_offset = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let trailer_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if trailer_len as usize > MAX_TRAILER_LEN {
        return Err(RepoError::CorruptPack(format!(
            "trailer_len {} exceeds cap {}",
            trailer_len, MAX_TRAILER_LEN
        )));
    }
    let expected_end = trailer_offset
        .checked_add(trailer_len as u64)
        .and_then(|v| v.checked_add(FOOTER_LEN as u64))
        .ok_or_else(|| RepoError::CorruptPack("footer arithmetic overflow".to_string()))?;
    if expected_end != physical_len {
        return Err(RepoError::CorruptPack(format!(
            "footer size mismatch: offset+len+20={} != physical={}",
            expected_end, physical_len
        )));
    }
    Ok(PackFooter {
        trailer_version,
        trailer_offset,
        trailer_len,
    })
}

pub fn validate_trailer(trailer: &PackTrailer, trailer_offset: u64) -> Result<(), RepoError> {
    if trailer.version != TRAILER_VERSION {
        return Err(RepoError::CorruptPack(format!(
            "unsupported trailer schema version {}",
            trailer.version
        )));
    }
    let mut seen_ids = BTreeSet::new();
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(trailer.entries.len());
    for e in &trailer.entries {
        if !seen_ids.insert(e.chunk_id) {
            return Err(RepoError::CorruptPack(
                "duplicate chunk_id inside packfile trailer".to_string(),
            ));
        }
        let end = e
            .offset
            .checked_add(e.stored_len as u64)
            .ok_or_else(|| RepoError::CorruptPack("chunk range overflow".to_string()))?;
        if end > trailer_offset {
            return Err(RepoError::CorruptPack(
                "chunk byte range exceeds trailer_offset".to_string(),
            ));
        }
        ranges.push((e.offset, end));
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(RepoError::CorruptPack(
                "overlapping chunk byte ranges inside packfile".to_string(),
            ));
        }
    }
    Ok(())
}

// ==================== REPOSITORY HANDLE ====================

#[derive(Debug, Clone)]
pub struct ChunkLoc {
    pub pack_id: [u8; 32],
    pub offset: u64,
    pub stored_len: u32,
    pub plain_len: u32,
    pub flags: u8,
}

pub struct Repository<'a, B: StorageBackend> {
    backend: &'a B,
    config: RepoConfig,
    master_key: SecretKey,
}

impl<'a, B: StorageBackend> Repository<'a, B> {
    pub fn init(
        backend: &'a B,
        passphrase: &[u8],
        kdf_params: KdfParams,
    ) -> Result<(Self, String), RepoError> {
        if backend.exists("config")? {
            return Err(RepoError::AlreadyInitialized);
        }
        let mut repo_id = [0u8; 32];
        fill_random(&mut repo_id)?;
        let master_key = SecretKey::random()?;

        let config = RepoConfig {
            format_version: 1,
            repo_id,
            created_at_ns: now_ns(),
            chunk_min: kista_chunker::DEFAULT_MIN_SIZE,
            chunk_avg: kista_chunker::DEFAULT_AVG_SIZE,
            chunk_max: kista_chunker::DEFAULT_MAX_SIZE,
            pack_target_bytes: DEFAULT_PACK_TARGET_BYTES as u32,
            zstd_level: DEFAULT_ZSTD_LEVEL,
        };

        let mut slot_id = [0u8; 16];
        fill_random(&mut slot_id)?;
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let kek = derive_kek(passphrase, &salt, kdf_params)?;
        let wrapped_master = wrap_master_key(&kek, &repo_id, &slot_id, &master_key)?;
        drop(kek);

        let slot = KeySlotFile {
            version: 1,
            slot_id,
            slot_kind: 1,
            kdf_memory_kib: kdf_params.memory_kib,
            kdf_iterations: kdf_params.iterations,
            kdf_parallelism: kdf_params.parallelism,
            salt,
            wrapped_master,
        };

        let recovery_key = SecretKey::random()?;
        let recovery_hex = hex::encode(recovery_key.as_bytes());
        let mut rec_slot_id = [0u8; 16];
        fill_random(&mut rec_slot_id)?;
        let mut rec_salt = [0u8; SALT_LEN];
        fill_random(&mut rec_salt)?;
        let rec_slot = KeySlotFile {
            version: 1,
            slot_id: rec_slot_id,
            slot_kind: 2,
            kdf_memory_kib: 0,
            kdf_iterations: 0,
            kdf_parallelism: 0,
            salt: rec_salt,
            wrapped_master: wrap_master_key(&recovery_key, &repo_id, &rec_slot_id, &master_key)?,
        };
        drop(recovery_key);

        backend.put_atomic("config", &cbor_encode(&config)?)?;
        backend.put_atomic(
            &format!("keys/{}", hex::encode(slot_id)),
            &cbor_encode(&slot)?,
        )?;
        backend.put_atomic(
            &format!("keys/{}", hex::encode(rec_slot_id)),
            &cbor_encode(&rec_slot)?,
        )?;

        Ok((
            Self {
                backend,
                config,
                master_key,
            },
            recovery_hex,
        ))
    }

    pub fn open_with_passphrase(backend: &'a B, passphrase: &[u8]) -> Result<Self, RepoError> {
        let cfg_bytes = backend
            .get("config")
            .map_err(|_| RepoError::NotInitialized)?;
        let config: RepoConfig = cbor_decode(&cfg_bytes)?;
        if config.format_version != 1 {
            return Err(RepoError::Crypto(CryptoError::UnsupportedVersion(
                config.format_version as u8,
            )));
        }

        for kf in backend.list("keys/")? {
            let Ok(bytes) = backend.get(&kf) else {
                continue;
            };
            let Ok(slot): Result<KeySlotFile, _> = cbor_decode(&bytes) else {
                continue;
            };
            if slot.slot_kind == 1 {
                let params = KdfParams {
                    memory_kib: slot.kdf_memory_kib,
                    iterations: slot.kdf_iterations,
                    parallelism: slot.kdf_parallelism,
                };
                let Ok(kek) = derive_kek(passphrase, &slot.salt, params) else {
                    continue;
                };
                let unwrap_res =
                    unwrap_master_key(&kek, &config.repo_id, &slot.slot_id, &slot.wrapped_master);
                drop(kek);
                if let Ok(master_key) = unwrap_res {
                    return Ok(Self {
                        backend,
                        config,
                        master_key,
                    });
                }
            }
        }
        Err(RepoError::AuthFailed)
    }

    /// Open a repository using the 64-character hex recovery key printed by `init` (`slot_kind == 2`).
    pub fn open_with_recovery_key(
        backend: &'a B,
        recovery_key_hex: &str,
    ) -> Result<Self, RepoError> {
        let trimmed = recovery_key_hex.trim();
        if trimmed.len() != 64 {
            return Err(RepoError::AuthFailed);
        }
        let mut raw_key = zeroize::Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(trimmed, raw_key.as_mut()).map_err(|_| RepoError::AuthFailed)?;

        let cfg_bytes = backend
            .get("config")
            .map_err(|_| RepoError::NotInitialized)?;
        let config: RepoConfig = cbor_decode(&cfg_bytes)?;
        if config.format_version != 1 {
            return Err(RepoError::Crypto(CryptoError::UnsupportedVersion(
                config.format_version as u8,
            )));
        }

        let kek = SecretKey::from_bytes(*raw_key);
        for kf in backend.list("keys/")? {
            let Ok(bytes) = backend.get(&kf) else {
                continue;
            };
            let Ok(slot): Result<KeySlotFile, _> = cbor_decode(&bytes) else {
                continue;
            };
            if slot.slot_kind == 2 {
                if let Ok(master_key) =
                    unwrap_master_key(&kek, &config.repo_id, &slot.slot_id, &slot.wrapped_master)
                {
                    return Ok(Self {
                        backend,
                        config,
                        master_key,
                    });
                }
            }
        }
        Err(RepoError::AuthFailed)
    }

    pub fn config(&self) -> &RepoConfig {
        &self.config
    }

    /// Replace all passphrase key slots (`slot_kind == 1`) with a new passphrase while preserving
    /// recovery key slots (`slot_kind == 2`).
    ///
    /// Writes and verifies the new slot before removing any old passphrase slot so an interrupted
    /// call can never leave the repository without a working passphrase.
    pub fn change_passphrase(
        &self,
        new_passphrase: &[u8],
        kdf_params: KdfParams,
    ) -> Result<String, RepoError> {
        let mut old_passphrase_slots = Vec::new();
        for kf in self.backend.list("keys/")? {
            let Ok(bytes) = self.backend.get(&kf) else {
                continue;
            };
            let Ok(slot): Result<KeySlotFile, _> = cbor_decode(&bytes) else {
                continue;
            };
            if slot.slot_kind == 1 {
                old_passphrase_slots.push(kf);
            }
        }

        let mut new_slot_id = [0u8; 16];
        fill_random(&mut new_slot_id)?;
        let mut new_salt = [0u8; SALT_LEN];
        fill_random(&mut new_salt)?;
        let new_kek = derive_kek(new_passphrase, &new_salt, kdf_params)?;
        let wrapped_master = wrap_master_key(
            &new_kek,
            &self.config.repo_id,
            &new_slot_id,
            &self.master_key,
        )?;
        drop(new_kek);

        let new_slot = KeySlotFile {
            version: 1,
            slot_id: new_slot_id,
            slot_kind: 1,
            kdf_memory_kib: kdf_params.memory_kib,
            kdf_iterations: kdf_params.iterations,
            kdf_parallelism: kdf_params.parallelism,
            salt: new_salt,
            wrapped_master,
        };
        let new_slot_hex = hex::encode(new_slot_id);
        let new_key_path = format!("keys/{new_slot_hex}");
        self.backend
            .put_atomic(&new_key_path, &cbor_encode(&new_slot)?)?;

        // Read back and verify the new slot unlocks the exact same master key before deleting old ones.
        let verify_bytes = self.backend.get(&new_key_path)?;
        let verify_slot: KeySlotFile = cbor_decode(&verify_bytes)?;
        let verify_kek = derive_kek(
            new_passphrase,
            &verify_slot.salt,
            KdfParams {
                memory_kib: verify_slot.kdf_memory_kib,
                iterations: verify_slot.kdf_iterations,
                parallelism: verify_slot.kdf_parallelism,
            },
        )?;
        let verified_master = unwrap_master_key(
            &verify_kek,
            &self.config.repo_id,
            &verify_slot.slot_id,
            &verify_slot.wrapped_master,
        )?;
        drop(verify_kek);
        if verified_master.as_bytes() != self.master_key.as_bytes() {
            let _ = self.backend.delete(&new_key_path);
            return Err(RepoError::AuthFailed);
        }

        for old_path in old_passphrase_slots {
            if old_path != new_key_path {
                self.backend.delete(&old_path)?;
            }
        }

        Ok(new_slot_hex)
    }

    /// Read, AEAD-decrypt, decompress, and BLAKE3-verify a single chunk by ID.
    pub fn read_chunk_bytes(
        &self,
        chunk_id: &[u8; 32],
        loc: &ChunkLoc,
    ) -> Result<Vec<u8>, RepoError> {
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        let env =
            self.backend
                .get_range(&pack_key(&loc.pack_id), loc.offset, loc.stored_len as usize)?;
        let opened = open(
            &chunk_key,
            &self.config.repo_id,
            BlobKind::Chunk,
            chunk_id,
            &env,
        )?;
        let plain = if opened.flags & FLAG_ZSTD != 0 {
            decompress_exact(&opened.plaintext, loc.plain_len as usize)?
        } else {
            opened.plaintext
        };
        if blake3_hash(&plain) != *chunk_id {
            return Err(RepoError::CorruptPack(format!(
                "chunk hash mismatch for {}",
                hex::encode(chunk_id)
            )));
        }
        Ok(plain)
    }

    pub fn load_index_map(&self) -> Result<BTreeMap<[u8; 32], ChunkLoc>, RepoError> {
        let idx_key = self.master_key.derive_subkey(BlobKind::Index);
        let mut loaded: Vec<(i64, String, IndexFile)> = Vec::new();
        for key in self.backend.list("index/")? {
            let env = self.backend.get(&key)?;
            let id_hex = key.trim_start_matches("index/");
            let mut obj_id = [0u8; 32];
            hex::decode_to_slice(id_hex, &mut obj_id)
                .map_err(|_| RepoError::CorruptPack(format!("bad index id: {id_hex}")))?;
            let opened = open(
                &idx_key,
                &self.config.repo_id,
                BlobKind::Index,
                &obj_id,
                &env,
            )?;
            let idx: IndexFile = cbor_decode(&opened.plaintext)?;
            loaded.push((idx.created_at_ns, key, idx));
        }
        // Sort oldest -> newest so repack indexes always supersede earlier pack locations.
        loaded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut map = BTreeMap::new();
        for (_, _, idx) in loaded {
            for rec in idx.chunks {
                let pack_id = *idx.packs.get(rec.pack_index as usize).ok_or_else(|| {
                    RepoError::CorruptPack("pack_index out of bounds".to_string())
                })?;
                map.insert(
                    rec.chunk_id,
                    ChunkLoc {
                        pack_id,
                        offset: rec.offset,
                        stored_len: rec.stored_len,
                        plain_len: rec.plain_len,
                        flags: rec.flags,
                    },
                );
            }
        }
        Ok(map)
    }

    fn write_pack_and_index(
        &self,
        pending_chunks: BTreeMap<[u8; 32], (Vec<u8>, u32, u8)>,
    ) -> Result<([u8; 32], u64), RepoError> {
        let trailer_key = self.master_key.derive_subkey(BlobKind::Trailer);
        let index_key = self.master_key.derive_subkey(BlobKind::Index);

        let mut body = Vec::new();
        let mut trailer_entries = Vec::new();
        for (chunk_id, (env, plain_len, flags)) in pending_chunks {
            let offset = body.len() as u64;
            let stored_len = env.len() as u32;
            body.extend_from_slice(&env);
            trailer_entries.push(PackTrailerEntry {
                chunk_id,
                offset,
                stored_len,
                plain_len,
                flags,
            });
        }

        let trailer = PackTrailer {
            version: TRAILER_VERSION,
            entries: trailer_entries.clone(),
        };
        let trailer_offset = body.len() as u64;
        validate_trailer(&trailer, trailer_offset)?;
        let trailer_cbor = cbor_encode(&trailer)?;
        let trailer_obj_id = blake3_hash(&trailer_cbor);
        let trailer_env = seal(
            &trailer_key,
            &self.config.repo_id,
            BlobKind::Trailer,
            FLAG_METADATA,
            &trailer_obj_id,
            &trailer_cbor,
        )?;
        let trailer_len = trailer_env.len() as u32;
        let footer = encode_footer(PackFooter {
            trailer_version: TRAILER_VERSION,
            trailer_offset,
            trailer_len,
        });

        body.extend_from_slice(&trailer_env);
        body.extend_from_slice(&footer);

        let pack_id = blake3_hash(&body);
        let written = body.len() as u64;
        self.backend.put_atomic(&pack_key(&pack_id), &body)?;

        let new_index_chunks: Vec<IndexChunkRecord> = trailer_entries
            .into_iter()
            .map(|e| IndexChunkRecord {
                chunk_id: e.chunk_id,
                pack_index: 0,
                offset: e.offset,
                stored_len: e.stored_len,
                plain_len: e.plain_len,
                flags: e.flags,
            })
            .collect();

        let index = IndexFile {
            version: 1,
            created_at_ns: now_ns(),
            packs: vec![pack_id],
            chunks: new_index_chunks,
        };
        let idx_cbor = cbor_encode(&index)?;
        let idx_id = blake3_hash(&idx_cbor);
        let idx_env = seal(
            &index_key,
            &self.config.repo_id,
            BlobKind::Index,
            FLAG_METADATA,
            &idx_id,
            &idx_cbor,
        )?;
        self.backend
            .put_atomic(&format!("index/{}", hex::encode(idx_id)), &idx_env)?;

        Ok((pack_id, written))
    }

    pub fn backup_dir(&self, source: &Path) -> Result<BackupSummary, RepoError> {
        self.backup_dir_with_options(source, &BackupOptions::default())
    }

    /// Back up a directory tree with full Linux/POSIX fidelity (`one-file-system`, excludes,
    /// virtual FS skip, symlinks, hardlinks, FIFOs/sockets/devices, xattr/ACL, sparse extents).
    pub fn backup_dir_with_options(
        &self,
        source: &Path,
        opts: &BackupOptions,
    ) -> Result<BackupSummary, RepoError> {
        self.backup_dir_observed(source, opts, &Silent)
    }

    /// Like [`Self::backup_dir_with_options`], reporting progress and honouring cancellation.
    /// A cancelled backup saves no snapshot; packs already written are reclaimed by `prune`.
    pub fn backup_dir_observed(
        &self,
        source: &Path,
        opts: &BackupOptions,
        obs: &dyn Observer,
    ) -> Result<BackupSummary, RepoError> {
        let started = std::time::Instant::now();
        let existing_index = self.load_index_map()?;
        let chunk_cfg = ChunkConfig {
            min_size: self.config.chunk_min,
            avg_size: self.config.chunk_avg,
            max_size: self.config.chunk_max,
        };
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        let snap_key = self.master_key.derive_subkey(BlobKind::Snapshot);

        let root_meta = FileMeta::from_std(&fs::metadata(source)?);
        let root_dev = root_meta.dev;

        let mut pending_chunks: BTreeMap<[u8; 32], (Vec<u8>, u32, u8)> = BTreeMap::new();
        let mut pending_bytes: u64 = 0;
        let mut flushed_pack_bytes: u64 = 0;
        let mut flushed_chunk_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut all_new_chunk_ids: Vec<[u8; 32]> = Vec::new();
        let pack_target_bytes = (self.config.pack_target_bytes as u64).max(16 * 1024 * 1024);
        let mut seen_inodes: BTreeMap<(u64, u64), Vec<Vec<u8>>> = BTreeMap::new();
        let mut files = Vec::new();
        let mut logical_bytes: u64 = 0;
        let mut new_chunks: u64 = 0;
        let mut reused_chunks: u64 = 0;
        let mut warnings_count: u64 = 0;
        let mut regular_files: u64 = 0;
        let mut new_bytes: u64 = 0;

        let mut stack: Vec<(PathBuf, Vec<Vec<u8>>)> = vec![(source.to_path_buf(), Vec::new())];
        while let Some((dir, rel_segs)) = stack.pop() {
            if is_virtual_fs(&dir) {
                continue;
            }
            if opts.exclude_caches && !rel_segs.is_empty() && is_valid_cachedir_tag(&dir) {
                continue;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(_) => {
                    warnings_count += 1;
                    continue;
                }
            };
            let mut items: Vec<_> = entries.filter_map(|r| r.ok()).collect();
            items.sort_by_key(|e| os_str_to_bytes(&e.file_name()));

            for entry in items {
                if obs.is_cancelled() {
                    return Err(RepoError::Cancelled);
                }
                let raw_name = os_str_to_bytes(&entry.file_name());
                if validate_entry_name(&raw_name).is_err() {
                    warnings_count += 1;
                    continue;
                }
                let mut child_segs = rel_segs.clone();
                child_segs.push(raw_name);
                let rel_bytes = segments_to_rel_bytes(&child_segs);

                let path = entry.path();
                let std_meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => {
                        warnings_count += 1;
                        continue;
                    }
                };
                let fm = FileMeta::from_std(&std_meta);
                let is_dir = fm.kind == EntryKind::Directory;
                if match_exclude_rule(&rel_bytes, is_dir, &opts.excludes, &opts.includes).is_some()
                {
                    continue;
                }
                if opts.one_file_system && fm.dev != root_dev && fm.kind != EntryKind::Symlink {
                    continue;
                }
                let xattrs = read_xattrs(&path);

                match fm.kind {
                    EntryKind::Directory => {
                        if is_virtual_fs(&path)
                            || (opts.exclude_caches && is_valid_cachedir_tag(&path))
                        {
                            continue;
                        }
                        files.push(SnapshotFileEntry {
                            segments: child_segs.clone(),
                            size: 0,
                            mode: fm.mode,
                            uid: fm.uid,
                            gid: fm.gid,
                            mtime_sec: fm.mtime_sec,
                            mtime_nsec: fm.mtime_nsec,
                            chunks: Vec::new(),
                            kind: EntryKind::Directory as u8,
                            atime_sec: fm.atime_sec,
                            atime_nsec: fm.atime_nsec,
                            rdev_major: 0,
                            rdev_minor: 0,
                            symlink_target: None,
                            hardlink_target: None,
                            xattrs,
                            sparse_extents: Vec::new(),
                        });
                        stack.push((path, child_segs));
                    }
                    EntryKind::Symlink => {
                        // Never follow symlinks into directories (l10_re06).
                        let target = fs::read_link(&path)
                            .ok()
                            .map(|t| os_str_to_bytes(t.as_os_str()));
                        files.push(SnapshotFileEntry {
                            segments: child_segs,
                            size: 0,
                            mode: fm.mode,
                            uid: fm.uid,
                            gid: fm.gid,
                            mtime_sec: fm.mtime_sec,
                            mtime_nsec: fm.mtime_nsec,
                            chunks: Vec::new(),
                            kind: EntryKind::Symlink as u8,
                            atime_sec: fm.atime_sec,
                            atime_nsec: fm.atime_nsec,
                            rdev_major: 0,
                            rdev_minor: 0,
                            symlink_target: target,
                            hardlink_target: None,
                            xattrs,
                            sparse_extents: Vec::new(),
                        });
                    }
                    EntryKind::Fifo
                    | EntryKind::Socket
                    | EntryKind::BlockDevice
                    | EntryKind::CharDevice => {
                        // Metadata-only for special nodes (never block reading a FIFO/device).
                        files.push(SnapshotFileEntry {
                            segments: child_segs,
                            size: 0,
                            mode: fm.mode,
                            uid: fm.uid,
                            gid: fm.gid,
                            mtime_sec: fm.mtime_sec,
                            mtime_nsec: fm.mtime_nsec,
                            chunks: Vec::new(),
                            kind: fm.kind as u8,
                            atime_sec: fm.atime_sec,
                            atime_nsec: fm.atime_nsec,
                            rdev_major: fm.rdev_major,
                            rdev_minor: fm.rdev_minor,
                            symlink_target: None,
                            hardlink_target: None,
                            xattrs,
                            sparse_extents: Vec::new(),
                        });
                    }
                    EntryKind::Regular => {
                        if fm.nlink > 1 {
                            if let Some(first_segs) = seen_inodes.get(&(fm.dev, fm.ino)) {
                                files.push(SnapshotFileEntry {
                                    segments: child_segs,
                                    size: fm.size,
                                    mode: fm.mode,
                                    uid: fm.uid,
                                    gid: fm.gid,
                                    mtime_sec: fm.mtime_sec,
                                    mtime_nsec: fm.mtime_nsec,
                                    chunks: Vec::new(),
                                    kind: EntryKind::Regular as u8,
                                    atime_sec: fm.atime_sec,
                                    atime_nsec: fm.atime_nsec,
                                    rdev_major: 0,
                                    rdev_minor: 0,
                                    symlink_target: None,
                                    hardlink_target: Some(first_segs.clone()),
                                    xattrs,
                                    sparse_extents: Vec::new(),
                                });
                                regular_files += 1;
                                continue;
                            }
                        }

                        let mut f = match open_nofollow_read(&path) {
                            Ok(file) => file,
                            Err(_) => {
                                warnings_count += 1;
                                continue;
                            }
                        };
                        // Verify opened fd matches prior lstat (blocks symlink/file-swap TOCTOU).
                        let opened_meta = match f.metadata() {
                            Ok(m) => FileMeta::from_std(&m),
                            Err(_) => {
                                warnings_count += 1;
                                continue;
                            }
                        };
                        if opened_meta.kind != EntryKind::Regular
                            || opened_meta.dev != fm.dev
                            || opened_meta.ino != fm.ino
                        {
                            warnings_count += 1;
                            continue;
                        }
                        let extents = detect_sparse_extents(&f, fm.size);
                        let is_sparse = extents.len() > 1
                            || (extents.len() == 1
                                && (extents[0].offset != 0 || extents[0].len != fm.size))
                            || (fm.size > 0 && extents.is_empty());

                        // Chunks are read one at a time, so a large file never has to
                        // fit in memory.
                        let sparse_extents: Vec<(u64, u64)> = if is_sparse {
                            extents.iter().map(|e| (e.offset, e.len)).collect()
                        } else {
                            Vec::new()
                        };
                        let source: Box<dyn Read + '_> = if is_sparse {
                            Box::new(ExtentReader::new(&mut f, &sparse_extents))
                        } else {
                            Box::new(&mut f)
                        };
                        let file_base = logical_bytes;
                        let mut in_file = 0u64;
                        let mut chunk_ids = Vec::new();
                        let mut read_failed = false;
                        for c in chunk_reader(source, chunk_cfg)? {
                            if obs.is_cancelled() {
                                return Err(RepoError::Cancelled);
                            }
                            let Ok(mut c) = c else {
                                read_failed = true;
                                break;
                            };
                            in_file = in_file.saturating_add(c.data.len() as u64);
                            chunk_ids.push(c.id);
                            if existing_index.contains_key(&c.id)
                                || pending_chunks.contains_key(&c.id)
                                || flushed_chunk_ids.contains(&c.id)
                            {
                                reused_chunks += 1;
                            } else {
                                let (payload, is_comp) =
                                    compress_if_smaller(&c.data, self.config.zstd_level)?;
                                let flags = if is_comp { FLAG_ZSTD } else { 0 };
                                let env = seal(
                                    &chunk_key,
                                    &self.config.repo_id,
                                    BlobKind::Chunk,
                                    flags,
                                    &c.id,
                                    &payload,
                                )?;
                                pending_bytes = pending_bytes.saturating_add(env.len() as u64);
                                new_bytes = new_bytes.saturating_add(env.len() as u64);
                                pending_chunks.insert(c.id, (env, c.data.len() as u32, flags));
                                all_new_chunk_ids.push(c.id);
                                new_chunks += 1;
                                // Incremental pack flush to keep peak RAM bounded by pack_target_bytes.
                                if pending_bytes >= pack_target_bytes {
                                    let to_flush = std::mem::take(&mut pending_chunks);
                                    for cid in to_flush.keys() {
                                        flushed_chunk_ids.insert(*cid);
                                    }
                                    let (_, w) = self.write_pack_and_index(to_flush)?;
                                    flushed_pack_bytes = flushed_pack_bytes.saturating_add(w);
                                    pending_bytes = 0;
                                }
                            }
                            c.data.zeroize();
                            obs.progress(Update {
                                files: regular_files + 1,
                                current: Some(&path),
                                new_bytes,
                                reused_chunks,
                                ..Update::new(Phase::Pack, file_base + in_file.min(fm.size), None)
                            });
                        }
                        if read_failed {
                            // Chunks already packed stay unreferenced until `prune`.
                            warnings_count += 1;
                            continue;
                        }
                        logical_bytes = logical_bytes.saturating_add(fm.size);
                        regular_files += 1;
                        // Only a file that is really in the snapshot can be a hardlink target.
                        if fm.nlink > 1 {
                            seen_inodes.insert((fm.dev, fm.ino), child_segs.clone());
                        }
                        obs.progress(Update {
                            files: regular_files,
                            current: Some(&path),
                            new_bytes,
                            reused_chunks,
                            ..Update::new(Phase::Pack, logical_bytes, None)
                        });

                        files.push(SnapshotFileEntry {
                            segments: child_segs,
                            size: fm.size,
                            mode: fm.mode,
                            uid: fm.uid,
                            gid: fm.gid,
                            mtime_sec: fm.mtime_sec,
                            mtime_nsec: fm.mtime_nsec,
                            chunks: chunk_ids,
                            kind: EntryKind::Regular as u8,
                            atime_sec: fm.atime_sec,
                            atime_nsec: fm.atime_nsec,
                            rdev_major: 0,
                            rdev_minor: 0,
                            symlink_target: None,
                            hardlink_target: None,
                            xattrs,
                            sparse_extents,
                        });
                    }
                }
            }
        }

        if obs.is_cancelled() {
            return Err(RepoError::Cancelled);
        }
        obs.progress(Update {
            files: regular_files,
            new_bytes,
            reused_chunks,
            ..Update::new(Phase::Commit, logical_bytes, None)
        });

        // 1. Flush remaining immutable packfile + 2. commit authenticated index
        let written_pack_bytes = if !pending_chunks.is_empty() {
            let (_, written) = self.write_pack_and_index(pending_chunks)?;
            flushed_pack_bytes.saturating_add(written)
        } else {
            flushed_pack_bytes
        };

        // 3. Commit snapshot manifest LAST
        let host = std::env::var("HOSTNAME")
            .or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
            .unwrap_or_else(|_| "unknown".to_string());
        let manifest = SnapshotManifest {
            version: 1,
            created_at_ns: now_ns(),
            host,
            // Absolute, so that `.` in two different folders is never taken for one source.
            source_root: fs::canonicalize(source)
                .unwrap_or_else(|_| source.to_path_buf())
                .to_string_lossy()
                .into_owned(),
            files_total: files.len() as u64,
            logical_bytes,
            warnings_count,
            files,
            stats: Some(SnapshotStats {
                added_bytes: written_pack_bytes,
                new_chunks,
                reused_chunks,
                duration_ms: started.elapsed().as_millis() as u64,
            }),
        };
        let snap_cbor = cbor_encode(&manifest)?;
        let snap_id = blake3_hash(&snap_cbor);
        let snap_env = seal(
            &snap_key,
            &self.config.repo_id,
            BlobKind::Snapshot,
            FLAG_METADATA,
            &snap_id,
            &snap_cbor,
        )?;
        let snap_id_hex = hex::encode(snap_id);
        // The last point where a cancel (or a lost remote lock) still saves no snapshot.
        if obs.is_cancelled() {
            return Err(RepoError::Cancelled);
        }
        self.backend
            .put_atomic(&format!("snapshots/{snap_id_hex}"), &snap_env)?;

        Ok(BackupSummary {
            snapshot_id: snap_id_hex,
            files_total: manifest.files_total,
            logical_bytes,
            new_chunks,
            reused_chunks,
            written_pack_bytes,
            warnings_count,
            regular_files,
            new_chunk_ids: all_new_chunk_ids,
        })
    }

    /// Dedup-aware preflight estimate of bytes that a backup would write to storage.
    /// When the repository has no snapshots yet, returns raw logical bytes from `scan_tree`
    /// quickly; on repeat backups, chunks files against the existing index to avoid false-positive
    /// low-space aborts.
    pub fn estimate_new_bytes(
        &self,
        source: &Path,
        opts: &BackupOptions,
    ) -> Result<(ScanSummary, u64), RepoError> {
        let scan = scan_tree(source, opts)?;
        let new_bytes = self.estimate_new_bytes_observed(source, opts, &scan, &Silent)?;
        Ok((scan, new_bytes))
    }

    /// Like [`Self::estimate_new_bytes`], reusing an already-computed [`ScanSummary`],
    /// reporting progress through `obs`, and honouring cooperative cancellation.
    pub fn estimate_new_bytes_observed(
        &self,
        source: &Path,
        opts: &BackupOptions,
        scan: &ScanSummary,
        obs: &dyn Observer,
    ) -> Result<u64, RepoError> {
        let existing_index = self.load_index_map()?;
        if existing_index.is_empty() {
            return Ok(scan.bytes);
        }
        let chunk_cfg = ChunkConfig {
            min_size: self.config.chunk_min,
            avg_size: self.config.chunk_avg,
            max_size: self.config.chunk_max,
        };
        let root_dev = FileMeta::from_std(&fs::metadata(source)?).dev;
        let mut seen_chunks: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut new_bytes = 0u64;
        let mut reused_chunks = 0u64;
        let mut files_done = 0u64;
        let mut bytes_done = 0u64;
        let mut stack: Vec<(PathBuf, Vec<Vec<u8>>)> = vec![(source.to_path_buf(), Vec::new())];
        while let Some((dir, rel_segs)) = stack.pop() {
            if obs.is_cancelled() {
                return Err(RepoError::Cancelled);
            }
            if is_virtual_fs(&dir) {
                continue;
            }
            if opts.exclude_caches && !rel_segs.is_empty() && is_valid_cachedir_tag(&dir) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(|r| r.ok()) {
                if obs.is_cancelled() {
                    return Err(RepoError::Cancelled);
                }
                let raw_name = os_str_to_bytes(&entry.file_name());
                if validate_entry_name(&raw_name).is_err() {
                    continue;
                }
                let mut child_segs = rel_segs.clone();
                child_segs.push(raw_name);
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let fm = FileMeta::from_std(&meta);
                let is_dir = fm.kind == EntryKind::Directory;
                if match_exclude_rule(
                    &segments_to_rel_bytes(&child_segs),
                    is_dir,
                    &opts.excludes,
                    &opts.includes,
                )
                .is_some()
                {
                    continue;
                }
                if opts.one_file_system && fm.dev != root_dev && fm.kind != EntryKind::Symlink {
                    continue;
                }
                match fm.kind {
                    EntryKind::Directory => stack.push((path, child_segs)),
                    EntryKind::Regular => {
                        if fm.nlink > 1 && !seen_inodes.insert((fm.dev, fm.ino)) {
                            continue;
                        }
                        let file_base = bytes_done;
                        let Ok(mut f) = open_nofollow_read(&path) else {
                            continue;
                        };
                        let extents = detect_sparse_extents(&f, fm.size);
                        let is_sparse = extents.len() > 1
                            || extents
                                .first()
                                .is_some_and(|e| e.offset != 0 || e.len != fm.size);
                        let sparse_extents: Vec<(u64, u64)> = if is_sparse {
                            extents.iter().map(|e| (e.offset, e.len)).collect()
                        } else {
                            Vec::new()
                        };
                        let reader: Box<dyn Read + '_> = if is_sparse {
                            Box::new(ExtentReader::new(&mut f, &sparse_extents))
                        } else {
                            Box::new(&mut f)
                        };
                        let mut in_file = 0u64;
                        if let Ok(chunks) = chunk_reader(reader, chunk_cfg) {
                            for c in chunks.flatten() {
                                if obs.is_cancelled() {
                                    return Err(RepoError::Cancelled);
                                }
                                let clen = c.data.len() as u64;
                                in_file = in_file.saturating_add(clen);
                                if !existing_index.contains_key(&c.id) && seen_chunks.insert(c.id) {
                                    new_bytes = new_bytes.saturating_add(clen);
                                } else {
                                    reused_chunks = reused_chunks.saturating_add(1);
                                }
                                obs.progress(Update {
                                    files: files_done,
                                    current: Some(&path),
                                    new_bytes,
                                    reused_chunks,
                                    ..Update::new(
                                        Phase::Estimate,
                                        file_base.saturating_add(in_file.min(fm.size)),
                                        Some(scan.bytes),
                                    )
                                });
                            }
                        };
                        files_done = files_done.saturating_add(1);
                        bytes_done = bytes_done.saturating_add(fm.size);
                        obs.progress(Update {
                            files: files_done,
                            current: Some(&path),
                            new_bytes,
                            reused_chunks,
                            ..Update::new(Phase::Estimate, bytes_done, Some(scan.bytes))
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(new_bytes)
    }

    /// Delete snapshot manifests (full 64-hex IDs). Data stays in the packs until `prune`
    /// reclaims it. Refuses to remove every snapshot, so a repository never ends up with none.
    pub fn forget_snapshots(&self, ids: &[String]) -> Result<usize, RepoError> {
        let existing: BTreeSet<String> = self
            .backend
            .list("snapshots/")?
            .into_iter()
            .map(|k| k.trim_start_matches("snapshots/").to_string())
            .collect();
        let unique: BTreeSet<&String> = ids.iter().collect();
        if let Some(missing) = unique.iter().find(|id| !existing.contains(**id)) {
            return Err(RepoError::SnapshotNotFound((*missing).clone()));
        }
        if !unique.is_empty() && unique.len() >= existing.len() {
            return Err(RepoError::UnsafeReclaim(
                "refusing to forget every snapshot; keep at least one".to_string(),
            ));
        }
        for id in &unique {
            self.backend.delete(&format!("snapshots/{id}"))?;
        }
        Ok(unique.len())
    }

    pub fn list_snapshots(&self) -> Result<Vec<(String, SnapshotManifest)>, RepoError> {
        let snap_key = self.master_key.derive_subkey(BlobKind::Snapshot);
        let mut out = Vec::new();
        for key in self.backend.list("snapshots/")? {
            let id_hex = key.trim_start_matches("snapshots/");
            let mut obj_id = [0u8; 32];
            if hex::decode_to_slice(id_hex, &mut obj_id).is_err() {
                continue;
            }
            let env = self.backend.get(&key)?;
            let opened = open(
                &snap_key,
                &self.config.repo_id,
                BlobKind::Snapshot,
                &obj_id,
                &env,
            )?;
            let manifest: SnapshotManifest = cbor_decode(&opened.plaintext)?;
            out.push((id_hex.to_string(), manifest));
        }
        out.sort_by_key(|(_, m)| m.created_at_ns);
        Ok(out)
    }

    pub fn load_snapshot(&self, id_prefix: &str) -> Result<(String, SnapshotManifest), RepoError> {
        let snaps = self.list_snapshots()?;
        let matches: Vec<_> = snaps
            .into_iter()
            .filter(|(id, _)| id.starts_with(id_prefix))
            .collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => Err(RepoError::SnapshotNotFound(id_prefix.to_string())),
            _ => Err(RepoError::SnapshotNotFound(format!(
                "ambiguous snapshot prefix '{id_prefix}'"
            ))),
        }
    }

    pub fn restore(&self, id_prefix: &str, target_dir: &Path) -> Result<u64, RepoError> {
        self.restore_with_options(id_prefix, target_dir, true)
    }

    /// Restore a snapshot with full Linux fidelity: `0600` `.tmp` files, sparse holes,
    /// symlinks, hardlinks, FIFOs, bottom-up post-order directory mode/mtime, and
    /// strict `chown -> chmod -> xattr` ordering.
    pub fn restore_with_options(
        &self,
        id_prefix: &str,
        target_dir: &Path,
        allow_lossy_metadata: bool,
    ) -> Result<u64, RepoError> {
        self.restore_observed(id_prefix, target_dir, allow_lossy_metadata, &Silent)
    }

    /// Like [`Self::restore_with_options`], reporting progress and honouring cancellation.
    pub fn restore_observed(
        &self,
        id_prefix: &str,
        target_dir: &Path,
        allow_lossy_metadata: bool,
        obs: &dyn Observer,
    ) -> Result<u64, RepoError> {
        let (_, manifest) = self.load_snapshot(id_prefix)?;
        let index = self.load_index_map()?;
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        fs::create_dir_all(target_dir)?;

        // Pre-validate manifest against symlink write-through escape:
        // collect every symlink path and reject any entry that traverses through a symlink.
        let mut symlink_paths: BTreeSet<Vec<Vec<u8>>> = BTreeSet::new();
        for entry in &manifest.files {
            if EntryKind::from_u8(entry.kind) == EntryKind::Symlink {
                symlink_paths.insert(entry.segments.clone());
            }
        }
        for entry in &manifest.files {
            for prefix_len in 1..entry.segments.len() {
                let prefix = entry.segments[..prefix_len].to_vec();
                if symlink_paths.contains(&prefix) {
                    return Err(RepoError::CorruptPack(format!(
                        "unsafe manifest: entry traverses symlink component '{}'",
                        segments_to_pathbuf(&prefix)?.display()
                    )));
                }
            }
        }

        // Open target_dir itself with O_DIRECTORY | O_NOFOLLOW to anchor dirfd traversal.
        #[cfg(unix)]
        let root_dirfd = {
            use rustix::fs::{open, Mode, OFlags};
            open(
                target_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| RepoError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?
        };

        let mut dirs_postorder: Vec<(PathBuf, SnapshotFileEntry)> = Vec::new();
        let mut hardlinks: Vec<(PathBuf, PathBuf, SnapshotFileEntry)> = Vec::new();
        let mut deferred_symlinks: Vec<(PathBuf, SnapshotFileEntry)> = Vec::new();
        let mut restored_count = 0u64;

        let total_bytes: u64 = manifest
            .files
            .iter()
            .filter(|f| {
                EntryKind::from_u8(f.kind) == EntryKind::Regular && f.hardlink_target.is_none()
            })
            .fold(0u64, |acc, f| acc.saturating_add(f.size));
        let mut done_bytes = 0u64;
        let mut done_files = 0u64;

        for f in manifest.files {
            if obs.is_cancelled() {
                return Err(RepoError::Cancelled);
            }
            let rel = segments_to_pathbuf(&f.segments)?;
            let dest = target_dir.join(&rel);
            let kind = EntryKind::from_u8(f.kind);

            match kind {
                EntryKind::Directory => {
                    #[cfg(unix)]
                    let _ = ensure_subdir_nofollow(&root_dirfd, &f.segments)?;
                    #[cfg(not(unix))]
                    fs::create_dir_all(&dest)?;
                    dirs_postorder.push((dest, f));
                    restored_count += 1;
                }
                EntryKind::Symlink => {
                    // Defer symlink creation until after regular files, dirs, and hardlinks.
                    deferred_symlinks.push((dest, f));
                }
                EntryKind::Fifo => {
                    #[cfg(unix)]
                    if f.segments.len() > 1 {
                        let _ = ensure_subdir_nofollow(
                            &root_dirfd,
                            &f.segments[..f.segments.len() - 1],
                        )?;
                    }
                    #[cfg(not(unix))]
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if dest.symlink_metadata().is_ok() {
                        let _ = fs::remove_file(&dest);
                    }
                    create_fifo(&dest, f.mode)?;
                    restore_ownership_mode_xattr(
                        &dest,
                        f.uid,
                        f.gid,
                        f.mode,
                        &f.xattrs,
                        false,
                        allow_lossy_metadata,
                    )?;
                    restored_count += 1;
                }
                EntryKind::Socket | EntryKind::BlockDevice | EntryKind::CharDevice => {
                    if !allow_lossy_metadata {
                        return Err(RepoError::Meta(MetaError::Metadata(format!(
                            "cannot restore special node '{}' without root privileges",
                            rel.display()
                        ))));
                    }
                    restored_count += 1;
                }
                EntryKind::Regular => {
                    if let Some(hl_segs) = &f.hardlink_target {
                        let hl_rel = segments_to_pathbuf(hl_segs)?;
                        // Reject hardlink targets traversing a manifest symlink.
                        for prefix_len in 1..=hl_segs.len() {
                            if symlink_paths.contains(&hl_segs[..prefix_len]) {
                                return Err(RepoError::CorruptPack(
                                    "unsafe manifest: hardlink target references symlink"
                                        .to_string(),
                                ));
                            }
                        }
                        #[cfg(unix)]
                        if f.segments.len() > 1 {
                            let _ = ensure_subdir_nofollow(
                                &root_dirfd,
                                &f.segments[..f.segments.len() - 1],
                            )?;
                        }
                        #[cfg(not(unix))]
                        if let Some(parent) = dest.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        hardlinks.push((target_dir.join(hl_rel), dest, f));
                        continue;
                    }

                    // Writes the content into the temp file one chunk at a time.
                    let fill = |out: &mut fs::File| -> Result<(), RepoError> {
                        let mut writer = ContentWriter::new(
                            out,
                            f.size,
                            &f.sparse_extents,
                            f.chunks.is_empty(),
                        )?;
                        let mut so_far = 0u64;
                        for cid in &f.chunks {
                            if obs.is_cancelled() {
                                return Err(RepoError::Cancelled);
                            }
                            let loc = index
                                .get(cid)
                                .ok_or_else(|| RepoError::MissingChunk(hex::encode(cid)))?;
                            let env = self.backend.get_range(
                                &pack_key(&loc.pack_id),
                                loc.offset,
                                loc.stored_len as usize,
                            )?;
                            let opened =
                                open(&chunk_key, &self.config.repo_id, BlobKind::Chunk, cid, &env)?;
                            let plain = if opened.flags & FLAG_ZSTD != 0 {
                                decompress_exact(&opened.plaintext, loc.plain_len as usize)?
                            } else {
                                opened.plaintext
                            };
                            if blake3_hash(&plain) != *cid {
                                return Err(RepoError::CorruptPack(format!(
                                    "BLAKE3 mismatch for chunk {}",
                                    hex::encode(cid)
                                )));
                            }
                            writer.write(&plain)?;
                            so_far = so_far.saturating_add(plain.len() as u64);
                            obs.progress(Update {
                                files: done_files,
                                current: Some(&rel),
                                ..Update::new(
                                    Phase::Restore,
                                    done_bytes + so_far.min(f.size),
                                    Some(total_bytes),
                                )
                            });
                        }
                        writer.finish()
                    };

                    // Walk parent directories strictly via dirfd + openat(O_DIRECTORY | O_NOFOLLOW)
                    // and publish via O_CREAT|O_EXCL|O_NOFOLLOW temp file -> fsync -> renameat.
                    let tmp_name = format!(
                        ".kista.{:x}.{}.restore.tmp",
                        std::process::id(),
                        restored_count
                    );
                    #[cfg(unix)]
                    {
                        use rustix::fs::{openat, renameat, Mode, OFlags};
                        let parent_fd = if f.segments.len() > 1 {
                            Some(ensure_subdir_nofollow(
                                &root_dirfd,
                                &f.segments[..f.segments.len() - 1],
                            )?)
                        } else {
                            None
                        };
                        let dir_ref = parent_fd.as_ref().unwrap_or(&root_dirfd);
                        let leaf = f.segments.last().ok_or_else(|| {
                            RepoError::CorruptPack("empty regular entry path".to_string())
                        })?;
                        let leaf_os = std::ffi::OsStr::from_bytes(leaf);
                        use std::os::unix::ffi::OsStrExt;
                        let fd = openat(
                            dir_ref,
                            tmp_name.as_str(),
                            OFlags::WRONLY
                                | OFlags::CREATE
                                | OFlags::EXCL
                                | OFlags::NOFOLLOW
                                | OFlags::CLOEXEC,
                            Mode::from_raw_mode(0o600),
                        )
                        .map_err(|e| {
                            RepoError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()))
                        })?;
                        let mut out = fs::File::from(fd);
                        if let Err(e) = fill(&mut out).and_then(|()| Ok(out.sync_all()?)) {
                            drop(out);
                            // A cancelled or failed restore leaves no half-written temp file.
                            let _ = rustix::fs::unlinkat(
                                dir_ref,
                                tmp_name.as_str(),
                                rustix::fs::AtFlags::empty(),
                            );
                            return Err(e);
                        }
                        drop(out);
                        renameat(dir_ref, tmp_name.as_str(), dir_ref, leaf_os).map_err(|e| {
                            RepoError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()))
                        })?;
                    }
                    #[cfg(not(unix))]
                    {
                        if let Some(parent) = dest.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        let tmp_path = dest.with_file_name(&tmp_name);
                        let mut out = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&tmp_path)?;
                        if let Err(e) = fill(&mut out).and_then(|()| Ok(out.sync_all()?)) {
                            drop(out);
                            let _ = fs::remove_file(&tmp_path);
                            return Err(e);
                        }
                        drop(out);
                        fs::rename(&tmp_path, &dest)?;
                    }

                    restore_ownership_mode_xattr(
                        &dest,
                        f.uid,
                        f.gid,
                        f.mode,
                        &f.xattrs,
                        false,
                        allow_lossy_metadata,
                    )?;
                    set_file_times_ns(
                        &dest,
                        f.atime_sec,
                        f.atime_nsec,
                        f.mtime_sec,
                        f.mtime_nsec,
                        allow_lossy_metadata,
                    )?;
                    restored_count += 1;
                    done_bytes = done_bytes.saturating_add(f.size);
                    done_files += 1;
                    obs.progress(Update {
                        files: done_files,
                        current: Some(&rel),
                        ..Update::new(Phase::Restore, done_bytes, Some(total_bytes))
                    });
                }
            }
        }

        // Create hardlinks after target regular files exist
        for (src_path, dst_path, _f) in hardlinks {
            if dst_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dst_path);
            }
            fs::hard_link(&src_path, &dst_path)?;
            restored_count += 1;
        }

        // Second pass: create symlinks only after all regular files, dirs, and hardlinks exist.
        for (dest, f) in deferred_symlinks {
            #[cfg(unix)]
            {
                use rustix::fs::{symlinkat, unlinkat, AtFlags};
                use std::ffi::OsStr;
                use std::os::unix::ffi::OsStrExt;
                let parent_fd = if f.segments.len() > 1 {
                    Some(ensure_subdir_nofollow(
                        &root_dirfd,
                        &f.segments[..f.segments.len() - 1],
                    )?)
                } else {
                    None
                };
                let dir_ref = parent_fd.as_ref().unwrap_or(&root_dirfd);
                let leaf = f.segments.last().ok_or_else(|| {
                    RepoError::CorruptPack("empty symlink entry path".to_string())
                })?;
                let leaf_os = OsStr::from_bytes(leaf);
                if let Some(raw_target) = &f.symlink_target {
                    let _ = unlinkat(dir_ref, leaf_os, AtFlags::empty());
                    symlinkat(OsStr::from_bytes(raw_target), dir_ref, leaf_os).map_err(|e| {
                        RepoError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()))
                    })?;
                }
            }
            #[cfg(not(unix))]
            let _ = &dest;
            restore_ownership_mode_xattr(
                &dest,
                f.uid,
                f.gid,
                f.mode,
                &f.xattrs,
                true,
                allow_lossy_metadata,
            )?;
            set_file_times_ns(
                &dest,
                f.atime_sec,
                f.atime_nsec,
                f.mtime_sec,
                f.mtime_nsec,
                allow_lossy_metadata,
            )?;
            restored_count += 1;
        }

        // Bottom-up post-order directory mode/ownership/xattr/mtime restore
        // (so read-only dirs like 0555 never block writing files inside them).
        dirs_postorder.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
        for (dir_path, f) in dirs_postorder {
            restore_ownership_mode_xattr(
                &dir_path,
                f.uid,
                f.gid,
                f.mode,
                &f.xattrs,
                false,
                allow_lossy_metadata,
            )?;
            set_file_times_ns(
                &dir_path,
                f.atime_sec,
                f.atime_nsec,
                f.mtime_sec,
                f.mtime_nsec,
                allow_lossy_metadata,
            )?;
        }

        Ok(restored_count)
    }

    /// Collect all live chunk IDs referenced across every committed snapshot.
    fn live_chunk_ids(&self) -> Result<(usize, BTreeSet<[u8; 32]>), RepoError> {
        let snaps = self.list_snapshots()?;
        let mut live = BTreeSet::new();
        for (_, m) in &snaps {
            for f in &m.files {
                for cid in &f.chunks {
                    live.insert(*cid);
                }
            }
        }
        Ok((snaps.len(), live))
    }

    /// Load raw decoded index files paired with their object keys, sorted oldest -> newest.
    fn load_index_files(&self) -> Result<Vec<(String, IndexFile)>, RepoError> {
        let idx_key = self.master_key.derive_subkey(BlobKind::Index);
        let mut loaded: Vec<(i64, String, IndexFile)> = Vec::new();
        for key in self.backend.list("index/")? {
            let env = self.backend.get(&key)?;
            let id_hex = key.trim_start_matches("index/");
            let mut obj_id = [0u8; 32];
            hex::decode_to_slice(id_hex, &mut obj_id)
                .map_err(|_| RepoError::CorruptPack(format!("bad index id: {id_hex}")))?;
            let opened = open(
                &idx_key,
                &self.config.repo_id,
                BlobKind::Index,
                &obj_id,
                &env,
            )?;
            let idx: IndexFile = cbor_decode(&opened.plaintext)?;
            loaded.push((idx.created_at_ns, key, idx));
        }
        loaded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(loaded.into_iter().map(|(_, k, i)| (k, i)).collect())
    }

    /// Write a consolidated index containing only entries pointing to live packs.
    fn write_consolidated_index(
        &self,
        live_entries: &BTreeMap<[u8; 32], ChunkLoc>,
    ) -> Result<(), RepoError> {
        if live_entries.is_empty() {
            return Ok(());
        }
        let mut pack_list: Vec<[u8; 32]> = Vec::new();
        let mut pack_pos: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        let mut chunks: Vec<IndexChunkRecord> = Vec::with_capacity(live_entries.len());
        for (cid, loc) in live_entries {
            let idx = *pack_pos.entry(loc.pack_id).or_insert_with(|| {
                let pos = pack_list.len() as u32;
                pack_list.push(loc.pack_id);
                pos
            });
            chunks.push(IndexChunkRecord {
                chunk_id: *cid,
                pack_index: idx,
                offset: loc.offset,
                stored_len: loc.stored_len,
                plain_len: loc.plain_len,
                flags: loc.flags,
            });
        }
        let index_file = IndexFile {
            version: 1,
            created_at_ns: now_ns(),
            packs: pack_list,
            chunks,
        };
        let index_cbor = cbor_encode(&index_file)?;
        let index_id = blake3_hash(&index_cbor);
        let index_key = self.master_key.derive_subkey(BlobKind::Index);
        let index_env = seal(
            &index_key,
            &self.config.repo_id,
            BlobKind::Index,
            FLAG_METADATA,
            &index_id,
            &index_cbor,
        )?;
        self.backend
            .put_atomic(&format!("index/{}", hex::encode(index_id)), &index_env)?;
        Ok(())
    }

    /// Two-phase safe `prune`: removes only completely unreferenced packfiles older than `grace_hours`.
    /// Fails closed when snapshots exist but `index/` is empty/missing or incomplete,
    /// when a pack timestamp is unavailable and `grace_hours > 0`, or on forward clock skew.
    /// Rewrites consolidated index and removes obsolete index files strictly BEFORE deleting packs.
    pub fn prune(&self, grace_hours: u64, dry_run: bool) -> Result<PruneReport, RepoError> {
        let (snap_count, live_chunks) = self.live_chunk_ids()?;
        let pack_keys = self.backend.list("packs/")?;
        if snap_count == 0 && !pack_keys.is_empty() {
            return Err(RepoError::UnsafeReclaim(
                "zero committed snapshots found; refusing to prune packfiles".to_string(),
            ));
        }

        let index_files = self.load_index_files()?;
        let index = self.load_index_map()?;

        // Fail closed if live chunks exist but index is empty/missing or incomplete!
        if !live_chunks.is_empty() && index.is_empty() {
            return Err(RepoError::UnsafeReclaim(
                "index/ is empty or missing while snapshots reference live chunks; run index rebuild first".to_string(),
            ));
        }
        let mut live_packs = BTreeSet::new();
        for cid in &live_chunks {
            let loc = index.get(cid).ok_or_else(|| {
                RepoError::UnsafeReclaim(format!(
                    "live chunk {} missing from index; refusing to prune",
                    hex::encode(cid)
                ))
            })?;
            let pk = pack_key(&loc.pack_id);
            live_packs.insert(pk);
        }
        for pk in &live_packs {
            if !pack_keys.contains(pk) {
                return Err(RepoError::UnsafeReclaim(format!(
                    "live pack {pk} referenced by snapshot is missing from storage; refusing to prune"
                )));
            }
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let grace_secs = grace_hours.saturating_mul(3600);

        let mut unreferenced: BTreeSet<String> = BTreeSet::new();
        let mut reclaimed_bytes = 0u64;
        for pk in &pack_keys {
            if !live_packs.contains(pk) {
                if grace_hours > 0 {
                    match self.backend.mtime_unix_secs(pk)? {
                        Some(mtime) => {
                            // Clock-skew fail-safe: future mtime is treated as age 0 (spared).
                            let age = now_secs.saturating_sub(mtime);
                            if age < grace_secs {
                                continue;
                            }
                        }
                        None => {
                            // Fail-safe: cannot prove object is older than grace window.
                            continue;
                        }
                    }
                }
                let len = self.backend.len(pk).unwrap_or(0);
                reclaimed_bytes = reclaimed_bytes.saturating_add(len);
                unreferenced.insert(pk.clone());
            }
        }

        let mut deleted = 0usize;
        if !dry_run && !unreferenced.is_empty() {
            // Identify obsolete index files referencing any pack we are about to delete.
            let obsolete_idx_keys: Vec<String> = index_files
                .iter()
                .filter(|(_, idx)| {
                    idx.packs
                        .iter()
                        .any(|pid| unreferenced.contains(&pack_key(pid)))
                })
                .map(|(k, _)| k.clone())
                .collect();

            if !obsolete_idx_keys.is_empty() {
                // 1. Write new consolidated index containing ONLY live chunks in live packs.
                let live_index_entries: BTreeMap<[u8; 32], ChunkLoc> = index
                    .into_iter()
                    .filter(|(cid, loc)| {
                        live_chunks.contains(cid) && live_packs.contains(&pack_key(&loc.pack_id))
                    })
                    .collect();
                self.write_consolidated_index(&live_index_entries)?;
                // 2. Delete obsolete index files pointing to dead packs BEFORE deleting those packs.
                for ik in &obsolete_idx_keys {
                    self.backend.delete(ik)?;
                }
            }

            // 3. Finally delete unreferenced packfiles.
            for pk in &unreferenced {
                self.backend.delete(pk)?;
                deleted += 1;
            }
        }

        Ok(PruneReport {
            dry_run,
            snapshots_kept: snap_count,
            packs_scanned: pack_keys.len(),
            unreferenced_packs: unreferenced.len(),
            packs_deleted: deleted,
            reclaimed_bytes,
        })
    }

    /// Safe `repack`: rewrites packfiles whose dead byte percentage >= `dead_threshold_pct`
    /// into fresh immutable packs, writes consolidated index, removes obsolete index files,
    /// and ONLY THEN deletes old packs.
    pub fn repack(&self, dead_threshold_pct: u8, dry_run: bool) -> Result<RepackReport, RepoError> {
        let (snap_count, live_chunks) = self.live_chunk_ids()?;
        let pack_keys = self.backend.list("packs/")?;
        if snap_count == 0 {
            return Ok(RepackReport {
                dry_run,
                packs_scanned: pack_keys.len(),
                candidate_packs: 0,
                packs_repacked: 0,
                new_pack_bytes: 0,
                reclaimed_bytes: 0,
            });
        }

        let index_files = self.load_index_files()?;
        let index = self.load_index_map()?;
        if !live_chunks.is_empty() && index.is_empty() {
            return Err(RepoError::UnsafeReclaim(
                "index/ is empty or missing while snapshots reference live chunks; refusing to repack".to_string(),
            ));
        }

        let mut live_by_pack: BTreeMap<String, Vec<([u8; 32], ChunkLoc)>> = BTreeMap::new();
        let mut total_by_pack: BTreeMap<String, u64> = BTreeMap::new();
        for (cid, loc) in &index {
            let pk = pack_key(&loc.pack_id);
            *total_by_pack.entry(pk.clone()).or_insert(0) += loc.stored_len as u64;
            if live_chunks.contains(cid) {
                live_by_pack
                    .entry(pk)
                    .or_default()
                    .push((*cid, loc.clone()));
            }
        }

        let mut candidates: BTreeSet<String> = BTreeSet::new();
        let mut reclaimed_est = 0u64;
        for pk in &pack_keys {
            let total = *total_by_pack.get(pk).unwrap_or(&0);
            if total == 0 {
                continue;
            }
            let live_bytes: u64 = live_by_pack
                .get(pk)
                .map(|v| v.iter().map(|(_, l)| l.stored_len as u64).sum())
                .unwrap_or(0);
            let dead_bytes = total.saturating_sub(live_bytes);
            let dead_pct = (dead_bytes.saturating_mul(100)) / total;
            if dead_pct >= dead_threshold_pct as u64 && live_bytes > 0 {
                candidates.insert(pk.clone());
                reclaimed_est = reclaimed_est.saturating_add(dead_bytes);
            }
        }

        let mut new_pack_bytes = 0u64;
        let mut repacked = 0usize;
        if !dry_run && !candidates.is_empty() {
            let mut pending: BTreeMap<[u8; 32], (Vec<u8>, u32, u8)> = BTreeMap::new();
            for pk in &candidates {
                if let Some(entries) = live_by_pack.get(pk) {
                    for (cid, loc) in entries {
                        let env =
                            self.backend
                                .get_range(pk, loc.offset, loc.stored_len as usize)?;
                        pending.insert(*cid, (env, loc.plain_len, loc.flags));
                    }
                }
            }
            if !pending.is_empty() {
                let (_, written) = self.write_pack_and_index(pending)?;
                new_pack_bytes = written;
            }
            // Reload merged index (now points live chunks to the new pack),
            // write consolidated live-only index, and delete obsolete index files
            // referencing the old candidate packs BEFORE deleting those packs.
            let obsolete_idx_keys: Vec<String> = index_files
                .iter()
                .filter(|(_, idx)| {
                    idx.packs
                        .iter()
                        .any(|pid| candidates.contains(&pack_key(pid)))
                })
                .map(|(k, _)| k.clone())
                .collect();
            if !obsolete_idx_keys.is_empty() {
                let merged = self.load_index_map()?;
                let live_only: BTreeMap<[u8; 32], ChunkLoc> = merged
                    .into_iter()
                    .filter(|(cid, loc)| {
                        live_chunks.contains(cid) && !candidates.contains(&pack_key(&loc.pack_id))
                    })
                    .collect();
                self.write_consolidated_index(&live_only)?;
                for ik in &obsolete_idx_keys {
                    self.backend.delete(ik)?;
                }
            }
            for pk in &candidates {
                self.backend.delete(pk)?;
                repacked += 1;
            }
        }

        Ok(RepackReport {
            dry_run,
            packs_scanned: pack_keys.len(),
            candidate_packs: candidates.len(),
            packs_repacked: repacked,
            new_pack_bytes,
            reclaimed_bytes: reclaimed_est,
        })
    }

    /// Full integrity audit across every packfile, indexed chunk, and snapshot manifest.
    pub fn verify_all(&self) -> Result<VerifyReport, RepoError> {
        self.verify_sample(100)
    }

    /// Integrity audit checking pack headers/BLAKE3 + a deterministic `sample_pct%` of chunks.
    pub fn verify_sample(&self, sample_pct: u8) -> Result<VerifyReport, RepoError> {
        self.verify_observed(sample_pct, &Silent)
    }

    /// Like [`Self::verify_sample`], reporting progress and honouring cancellation.
    pub fn verify_observed(
        &self,
        sample_pct: u8,
        obs: &dyn Observer,
    ) -> Result<VerifyReport, RepoError> {
        self.verify_observed_prioritized(sample_pct, &[], obs)
    }

    /// Like [`Self::verify_observed`], checking `priority_chunks` (e.g. newly written chunks
    /// from the just-committed snapshot) first before filling the remaining sample budget
    /// evenly across existing chunks.
    pub fn verify_observed_prioritized(
        &self,
        sample_pct: u8,
        priority_chunks: &[[u8; 32]],
        obs: &dyn Observer,
    ) -> Result<VerifyReport, RepoError> {
        let pct = sample_pct.clamp(1, 100);
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        let mut report = VerifyReport {
            packs_checked: 0,
            chunks_checked: 0,
            chunks_total: 0,
            snapshots_checked: 0,
            ok: true,
            errors: Vec::new(),
        };

        let pack_list = self.backend.list("packs/")?;
        let pack_total = pack_list.len() as u64;
        for (n, key) in pack_list.into_iter().enumerate() {
            if obs.is_cancelled() {
                return Err(RepoError::Cancelled);
            }
            obs.progress(Update::new(Phase::Packs, n as u64, Some(pack_total)));
            let file_name = key.rsplit('/').next().unwrap_or("");
            let mut expected_pack_id = [0u8; 32];
            if hex::decode_to_slice(file_name, &mut expected_pack_id).is_err() {
                report.ok = false;
                report.errors.push(format!("invalid pack filename: {key}"));
                continue;
            }
            let raw = self.backend.get(&key)?;
            if blake3_hash(&raw) != expected_pack_id {
                report.ok = false;
                report
                    .errors
                    .push(format!("pack-id BLAKE3 mismatch: {key}"));
                continue;
            }
            if raw.len() < FOOTER_LEN {
                report.ok = false;
                report.errors.push(format!("truncated packfile: {key}"));
                continue;
            }
            if let Err(e) = decode_footer(&raw[raw.len() - FOOTER_LEN..], raw.len() as u64) {
                report.ok = false;
                report.errors.push(format!("{key}: {e}"));
                continue;
            }
            report.packs_checked += 1;
        }

        let (_, live_chunks) = self.live_chunk_ids()?;
        let loaded_index = self.load_index_map()?;
        if !live_chunks.is_empty() && loaded_index.is_empty() {
            report.ok = false;
            report.errors.push(
                "index/ is empty or missing while snapshots reference live chunks".to_string(),
            );
        } else {
            for cid in &live_chunks {
                if !loaded_index.contains_key(cid) {
                    report.ok = false;
                    report.errors.push(format!(
                        "live chunk missing from index: {}",
                        hex::encode(cid)
                    ));
                }
            }
        }
        let index: Vec<_> = loaded_index
            .into_iter()
            .filter(|(cid, _)| live_chunks.contains(cid))
            .collect();
        report.chunks_total = index.len();
        let target_count = if pct == 100 {
            index.len()
        } else {
            ((index.len() as u64 * u64::from(pct)).div_ceil(100)) as usize
        };
        let mut selected: Vec<_> = Vec::with_capacity(target_count);
        if !priority_chunks.is_empty() && pct < 100 {
            let prio: BTreeSet<[u8; 32]> = priority_chunks.iter().copied().collect();
            let mut rest = Vec::new();
            for item in index {
                if prio.contains(&item.0) && selected.len() < target_count {
                    selected.push(item);
                } else {
                    rest.push(item);
                }
            }
            let remaining = target_count.saturating_sub(selected.len());
            if remaining > 0 && !rest.is_empty() {
                let step = rest.len();
                for (i, item) in rest.into_iter().enumerate() {
                    if (i * remaining) % step < remaining {
                        selected.push(item);
                    }
                }
            }
        } else {
            // Evenly spread sample of exactly `pct` percent (rounded up).
            selected.extend(
                index
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| (*i as u64 * u64::from(pct)) % 100 < u64::from(pct))
                    .map(|(_, c)| c),
            );
        }
        let selected_total = selected.len() as u64;

        for (n, (cid, loc)) in selected.into_iter().enumerate() {
            if obs.is_cancelled() {
                return Err(RepoError::Cancelled);
            }
            obs.progress(Update::new(Phase::Chunks, n as u64, Some(selected_total)));
            match self.backend.get_range(
                &pack_key(&loc.pack_id),
                loc.offset,
                loc.stored_len as usize,
            ) {
                Ok(env) => match open(
                    &chunk_key,
                    &self.config.repo_id,
                    BlobKind::Chunk,
                    &cid,
                    &env,
                ) {
                    Ok(opened) => {
                        let plain = if opened.flags & FLAG_ZSTD != 0 {
                            decompress_exact(&opened.plaintext, loc.plain_len as usize)
                        } else {
                            Ok(opened.plaintext)
                        };
                        match plain {
                            Ok(bytes) if blake3_hash(&bytes) == cid => {
                                report.chunks_checked += 1;
                            }
                            _ => {
                                report.ok = false;
                                report.errors.push(format!(
                                    "chunk hash/size mismatch: {}",
                                    hex::encode(cid)
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        report.ok = false;
                        report
                            .errors
                            .push(format!("chunk AEAD failed {}: {e}", hex::encode(cid)));
                    }
                },
                Err(e) => {
                    report.ok = false;
                    report
                        .errors
                        .push(format!("chunk read failed {}: {e}", hex::encode(cid)));
                }
            }
        }

        match self.list_snapshots() {
            Ok(snaps) => report.snapshots_checked = snaps.len(),
            Err(e) => {
                report.ok = false;
                report.errors.push(format!("snapshot verify failed: {e}"));
            }
        }
        Ok(report)
    }
}

/// Walk/create relative directory segments strictly via `dirfd + openat(..., O_DIRECTORY | O_NOFOLLOW)`
/// so a symlink anywhere inside `target_dir` can never redirect extraction outside `target_dir`.
#[cfg(unix)]
/// Reads the data extents of a sparse file back to back, skipping the holes.
struct ExtentReader<'a> {
    file: &'a mut fs::File,
    extents: std::slice::Iter<'a, (u64, u64)>,
    left: u64,
}

impl<'a> ExtentReader<'a> {
    fn new(file: &'a mut fs::File, extents: &'a [(u64, u64)]) -> Self {
        Self {
            file,
            extents: extents.iter(),
            left: 0,
        }
    }
}

impl Read for ExtentReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.left == 0 {
            let Some(&(offset, len)) = self.extents.next() else {
                return Ok(0);
            };
            self.file.seek(SeekFrom::Start(offset))?;
            self.left = len;
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let got = self.file.read(&mut buf[..want])?;
        if got == 0 && want > 0 {
            // The file shrank while it was being read.
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= got as u64;
        Ok(got)
    }
}

/// Writes a file's content in order, placing sparse data back at its offsets.
struct ContentWriter<'a> {
    out: &'a mut fs::File,
    extents: &'a [(u64, u64)],
    next: usize,
    left: u64,
}

impl<'a> ContentWriter<'a> {
    fn new(
        out: &'a mut fs::File,
        size: u64,
        extents: &'a [(u64, u64)],
        no_content: bool,
    ) -> Result<Self, RepoError> {
        // Holes (including a file that is one big hole) come from setting the length.
        if !extents.is_empty() || no_content {
            out.set_len(size)?;
        }
        Ok(Self {
            out,
            extents,
            next: 0,
            left: 0,
        })
    }

    fn write(&mut self, mut data: &[u8]) -> Result<(), RepoError> {
        if self.extents.is_empty() {
            self.out.write_all(data)?;
            return Ok(());
        }
        while !data.is_empty() {
            if self.left == 0 {
                let &(offset, len) = self.extents.get(self.next).ok_or_else(|| {
                    RepoError::CorruptPack("content is longer than its sparse extents".into())
                })?;
                self.next += 1;
                self.out.seek(SeekFrom::Start(offset))?;
                self.left = len;
                continue;
            }
            let take = data
                .len()
                .min(usize::try_from(self.left).unwrap_or(usize::MAX));
            self.out.write_all(&data[..take])?;
            self.left -= take as u64;
            data = &data[take..];
        }
        Ok(())
    }

    fn finish(self) -> Result<(), RepoError> {
        if self.left > 0 || self.extents[self.next..].iter().any(|&(_, len)| len > 0) {
            return Err(RepoError::CorruptPack(
                "sparse extent exceeds restored payload".to_string(),
            ));
        }
        Ok(())
    }
}

fn ensure_subdir_nofollow(
    root: &std::os::fd::OwnedFd,
    segments: &[Vec<u8>],
) -> Result<std::os::fd::OwnedFd, RepoError> {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let mut cur = openat(
        root,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| RepoError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;

    for seg in segments {
        let os = OsStr::from_bytes(seg);
        match mkdirat(&cur, os, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => {
                return Err(RepoError::Io(std::io::Error::from_raw_os_error(
                    e.raw_os_error(),
                )));
            }
        }
        cur = openat(
            &cur,
            os,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| RepoError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;
    }
    Ok(cur)
}

// ==================== FIXED-SIZE SERDE BYTE HELPERS ====================

mod serde_bytes_32 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let v: Vec<u8> = serde::Deserialize::deserialize(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected exactly 32 bytes"))
    }
}

mod serde_bytes_16 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let v: Vec<u8> = serde::Deserialize::deserialize(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected exactly 16 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kista_backend::MemoryBackend;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn footer_roundtrip_and_corruption_checks() {
        let f = PackFooter {
            trailer_version: TRAILER_VERSION,
            trailer_offset: 1000,
            trailer_len: 50,
        };
        let enc = encode_footer(f);
        assert_eq!(decode_footer(&enc, 1070).expect("valid"), f);
        assert!(decode_footer(&enc, 1069).is_err());

        let mut bad = enc;
        bad[0] = b'X';
        assert!(decode_footer(&bad, 1070).is_err());
    }

    #[test]
    fn end_to_end_backup_restore_verify_and_bitflip() {
        let tmp = std::env::temp_dir().join(format!("kista_repo_test_{}", std::process::id()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(src.join("sub")).expect("mkdir");
        fs::write(src.join("hello.txt"), b"Hello, kista Iron Core!").expect("write");
        fs::write(src.join("empty.bin"), b"").expect("write empty");
        fs::write(src.join("sub/data.bin"), vec![0xABu8; 4096]).expect("write bin");

        let backend = MemoryBackend::new();
        let (repo, recovery) = Repository::init(&backend, b"test-pass", fast_kdf()).expect("init");
        assert_eq!(recovery.len(), 64);

        let sum = repo.backup_dir(&src).expect("backup");
        assert_eq!(sum.warnings_count, 0);

        let reopened = Repository::open_with_passphrase(&backend, b"test-pass").expect("reopen");
        assert!(Repository::open_with_passphrase(&backend, b"wrong").is_err());

        let restored = reopened
            .restore(&sum.snapshot_id[0..8], &dst)
            .expect("restore");
        assert!(restored >= 3);
        assert_eq!(
            fs::read(dst.join("hello.txt")).expect("read"),
            b"Hello, kista Iron Core!"
        );
        assert_eq!(fs::read(dst.join("empty.bin")).expect("read empty"), b"");
        assert_eq!(
            fs::read(dst.join("sub/data.bin")).expect("read bin"),
            vec![0xABu8; 4096]
        );

        let ok_report = reopened.verify_all().expect("verify");
        assert!(ok_report.ok);
        assert_eq!(ok_report.packs_checked, 1);
        assert_eq!(ok_report.snapshots_checked, 1);

        let sample = reopened.verify_sample(5).expect("sample verify");
        assert!(sample.ok);
        assert!(sample.chunks_checked >= 1);

        // Inject 1-bit flip into packfile and verify catches it
        let packs = backend.list("packs/").expect("list packs");
        let mut raw = backend.get(&packs[0]).expect("get pack");
        raw[0] ^= 0x01;
        backend.put_atomic(&packs[0], &raw).expect("corrupt pack");
        let bad_report = reopened.verify_all().expect("verify bad");
        assert!(!bad_report.ok);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn trailer_rejects_duplicates_and_overlaps() {
        let dup = PackTrailer {
            version: TRAILER_VERSION,
            entries: vec![
                PackTrailerEntry {
                    chunk_id: [1u8; 32],
                    offset: 0,
                    stored_len: 10,
                    plain_len: 10,
                    flags: 0,
                },
                PackTrailerEntry {
                    chunk_id: [1u8; 32],
                    offset: 10,
                    stored_len: 10,
                    plain_len: 10,
                    flags: 0,
                },
            ],
        };
        assert!(validate_trailer(&dup, 100).is_err());

        let overlap = PackTrailer {
            version: TRAILER_VERSION,
            entries: vec![
                PackTrailerEntry {
                    chunk_id: [1u8; 32],
                    offset: 0,
                    stored_len: 20,
                    plain_len: 20,
                    flags: 0,
                },
                PackTrailerEntry {
                    chunk_id: [2u8; 32],
                    offset: 10,
                    stored_len: 20,
                    plain_len: 20,
                    flags: 0,
                },
            ],
        };
        assert!(validate_trailer(&overlap, 100).is_err());
    }

    #[test]
    fn local_backend_orphan_tmp_ignored_and_verified() {
        use kista_backend::LocalBackend;
        let tmp = std::env::temp_dir().join(format!("kista_local_m1_{}", std::process::id()));
        let repo_dir = tmp.join("repo");
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("note.txt"), b"crash resilience test").expect("write");

        let backend = LocalBackend::new(repo_dir.clone());
        backend.ensure_root().expect("ensure root");
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let sum = repo.backup_dir(&src).expect("backup");

        fs::create_dir_all(repo_dir.join("packs/00")).expect("mkdir packs");
        fs::write(repo_dir.join("packs/00/deadbeef.tmp"), b"half written").expect("orphan pack");
        fs::write(repo_dir.join("snapshots/partial.tmp"), b"half snap").expect("orphan snap");

        let rep = repo.verify_all().expect("verify");
        assert!(rep.ok);
        assert_eq!(rep.packs_checked, 1);
        assert_eq!(rep.snapshots_checked, 1);

        let restored = repo.restore(&sum.snapshot_id[0..8], &dst).expect("restore");
        assert_eq!(restored, 1);
        assert_eq!(
            fs::read(dst.join("note.txt")).expect("read"),
            b"crash resilience test"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn m2_linux_fidelity_symlink_hardlink_readonly_dir_and_excludes() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let tmp = std::env::temp_dir().join(format!("kista_m2_fid_{}", std::process::id()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);

        fs::create_dir_all(src.join("ro_dir")).expect("mkdir ro_dir");
        fs::create_dir_all(src.join(".cache")).expect("mkdir cache");
        fs::write(src.join(".cache/skip.me"), b"ignored").expect("write cache");
        fs::write(src.join("ro_dir/inner.txt"), b"inside read-only dir").expect("write inner");
        fs::write(src.join("orig.txt"), b"shared inode content").expect("write orig");
        fs::hard_link(src.join("orig.txt"), src.join("link.txt")).expect("hardlink");
        symlink("orig.txt", src.join("sym.txt")).expect("symlink");
        fs::set_permissions(src.join("ro_dir"), fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");

        let backend = MemoryBackend::new();
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let opts = BackupOptions {
            one_file_system: true,
            excludes: vec![".cache".to_string()],
            ..BackupOptions::default()
        };
        let sum = repo.backup_dir_with_options(&src, &opts).expect("backup");
        repo.restore_with_options(&sum.snapshot_id[0..8], &dst, true)
            .expect("restore");

        assert!(!dst.join(".cache/skip.me").exists());
        assert_eq!(
            fs::read(dst.join("ro_dir/inner.txt")).expect("read inner"),
            b"inside read-only dir"
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("ro_dir"))
                .expect("stat ro_dir")
                .mode()
                & 0o777,
            0o555
        );
        assert!(dst
            .join("sym.txt")
            .symlink_metadata()
            .expect("sym")
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::metadata(dst.join("orig.txt")).expect("m1").ino(),
            fs::metadata(dst.join("link.txt")).expect("m2").ino()
        );

        // Make ro_dir writable again so cleanup succeeds
        let _ = fs::set_permissions(src.join("ro_dir"), fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(dst.join("ro_dir"), fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn m2_prune_dry_run_and_zero_delete_guard() {
        let tmp = std::env::temp_dir().join(format!("kista_m2_prune_{}", std::process::id()));
        let src = tmp.join("src");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir");
        fs::write(src.join("a.txt"), b"keep me").expect("write");

        let backend = MemoryBackend::new();
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let sum = repo.backup_dir(&src).expect("backup");

        // Add an unreferenced orphan pack
        let orphan_key = pack_key(&[0xEEu8; 32]);
        backend
            .put_atomic(&orphan_key, b"orphan-pack-bytes")
            .expect("orphan");

        // With grace_hours = 48 and no object timestamp, fail-safe spares the orphan pack.
        let spared = repo.prune(48, true).expect("grace prune");
        assert_eq!(spared.unreferenced_packs, 0);
        assert_eq!(spared.packs_deleted, 0);
        assert!(backend.exists(&orphan_key).expect("exists"));

        // Dry run with grace_hours = 0 reports unreferenced pack without deleting.
        let dry = repo.prune(0, true).expect("dry prune");
        assert_eq!(dry.unreferenced_packs, 1);
        assert_eq!(dry.packs_deleted, 0);
        assert!(backend.exists(&orphan_key).expect("exists"));

        // Real prune with grace_hours = 0 deletes only the unreferenced pack.
        let real = repo.prune(0, false).expect("real prune");
        assert_eq!(real.packs_deleted, 1);
        assert!(!backend.exists(&orphan_key).expect("gone"));

        // Delete snapshot -> zero-delete guard must refuse prune!
        backend
            .delete(&format!("snapshots/{}", sum.snapshot_id))
            .expect("del snap");
        assert!(matches!(
            repo.prune(48, false),
            Err(RepoError::UnsafeReclaim(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn m2_repack_preserves_live_chunks_and_reclaims_dead_bytes() {
        let tmp = std::env::temp_dir().join(format!("kista_m2_repack_{}", std::process::id()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir");
        fs::write(src.join("live.bin"), vec![0x11u8; 1024]).expect("live");
        fs::write(src.join("dead.bin"), vec![0x22u8; 8192]).expect("dead");

        let backend = MemoryBackend::new();
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let snap1 = repo.backup_dir(&src).expect("snap1");

        // Remove dead.bin and create snap2, then delete snap1
        fs::remove_file(src.join("dead.bin")).expect("rm dead");
        let snap2 = repo.backup_dir(&src).expect("snap2");
        backend
            .delete(&format!("snapshots/{}", snap1.snapshot_id))
            .expect("del snap1");

        let rep = repo.repack(1, false).expect("repack");
        assert!(rep.candidate_packs >= 1 && rep.packs_repacked >= 1);
        let restored = repo
            .restore(&snap2.snapshot_id[0..8], &dst)
            .expect("restore");
        assert_eq!(restored, 1);
        assert_eq!(
            fs::read(dst.join("live.bin")).expect("read live"),
            vec![0x11u8; 1024]
        );
        let vr = repo.verify_all().expect("verify");
        assert!(vr.ok);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn batch1_empty_index_prune_fails_closed_and_verify_fails() {
        let tmp = std::env::temp_dir().join(format!("kista_b1_empty_idx_{}", std::process::id()));
        let src = tmp.join("src");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("a.bin"), vec![0x42u8; 2048]).expect("write a");

        let backend = MemoryBackend::new();
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let _snap = repo.backup_dir(&src).expect("backup");
        let packs_before = backend.list("packs/").expect("list packs");
        assert!(!packs_before.is_empty());

        // Simulate lost/empty index/
        for ik in backend.list("index/").expect("list idx") {
            backend.delete(&ik).expect("del idx");
        }

        // Prune MUST fail closed and keep all live packs intact.
        assert!(repo.prune(0, false).is_err());
        assert_eq!(
            backend.list("packs/").expect("list packs").len(),
            packs_before.len()
        );

        // Verify MUST NOT report ok=true with chunks_checked=0 when snapshots exist.
        let vr = repo.verify_sample(100).expect("verify");
        assert!(!vr.ok);
        assert_eq!(vr.chunks_checked, 0);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn batch1_prune_cleans_obsolete_index_so_rebackup_succeeds() {
        let tmp = std::env::temp_dir().join(format!("kista_b1_stale_idx_{}", std::process::id()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir src");
        let data_a = vec![0xAAu8; 2048];
        let data_b = vec![0xBBu8; 2048];
        fs::write(src.join("a.bin"), &data_a).expect("write a");

        let backend = MemoryBackend::new();
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let snap1 = repo.backup_dir(&src).expect("snap1");

        // Replace A with B, delete snap1, then prune A's pack.
        fs::remove_file(src.join("a.bin")).expect("rm a");
        fs::write(src.join("b.bin"), &data_b).expect("write b");
        let _snap2 = repo.backup_dir(&src).expect("snap2");
        backend
            .delete(&format!("snapshots/{}", snap1.snapshot_id))
            .expect("del snap1");

        let pr = repo.prune(0, false).expect("prune");
        assert_eq!(pr.packs_deleted, 1);

        // Re-backing up A must NOT dedup against dead pack A.
        fs::write(src.join("a.bin"), &data_a).expect("rewrite a");
        let snap3 = repo.backup_dir(&src).expect("snap3");
        repo.restore(&snap3.snapshot_id[0..8], &dst)
            .expect("restore snap3");
        assert_eq!(fs::read(dst.join("a.bin")).expect("read a"), data_a);
        assert!(repo.verify_all().expect("verify").ok);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn batch1_restore_rejects_symlink_write_through_escape() {
        let tmp =
            std::env::temp_dir().join(format!("kista_b1_symlink_escape_{}", std::process::id()));
        let outside = tmp.join("outside");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&outside).expect("mkdir outside");

        let backend = MemoryBackend::new();
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");

        // Craft malicious manifest: Symlink("linkdir" -> outside) + Regular("linkdir/escaped.txt")
        let manifest = SnapshotManifest {
            version: 1,
            created_at_ns: now_ns(),
            host: "test".to_string(),
            source_root: "/src".to_string(),
            files_total: 2,
            logical_bytes: 0,
            warnings_count: 0,
            stats: None,
            files: vec![
                SnapshotFileEntry {
                    segments: vec![b"linkdir".to_vec()],
                    size: 0,
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    chunks: Vec::new(),
                    kind: EntryKind::Symlink as u8,
                    atime_sec: 0,
                    atime_nsec: 0,
                    rdev_major: 0,
                    rdev_minor: 0,
                    symlink_target: Some(os_str_to_bytes(outside.as_os_str())),
                    hardlink_target: None,
                    xattrs: Vec::new(),
                    sparse_extents: Vec::new(),
                },
                SnapshotFileEntry {
                    segments: vec![b"linkdir".to_vec(), b"escaped.txt".to_vec()],
                    size: 0,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    chunks: Vec::new(),
                    kind: EntryKind::Regular as u8,
                    atime_sec: 0,
                    atime_nsec: 0,
                    rdev_major: 0,
                    rdev_minor: 0,
                    symlink_target: None,
                    hardlink_target: None,
                    xattrs: Vec::new(),
                    sparse_extents: Vec::new(),
                },
            ],
        };
        let cbor = cbor_encode(&manifest).expect("encode");
        let snap_id = blake3_hash(&cbor);
        let snap_key = repo.master_key.derive_subkey(BlobKind::Snapshot);
        let env = seal(
            &snap_key,
            &repo.config.repo_id,
            BlobKind::Snapshot,
            FLAG_METADATA,
            &snap_id,
            &cbor,
        )
        .expect("seal");
        let snap_hex = hex::encode(snap_id);
        backend
            .put_atomic(&format!("snapshots/{snap_hex}"), &env)
            .expect("put snap");

        let res = repo.restore_with_options(&snap_hex[0..8], &dst, true);
        assert!(res.is_err(), "restore must reject symlink traversal");
        assert!(!outside.join("escaped.txt").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn batch2_recovery_key_roundtrip_and_all_hole_sparse_restore() {
        let tmp = std::env::temp_dir().join(format!("kista_b2_rec_sparse_{}", std::process::id()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir src");

        // Create an all-hole 64 KiB sparse file
        let hole_file = fs::File::create(src.join("all_hole.bin")).expect("create hole");
        hole_file.set_len(65536).expect("set_len");
        drop(hole_file);

        let backend = MemoryBackend::new();
        let (repo, recovery_hex) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let snap = repo.backup_dir(&src).expect("backup");
        drop(repo);

        // Wrong recovery key must fail
        assert!(Repository::open_with_recovery_key(&backend, &"0".repeat(64)).is_err());
        assert!(Repository::open_with_recovery_key(&backend, "bad").is_err());

        // Valid recovery key must open repo and restore exact logical size of all-hole sparse file
        let reopened =
            Repository::open_with_recovery_key(&backend, &recovery_hex).expect("open recovery");
        reopened
            .restore(&snap.snapshot_id[0..8], &dst)
            .expect("restore");
        let meta = fs::metadata(dst.join("all_hole.bin")).expect("meta hole");
        assert_eq!(meta.len(), 65536);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn prune_respects_grace_hours_on_local_backend() {
        let tmp = std::env::temp_dir().join(format!("kista_grace_hours_{}", std::process::id()));
        let repo_dir = tmp.join("repo");
        let src = tmp.join("src");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("live.txt"), b"keep me").expect("write live");

        let backend = kista_backend::LocalBackend::new(repo_dir);
        backend.ensure_root().expect("ensure root");
        let (repo, _) = Repository::init(&backend, b"pass", fast_kdf()).expect("init");
        let _snap = repo.backup_dir(&src).expect("backup");

        // Write a fresh unreferenced pack object (mtime = now).
        let orphan_key =
            "packs/aa/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        backend
            .put_atomic(orphan_key, b"orphan-pack-bytes")
            .expect("put orphan");

        // With grace_hours = 24, the fresh orphan pack must be spared.
        let spared = repo.prune(24, false).expect("prune 24h");
        assert_eq!(spared.unreferenced_packs, 0);
        assert_eq!(spared.packs_deleted, 0);
        assert!(backend.exists(orphan_key).expect("exists spared"));

        // With grace_hours = 0, the orphan pack must be deleted.
        let pruned = repo.prune(0, false).expect("prune 0h");
        assert_eq!(pruned.unreferenced_packs, 1);
        assert_eq!(pruned.packs_deleted, 1);
        assert!(!backend.exists(orphan_key).expect("exists pruned"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn change_passphrase_swaps_slot_and_preserves_recovery_key() {
        let tmp = std::env::temp_dir().join(format!("kista_change_pass_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let repo_dir = tmp.join("repo");
        let backend = kista_backend::LocalBackend::new(repo_dir);
        backend.ensure_root().expect("ensure root");

        let (repo, recovery_hex) =
            Repository::init(&backend, b"old-pass", fast_kdf()).expect("init");
        let new_slot = repo
            .change_passphrase(b"new-pass", fast_kdf())
            .expect("change passphrase");
        assert_eq!(new_slot.len(), 32);

        assert!(matches!(
            Repository::open_with_passphrase(&backend, b"old-pass"),
            Err(RepoError::AuthFailed)
        ));
        let reopened =
            Repository::open_with_passphrase(&backend, b"new-pass").expect("open with new pass");
        assert_eq!(reopened.config().repo_id, repo.config().repo_id);

        let via_recovery =
            Repository::open_with_recovery_key(&backend, &recovery_hex).expect("open recovery");
        assert_eq!(via_recovery.config().repo_id, repo.config().repo_id);

        let _ = fs::remove_dir_all(&tmp);
    }
}
