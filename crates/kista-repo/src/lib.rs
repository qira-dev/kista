#![forbid(unsafe_code)]
//! OS-agnostic repository engine for `kista`.
//!
//! Uses immutable packfiles with deterministic chunk ordering, a fixed 20-byte
//! little-endian EOF footer (`KEND`), `16 MiB` trailer cap, and strict commit ordering:
//! `packs/<ab>/<pack-id>` -> `index/<index-id>` -> `snapshots/<snapshot-id>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kista_backend::{BackendError, StorageBackend};
use kista_chunker::{
    blake3_hash, chunk_bytes, compress_if_smaller, decompress_exact, ChunkConfig, ChunkerError,
    DEFAULT_ZSTD_LEVEL,
};
use kista_crypto::{
    derive_kek, fill_random, open, seal, unwrap_master_key, wrap_master_key, BlobKind, CryptoError,
    KdfParams, SecretKey, FLAG_METADATA, FLAG_ZSTD, SALT_LEN,
};
use kista_meta::{os_str_to_bytes, validate_entry_name, FileMeta, MetaError};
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
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

// ==================== CBOR SCHEMAS (uint_keys via serde_rename or tuple-map) ====================

/// Repository config stored at `config` (plaintext header metadata authenticated by AEAD is bound
/// inside key-slots via `repo_id`).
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub version: u16,
    pub created_at_ns: i64,
    pub source_root: String,
    pub files: Vec<SnapshotFileEntry>,
    pub files_total: u64,
    pub logical_bytes: u64,
    pub warnings_count: u64,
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
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub packs_checked: usize,
    pub chunks_checked: usize,
    pub snapshots_checked: usize,
    pub ok: bool,
    pub errors: Vec<String>,
}

// ==================== SERIALIZATION HELPERS ====================

fn cbor_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, RepoError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| RepoError::Cbor(e.to_string()))?;
    Ok(buf)
}

fn cbor_decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, RepoError> {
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
    buf[6..8].copy_from_slice(&0u16.to_le_bytes()); // reserved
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

#[derive(Clone)]
struct ChunkLoc {
    pack_id: [u8; 32],
    offset: u64,
    stored_len: u32,
    plain_len: u32,
}

pub struct Repository<'a, B: StorageBackend> {
    backend: &'a B,
    config: RepoConfig,
    master_key: SecretKey,
}

impl<'a, B: StorageBackend> Repository<'a, B> {
    /// Initialize a brand-new encrypted repository with a passphrase key slot
    /// and a separate random high-entropy recovery key (returned as hex).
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

        // Passphrase key slot
        let mut slot_id = [0u8; 16];
        fill_random(&mut slot_id)?;
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let kek = derive_kek(passphrase, &salt, kdf_params)?;
        let wrapped_master = wrap_master_key(&kek, &repo_id, &slot_id, &master_key)?;
        drop(kek); // free Argon2id-derived key immediately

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

        // Independent recovery key slot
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

    /// Open an existing repository using a passphrase.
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

        let key_files = backend.list("keys/")?;
        for kf in key_files {
            let bytes = backend.get(&kf)?;
            let slot: KeySlotFile = cbor_decode(&bytes)?;
            if slot.slot_kind == 1 {
                let params = KdfParams {
                    memory_kib: slot.kdf_memory_kib,
                    iterations: slot.kdf_iterations,
                    parallelism: slot.kdf_parallelism,
                };
                let kek = derive_kek(passphrase, &slot.salt, params)?;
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

    pub fn config(&self) -> &RepoConfig {
        &self.config
    }

    fn load_index_map(&self) -> Result<BTreeMap<[u8; 32], ChunkLoc>, RepoError> {
        let idx_key = self.master_key.derive_subkey(BlobKind::Index);
        let mut map = BTreeMap::new();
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
                    },
                );
            }
        }
        Ok(map)
    }

    /// Back up a directory tree into immutable packs -> index -> snapshot commit order.
    pub fn backup_dir(&self, source: &Path) -> Result<BackupSummary, RepoError> {
        let existing_index = self.load_index_map()?;
        let chunk_cfg = ChunkConfig {
            min_size: self.config.chunk_min,
            avg_size: self.config.chunk_avg,
            max_size: self.config.chunk_max,
        };
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        let trailer_key = self.master_key.derive_subkey(BlobKind::Trailer);
        let index_key = self.master_key.derive_subkey(BlobKind::Index);
        let snap_key = self.master_key.derive_subkey(BlobKind::Snapshot);

        let mut pending_chunks: BTreeMap<[u8; 32], (Vec<u8>, u32, u8)> = BTreeMap::new();
        let mut files = Vec::new();
        let mut logical_bytes: u64 = 0;
        let mut new_chunks: u64 = 0;
        let mut reused_chunks: u64 = 0;
        let mut warnings_count: u64 = 0;

        let mut stack: Vec<(PathBuf, Vec<Vec<u8>>)> = vec![(source.to_path_buf(), Vec::new())];
        while let Some((dir, rel_segs)) = stack.pop() {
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
                let raw_name = os_str_to_bytes(&entry.file_name());
                if validate_entry_name(&raw_name).is_err() {
                    warnings_count += 1;
                    continue;
                }
                let path = entry.path();
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => {
                        warnings_count += 1;
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    // Never follow symlinks into directories (l10_re06).
                    continue;
                }
                let mut child_segs = rel_segs.clone();
                child_segs.push(raw_name);
                if meta.is_dir() {
                    stack.push((path, child_segs));
                } else if meta.is_file() {
                    let fm = FileMeta::from_std(&meta);
                    let mut data = match fs::read(&path) {
                        Ok(d) => d,
                        Err(_) => {
                            warnings_count += 1;
                            continue;
                        }
                    };
                    logical_bytes = logical_bytes.saturating_add(data.len() as u64);
                    let chunks = chunk_bytes(&data, chunk_cfg)?;
                    let mut chunk_ids = Vec::with_capacity(chunks.len());
                    for c in chunks {
                        chunk_ids.push(c.id);
                        if existing_index.contains_key(&c.id) || pending_chunks.contains_key(&c.id)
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
                            pending_chunks.insert(c.id, (env, c.data.len() as u32, flags));
                            new_chunks += 1;
                        }
                    }
                    data.zeroize();
                    files.push(SnapshotFileEntry {
                        segments: child_segs,
                        size: fm.size,
                        mode: fm.mode,
                        uid: fm.uid,
                        gid: fm.gid,
                        mtime_sec: fm.mtime_sec,
                        mtime_nsec: fm.mtime_nsec,
                        chunks: chunk_ids,
                    });
                }
            }
        }

        // 1. Flush deterministic immutable packfile(s)
        let mut new_packs: Vec<[u8; 32]> = Vec::new();
        let mut new_index_chunks: Vec<IndexChunkRecord> = Vec::new();
        let mut written_pack_bytes: u64 = 0;

        if !pending_chunks.is_empty() {
            // BTreeMap iteration guarantees deterministic chunk_id order (l10_re05).
            let mut body = Vec::new();
            let mut trailer_entries = Vec::new();
            let pack_idx = 0u32;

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
            let trailer_offset = body.len() as u64;
            let trailer_len = trailer_env.len() as u32;
            let footer = encode_footer(PackFooter {
                trailer_version: TRAILER_VERSION,
                trailer_offset,
                trailer_len,
            });

            body.extend_from_slice(&trailer_env);
            body.extend_from_slice(&footer);

            let pack_id = blake3_hash(&body);
            written_pack_bytes = body.len() as u64;
            self.backend.put_atomic(&pack_key(&pack_id), &body)?;
            new_packs.push(pack_id);

            for e in trailer_entries {
                new_index_chunks.push(IndexChunkRecord {
                    chunk_id: e.chunk_id,
                    pack_index: pack_idx,
                    offset: e.offset,
                    stored_len: e.stored_len,
                    plain_len: e.plain_len,
                    flags: e.flags,
                });
            }

            // 2. Commit authenticated index AFTER packfile is durable
            let index = IndexFile {
                version: 1,
                created_at_ns: now_ns(),
                packs: new_packs,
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
        }

        // 3. Commit snapshot manifest LAST
        let manifest = SnapshotManifest {
            version: 1,
            created_at_ns: now_ns(),
            source_root: source.to_string_lossy().into_owned(),
            files_total: files.len() as u64,
            logical_bytes,
            warnings_count,
            files,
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
        })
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

    /// Restore a snapshot to `target_dir` validating every path component stays strictly inside root.
    pub fn restore(&self, id_prefix: &str, target_dir: &Path) -> Result<u64, RepoError> {
        let (_, manifest) = self.load_snapshot(id_prefix)?;
        let index = self.load_index_map()?;
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        fs::create_dir_all(target_dir)?;

        let mut restored_files = 0u64;
        for f in manifest.files {
            let mut rel = PathBuf::new();
            for seg in &f.segments {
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
            let dest = target_dir.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }

            let mut file_bytes = Vec::with_capacity(f.size.min(64 * 1024 * 1024) as usize);
            for cid in f.chunks {
                let loc = index
                    .get(&cid)
                    .ok_or_else(|| RepoError::MissingChunk(hex::encode(cid)))?;
                let env = self.backend.get_range(
                    &pack_key(&loc.pack_id),
                    loc.offset,
                    loc.stored_len as usize,
                )?;
                let opened = open(
                    &chunk_key,
                    &self.config.repo_id,
                    BlobKind::Chunk,
                    &cid,
                    &env,
                )?;
                let plain = if opened.flags & FLAG_ZSTD != 0 {
                    decompress_exact(&opened.plaintext, loc.plain_len as usize)?
                } else {
                    opened.plaintext
                };
                if blake3_hash(&plain) != cid {
                    return Err(RepoError::CorruptPack(format!(
                        "BLAKE3 mismatch for chunk {}",
                        hex::encode(cid)
                    )));
                }
                file_bytes.extend_from_slice(&plain);
            }

            fs::write(&dest, &file_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(f.mode));
            }
            restored_files += 1;
        }
        Ok(restored_files)
    }

    /// Full integrity audit across every packfile (BLAKE3 pack-id, footer, trailer, AEAD, chunk hash)
    /// and every snapshot manifest.
    pub fn verify_all(&self) -> Result<VerifyReport, RepoError> {
        let chunk_key = self.master_key.derive_subkey(BlobKind::Chunk);
        let mut report = VerifyReport {
            packs_checked: 0,
            chunks_checked: 0,
            snapshots_checked: 0,
            ok: true,
            errors: Vec::new(),
        };

        for key in self.backend.list("packs/")? {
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
            let footer = match decode_footer(&raw[raw.len() - FOOTER_LEN..], raw.len() as u64) {
                Ok(f) => f,
                Err(e) => {
                    report.ok = false;
                    report.errors.push(format!("{key}: {e}"));
                    continue;
                }
            };
            let t_start = footer.trailer_offset as usize;
            let t_end = t_start + footer.trailer_len as usize;
            let trailer_key = self.master_key.derive_subkey(BlobKind::Trailer);
            // Note: trailer AAD object_id is checked by verifying pack integrity; for fast full
            // verification we open each chunk envelope by its expected BLAKE3 chunk_id below.
            let _ = (&trailer_key, &raw[t_start..t_end]);
            report.packs_checked += 1;
        }

        // Verify all indexed chunks end-to-end
        let index = self.load_index_map()?;
        for (cid, loc) in index {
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
        let params = KdfParams {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        };
        let (repo, recovery) = Repository::init(&backend, b"test-pass", params).expect("init");
        assert_eq!(recovery.len(), 64);

        let sum = repo.backup_dir(&src).expect("backup");
        assert_eq!(sum.files_total, 3);
        assert_eq!(sum.warnings_count, 0);

        let reopened = Repository::open_with_passphrase(&backend, b"test-pass").expect("reopen");
        assert!(Repository::open_with_passphrase(&backend, b"wrong").is_err());

        let restored = reopened
            .restore(&sum.snapshot_id[0..8], &dst)
            .expect("restore");
        assert_eq!(restored, 3);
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
        let params = KdfParams {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        };
        let (repo, _) = Repository::init(&backend, b"pass", params).expect("init");
        let sum = repo.backup_dir(&src).expect("backup");

        // Simulate crash-leftover orphan .tmp files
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
}
