# kista — Repository Format Specification (v1)

**Status:** Locked specification (`v1.0` — 1,000-question `Decision_MCP` audit complete across Layers 1–10; runtime verification happens in `M1`–`M6`)

---

## 1. Repository Layout

Every backend (`local`, `s3`, `sftp`, `backend-webdav`) stores the exact same logical hierarchy:

```text
<repo-root>/
├── config                 # Authenticated repo config (version, repo_id[32], KDF/cipher/chunker params)
├── keys/
│   └── <key-id>           # Argon2id-wrapped master key slots (passphrase + random recovery slot)
├── packs/
│   └── <pack-id-prefix>/  # 2-char lowercase hex shard (256 buckets for 100k+ packs)
│       └── <pack-id>      # Immutable packfile (16–64 MiB, default 32 MiB)
├── index/
│   └── <index-id>         # Immutable authenticated index (sorted chunk_id -> pack_index/offset/len)
├── snapshots/
│   └── <snapshot-id>      # Immutable encrypted snapshot manifest (flat for <10k snapshots)
└── locks/
    └── <lock-id>          # Encrypted shared/exclusive advisory locks with TTL & lock_nonce[16]
```

- All object IDs (`pack-id`, `index-id`, `snapshot-id`, `key-id`, `lock-id`) are lowercase 64-char hex **BLAKE3-256** digests.
- `snapshots/` stays **flat** for typical repositories under `10,000` snapshots (`l10_re01`).
- Local index cache lives under `XDG_CACHE_HOME/kista/<repo_id>` and is strictly disposable (deleting it never loses committed data).

---

## 2. Encoding, Endianness & Canonical CBOR

- **Integer endianness:** **Little-endian (`LE`)** everywhere for all fixed-width binary headers and footers (`u8`, `u16`, `u32`, `u64`, `i64` — never `usize`/`isize`). *(Owner final ruling resolving `l1_q035` vs `l6_c088`.)*
- **Canonical CBOR:** All structured metadata (`config`, `keys`, `index`, `snapshot`, `tree`, `lock`, `trailer`) strictly obeys **RFC 8949 Section 4.2.1 Core Deterministic Encoding**:
  - **Map keys:** Compact unsigned integer keys (**`uint_keys`**) mapped by schema version in this specification. *(Owner final ruling resolving `l6_c081`.)*
  - **Strictly rejected:** indefinite-length arrays/maps/strings, floating-point values (major type 7), duplicate map keys, non-minimal integer encodings, trailing garbage bytes after top-level item.
  - **Hard limits:** max nesting depth `16`; hard array-length cap per schema before heap allocation; all BLAKE3 digest byte arrays strictly `32` bytes.
- **Raw Unix bytes:** File paths, entry names, symlink targets, and xattr names/values are encoded as CBOR byte strings (major type 2), **never** forced into UTF-8.
  - Tree entry validation rejects `/`, `\0`, `.`, `..`, duplicate names, empty xattr names, xattr names `> 255` bytes (`XATTR_NAME_MAX`), and entry names `> 255` bytes (`NAME_MAX`).
  - CLI `--json` represents non-UTF-8 paths with a lossy UTF-8 display field plus raw bytes hex field (`lossy_plus_hex`).

---

## 3. Cryptographic Envelope & Key Hierarchy

Every encrypted blob written to storage uses a single versioned binary envelope:

```text
[ magic: 4B ASCII "KSTA" ]
[ format_version: u8 = 1 ]
[ envelope_flags: u8 (bit 0 = zstd compressed, bit 1 = metadata blob) ]
[ blob_kind: u8 (1=config, 2=keyslot, 3=index, 4=snapshot, 5=tree, 6=chunk, 7=trailer, 8=lock) ]
[ reserved: u8 = 0x00 (must reject non-zero in v1) ]
[ nonce: 24B CSPRNG XChaCha20-Poly1305 nonce ]
[ ciphertext + 16B Poly1305 authentication tag ]
```

- **Unknown `blob_kind` / `format_version`:** Hard error (`UnsupportedFormat`/`Corrupt`) — never silently skipped or downgraded.
- **Binary envelope fixed header:** `32` bytes (`magic[4] || version[1] || flags[1] || blob_kind[1] || reserved[1] || nonce[24]`) before ciphertext + `16B` Poly1305 tag.
- **AAD (Associated Authenticated Data):** Fixed-length `68`-byte concatenation: `repo_id[32] || format_version[1] || envelope_flags[1] || blob_kind[1] || reserved[1] || object_id[32]`.
  - For chunk envelopes inside a packfile, `object_id` is strictly the **plaintext chunk `BLAKE3-256`** — never `pack_id`, so compaction/repack never requires re-encrypting live chunks.
  - Binding `repo_id` into key slot and envelope AAD blocks cross-repository substitution attacks.
- **Constant-time verification:** Verify the 16-byte Poly1305 tag in constant time before decoding any decrypted bytes.
- **Key Hierarchy:**
  - `passphrase` → `Argon2id` (`256 MiB` default, capped `<= 4 GiB` memory and `<= 100` iterations during parse, `32B` CSPRNG salt) → `KEK` → unwraps master key from `keys/<key-id>`.
  - Free/zeroize the `256 MiB` Argon2id buffer immediately after unwrapping before starting parallel upload pools.
  - `master_key` → `BLAKE3 derive_key` with globally unique versioned ASCII context strings (`"kista v1 chunk"`, `"kista v1 index"`, `"kista v1 snapshot"`, `"kista v1 tree"`, `"kista v1 config"`, `"kista v1 trailer"`, `"kista v1 lock"`).
  - Key buffers zeroized on `Drop` (`zeroize`).
- **Compression rule:** Compress with **Zstd** (default level `3`) **before** encryption. If compressed length `>=` plaintext length, store raw uncompressed bytes and clear `envelope_flags` bit 0.
- **Decompression bomb defense:** Zstd decompression allocates at most declared `plain_len` and rejects streams whose decoded byte count does not exactly match `plain_len`.
- **Nonce uniqueness:** Strictly OS CSPRNG (`getrandom(2)`) 192-bit random nonce per envelope. Fail hard on CSPRNG error — never fall back to weak PRNG.

---

## 4. FastCDC Chunking & Tree Blob Parameters

- **Algorithm:** Gear-hash FastCDC (256-bit normalized chunking)
- **Min / Avg / Max chunk:** `512 KiB` / `2 MiB` / `8 MiB` (`kista.toml` validates `min < avg < max`)
- **Deduplication key:** `BLAKE3-256(plaintext_chunk)`
- **Small & empty files:** `0`-byte files emit zero chunks; files `< 512 KiB` emit one exact-length chunk.
- **Directory tree blobs:** Serialized with entries sorted strictly by raw byte order of name. Trees `< 8 MiB` are stored directly as compressed/encrypted tree blobs; larger trees are chunked through FastCDC (`l10_re02`). Empty directories persist as canonical empty tree blobs preserving full metadata.

---

## 5. Packfile Binary Layout & Trailer

- **Target size:** `32 MiB` default (configurable `16–64 MiB`).
- **Body:** Concatenated encrypted chunk envelopes ordered **deterministically** (sorted by `chunk_id`, `l10_re05`). Duplicate `chunk_id` inside a single packfile is **forbidden**.
- **Trailer:** Encrypted canonical CBOR entry table referencing `(chunk_id[32], offset[u64], stored_len[u32], plain_len[u32], flags[u8])`.
- **Fixed 20-byte EOF footer (little-endian):**
  ```text
  [ end_magic: 4B ASCII "KEND" ]
  [ trailer_version: u16 = 1 ]
  [ reserved: u16 = 0 ]
  [ trailer_offset: u64 LE ]
  [ trailer_len: u32 LE ]
  ```
  - Hard cap: `trailer_len <= 16 MiB` before allocation.
  - Validation invariants (all checked arithmetic):
    - `trailer_offset + trailer_len + 20 == physical_pack_size`
    - No chunk range exceeds `trailer_offset`
    - No overlapping chunk byte ranges
  - Object-store optimization: read last `64 KiB` first in a single range request; fetch exact `trailer_offset` if trailer exceeds `64 KiB`.
- **Canonical `pack-id`:** `BLAKE3-256` of the entire finalized packfile byte stream (body + trailer + 20B footer).
- **Immutability:** Once committed, packfiles are never modified in place.

---

## 6. Metadata, Timestamps, Devices & Sparse Files

- **Integer types:** `mode`, `uid`, `gid` as `u32` (reject `mode > 0o177777`). Timestamps as `sec: i64` + `nsec: u32` (validated `< 1_000_000_000`) for UTC/post-Y2038 fidelity.
- **Device nodes:** Explicit `major: u32` and `minor: u32` (never raw OS-specific `dev_t`).
- **Hardlinks:** Snapshot-local deterministic group ID mapped from `(st_dev, st_ino)`.
- **Sparse files:** Ordered, non-overlapping, non-zero-length extents: `{ kind: "data", offset, len, chunks }` or `{ kind: "hole", offset, len }`. Holes emit **zero bytes** into FastCDC (`l10_re04`). Sum of extent lengths must equal declared logical file size.
- **Indexes:** Immutable CBOR files listing unique `pack_id[32]` table + sorted chunk records referencing `pack_index: u32`, `offset: u64`, `stored_len: u32`, `plain_len: u32`, `flags: u8`. Multiple indexes merge in memory at startup.
- **Snapshots:** Store `parent_snapshot_id` (optional `32B`), UTC `created_at_ns: i64`, `hostname`, canonical source roots, tags, hook exit/warning summary, and exact counters (`files_total`, `dirs_total`, `symlinks_total`, `special_nodes_total`, `warnings_count`, logical/dedup/compressed/written bytes).

---

## 7. Atomic Commit, Locking & Safe Prune

- **Commit order (strictly immutable):**
  1. `packs/<ab>/<pack-id>` (`local`: `.tmp` → `fsync(file)` → `renameat2(RENAME_NOREPLACE)` → `fsync(parent_dir)`)
  2. `index/<index-id>` (must reference only committed packs)
  3. `snapshots/<snapshot-id>` (committed **last**; invisible until 100% durable)
- **Lock hierarchy:**
  - Encrypted canonical CBOR lock payload: `host`, `pid`, `uid`, `operation_kind`, `created_at_ns`, `expires_at_ns`, `lock_nonce[16]`.
  - **Shared lock:** `backup`, `restore` (`l10_re07`).
  - **Exclusive lock:** `prune`, `repack`, `unlock`.
  - Compare `lock_nonce` before deleting a lock file; refresh remote locks when backup exceeds half TTL; abort before committing snapshot if lock refresh fails.
  - **Post-backup hooks:** Local `flock` stays **held by default** (`release_lock_before_hook = false`); opt-in `true` for slow independent hooks (`l10_re08` owner ruling).
- **Two-phase mark-and-sweep `prune`:**
  - Phase 1 (Mark): Exclusive lock (abort if active shared backup lock exists) → load all committed snapshots → collect reachable `chunk_id`/`pack_id`.
  - Phase 2 (Sweep): **Dry-run by default**; require `--apply`; respect `48h` grace window; abort if reachable set is unexpectedly empty (zero-delete safety guard); repack threshold default `30%` dead bytes.
- **Format migrations:** Explicit migration subcommand only; never silently upgrade or downgrade `format_version`.
