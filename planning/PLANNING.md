# kista — Engineering Planning & Risk Register

**Status:** Locked pre-implementation plan (1,000-question `Decision_MCP` audit complete; ready for `M1` when owner initiates coding)

---

## 1. Cargo Workspace Layout

```text
crates/
├── kista-crypto/          # Argon2id, BLAKE3 derive_key subkeys, XChaCha20-Poly1305, AAD, zeroize (no I/O, no unsafe)
├── kista-chunker/         # FastCDC (512KiB/2MiB/8MiB), BLAKE3-256, Zstd lvl3 bounded decompress (no I/O, no unsafe)
├── kista-repo/            # Canonical CBOR (uint_keys/LE), packfiles (20B footer), index, snapshots, locks, prune/repack/verify (no unsafe)
├── kista-meta/            # Linux POSIX syscalls via rustix (openat/O_NOFOLLOW/statx/renameat2/xattr/ACL/sparse/signals/hooks)
├── kista-backend/         # StorageBackend trait + local, s3 (rustls), sftp (+ optional backend-webdav)
├── kista-mount/           # Optional --features mount: read-only FUSE snapshot browser (fuser)
├── kista-serve/           # Optional --features serve-append: append-only anti-ransomware HTTP handler
└── kista-cli/             # Single binary `kista`, clap derive, kista.toml parser, --json + exit-code matrix
```

---

## 2. Audit Lock Summary (`Decision_MCP`, Local `AUDIT/`)

All audit ledger files remain strictly local inside gitignored `AUDIT/` and are **never** committed to public Git.

- **Batch 1–5 (`kista-500-audit-2026-12-24`, `ledger_seq=16..20`):** `YES=389`, `NO=3`, `UNCERTAIN=8`, `CONFLICT=0`, `SPLIT=0`, `CHOICE=50`, `SCORE=50`
- **Batch 6–10 (`kista-deep-audit-2026-12-24`, `ledger_seq=21..25`):** `YES=399`, `NO=0`, `UNCERTAIN=1`, `CONFLICT=0`, `SPLIT=0`, `CHOICE=50`, `SCORE=50`
- **11 prior flagged items re-interrogated (`l10_re01..re11`):** `10` resolved cleanly to `YES`; `1` (`l10_re08`, `flock` release before post-backup hook) settled by owner ruling (`release_lock_before_hook = false` default, opt-in `true`).
- **Owner final rulings on remaining choices:**
  - Endianness: **`little-endian` (`LE`)** everywhere
  - CBOR map keys: **`uint_keys`**
  - Post-backup hook lock: **`release_lock_before_hook = false`** (hold `flock` by default)
- **Council disclosure:** Executed on single-model council (`liquid-d1-3-ultra`, `chain_ok: true`, `0` invariance flips). Runtime assurance still requires unit/fault/fuzz/hardware tests.

---

## 3. Key Risk Register

| Risk | Impact | Mitigation |
|---|---|---|
| **Lost passphrase & recovery key** | Permanent data loss | Recovery key slot mandatory at `kista init`; explicit warning in docs/CLI. |
| **USB/disk fills up (`ENOSPC`)** | Aborted backup / partial state | Preflight `plan`, `fstatvfs` reserve (`512 MiB` min) + inode check, `.tmp → fsync → renameat2` commits. |
| **Symlink-swap TOCTOU during root backup** | Arbitrary read / escape | `openat(dir_fd, name, O_NOFOLLOW \| O_CLOEXEC)` + `fstat(fd)`; reject `..` / `/` in decoded names. |
| **CBOR/Zstd/trailer DoS or bomb** | OOM / stack overflow | RFC 8949 strict decoding, nesting cap `16`, trailer cap `16 MiB`, Zstd max output = declared `plain_len`. |
| **Secret leak to hooks/logs/core dumps** | Key compromise | Scrub hook env vars, `O_CLOEXEC`, redact URL/proxy creds, `zeroize`, `PR_SET_DUMPABLE=0` on Linux release. |
| **Compromised client wipes remote repo** | Ransomware destroys history | Optional `serve-append` (`403`/`409`, `X-Kista-Role`) + S3 Object Lock compatibility docs. |
| **Multi-host prune/clock race** | Deleted live chunks | Shared/exclusive locks, lock heartbeat refresh (`abort_before_commit`), `--group-by host,path`, NTP drift warning. |
| **Live DB corruption on plain `ext4`** | Inconsistent app DB | Direct `execve` pre/post hooks (e.g. SQLite `.backup`), mid-read mutation warning + exit code `3`. |
| **Flash wear / silent bit-rot** | Undetected decay | Periodic `kista verify --sample 5%` + periodic full verify; warn if unverified `> 90` days. |
| **4 GiB RAM OOM on 100+ GiB backup** | Killed backup | Free Argon2id buffer pre-upload, bound worker buffers (`<= 2× packfile_size_mib`), `8` default S3 PUTs, benchmark `1M+` chunks index. |

---

## 4. Verification, Fuzzing & Quality Matrix

- **Unit & property tests (`proptest`):** Envelope/AAD tamper, FastCDC determinism, sparse hole extents, non-UTF-8 paths, exclude rules, random file-tree backup→restore equivalence.
- **`cargo-fuzz` targets:**
  1. CBOR envelope / manifest decoder
  2. Packfile 20B footer + trailer parser
  3. Snapshot path validator & traversal rejection
  4. FastCDC boundary splitter
  5. Sparse extent validator
  6. WebDAV `PROPFIND` XML parser (XXE-free)
- **Fault injection:** 1-bit flip across every envelope/footer section, simulated `ENOSPC`/`EIO`/`ENOENT`/vanished file, `SIGKILL` mid-pack, mid-upload network drop.
- **Supply chain & CI gates (every milestone):**
  - `cargo fmt --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo-deny` (licenses MIT/Apache-2.0/BSD/ISC/Unicode, RustSec advisories, ban duplicate crypto versions)
  - `cargo test --workspace` across `--no-default-features`, default, and `--all-features`
  - `cargo build --release --locked` + SHA-256 checksums

---

## 5. Initial Dogfood Target Guidelines

When dogfooding `kista` on personal Linux workstations or small removable `ext4` drives, review opt-in exclude presets (e.g., `.rustup`, `.cargo/registry`, build `target/` folders, browser caches) inside a local gitignored `kista.toml` to preserve healthy free headroom.
Keep personal machine paths, drive sizes, and audit outputs strictly outside public commits.
