# kista — Delivery Roadmap

**Strategy:** Build the Iron Core cleanly with measurable exit gates at every milestone, then layer independent optional modules (`mount`, `serve-append`, `backend-webdav`) without bloating or destabilizing the core.

---

## M0 — Design Lock & Spec Verification (`Complete except name check`)
- Finalize `architecture/BLUEPRINT.md`, `architecture/REPOSITORY_FORMAT.md`, `planning/PLANNING.md`, `planning/PHASE_CHECKLIST.md`, and ADRs.
- Complete **1,000-question, 10-layer `Decision_MCP` audit** (`Layers 1–5` + deep-gap `Layers 6–10`, `ledger_seq=16..25`, `chain_ok: true`, `0` conflicts, `0` invariance flips).
- Lock owner rulings: `little-endian` integers, CBOR `uint_keys`, `release_lock_before_hook = false` default.
- Verify repository name availability (`kista`) on GitHub and crates.io before first public push.
- **Exit Gate:** Spec frozen; all `1,000` audit decisions folded into docs.

## M1 — Iron Core Engine (Local Backend)
- Workspace skeleton (`kista-crypto`, `kista-chunker`, `kista-repo`, `kista-meta`, `kista-backend`, `kista-cli`) with `Cargo.lock` committed, MSRV declared, `#![forbid(unsafe_code)]` outside `kista-meta`, no `unwrap()`/`expect()` in library crates.
- Implement `kista-crypto` (`Argon2id` `256 MiB`, `BLAKE3 derive_key` subkeys, `XChaCha20-Poly1305` + `repo_id` AAD, `zeroize`; zero I/O, zero `unsafe`).
- Implement `kista-chunker` (`FastCDC 512 KiB/2 MiB/8 MiB` + `BLAKE3-256` + `Zstd lvl3` bounded decompress).
- Implement `kista-repo` (RFC 8949 canonical CBOR `uint_keys` + LE, immutable `32 MiB` packfiles with `20B` EOF footer & `16 MiB` trailer cap, deterministic chunk order, flat `snapshots/`, shared/exclusive locks, `packs → index → snapshot` commit order).
- Implement `kista-backend` (`StorageBackend` trait + `local` with `put_atomic` / `get_range` / `renameat2(RENAME_NOREPLACE)` / `fstatvfs` reserve check).
- Implement `kista-cli` (`clap`, `PR_SET_DUMPABLE=0` startup hardening via `kista-meta`, `kista.toml` `version = 1` + `deny_unknown`, `--json` + `schema_version`, exit-code matrix `0..143`, `init`, `config`, `plan`, `backup`, `snapshots`, `list`, `restore`, `verify`, `unlock`, `status`, `doctor`, `version`).
- **Exit Gate:** Bit-for-bit local round-trip; `verify` catches 1-bit flip in every envelope/footer section; `SIGKILL` resume & `ENOSPC` fault tests pass; initial `cargo-fuzz` targets (`cbor`, `pack_trailer`) run clean.

## M2 — Full Linux System Fidelity & Safe Reclaim
- `kista-meta` via `rustix`: `openat(O_NOFOLLOW | O_CLOEXEC)` + `fstat(fd)`, `O_NOATIME` fallback, `statx`, `statfs` virtual FS detection, `uid`/`gid`, `setuid`/`setgid`/`sticky`, ns timestamps, symlinks (never followed into dirs), hardlinks (`linkat`), FIFOs (metadata only)/sockets/devices (`major`/`minor` `u32`), `xattr` (`chown → chmod → xattr`), POSIX ACLs, sparse extents (`SEEK_HOLE`/`SEEK_DATA` + dense fallback + `FALLOC_FL_PUNCH_HOLE`), non-UTF-8 `OsStr`, paths `> PATH_MAX`.
- Bottom-up post-order directory mode/mtime restore; mode `0600` `.tmp` restore files; non-POSIX target guard (`--allow-lossy-metadata`).
- `--one-file-system` default `true`, canonical excludes, direct `execve` pre/post hooks (secret env scrubbing, process-group timeout, `release_lock_before_hook = false` default).
- Two-phase safe `prune` (`48h` grace, dry-run default, zero-delete guard) + `repack` (`30%` dead threshold) + `verify --sample 5%`.
- *(Deferred post-M2: `stdin` stream backup.)*
- **Exit Gate:** Root-privilege ext4 round-trip test preserves all POSIX metadata/xattr/ACL/sparse attributes; `prune --dry-run` never deletes; `repack` never orphans live chunks; `proptest` random tree equivalence passes.

## M3 — Remote Backends (S3 & SFTP)
- `s3` adapter (`rustls`, SigV4, R2 `auto`/B2/MinIO/AWS, path/virtual style, custom CA, proxy env, IPv6, `8` default concurrent PUTs, conditional PUT where supported, multipart abort + 7-day lifecycle docs, redirect auth-strip, no HTTPS→HTTP downgrade, retry/backoff + `Retry-After`).
- `sftp` adapter (`known_hosts` strict check, fingerprint diff on rotation, SSH agent, keepalive, temp+rename atomic put, lazy shard dir cache).
- Multi-host safety: `--group-by host,path` default retention, remote lock heartbeat refresh (`abort_before_commit` on refresh failure), NTP drift warning, `BLAKE3 + AEAD` integrity (never trust S3 ETag alone).
- **Exit Gate:** Shared `StorageBackend` conformance suite passes on `local`, MinIO, and SSH/SFTP loopback under packet drops and simulated Wi-Fi/IP changes.

## M4 — Independent Optional Modules (Cargo Feature Flags)
- **`mount` (`--features mount`):** Read-only FUSE (`fuser`), `EROFS` on writes, `EIO` on corrupt chunk, stable session `u64` inodes, `128 MiB` bounded LRU cache, no `allow_other` default, clean signal unmount.
- **`serve-append` (`--features serve-append`):** Append-only HTTP server (`127.0.0.1` default, strict hex route regex, traversal rejection before routing, `X-Kista-Role`, `403`/`409`, `206`/`416` Range, streaming `80 MiB`-capped temp files, constant-time token compare, graceful `SIGTERM` drain, hardened systemd unit example).
- **`backend-webdav` (`--features backend-webdav`):** Standard WebDAV (`MKCOL`/`PUT`+`MOVE`/`GET` Range/`HEAD`/`DELETE`/`PROPFIND` Depth: 1), XXE-free bounded XML parser, HTTPS required by default.
- **Exit Gate:** `--no-default-features`, each flag independently, and `--all-features` compile cleanly with zero cross-feature dependency leaks and pass conformance + attack tests.

## M5 — Personal Dogfood & Real-Hardware Stress Test
- Replace legacy backup script on real hardware (`USB ext4` + at least one remote backend) using reviewed `kista.toml`.
- Verify `4 GiB` RAM ceiling on `100+ GiB` backup, NVMe + USB 3.0 throughput, incremental dedup ratio, USB unplug/`ENOSPC` handling, and **cold DR restore test** on zero-cache machine using only passphrase/recovery key.
- **Exit Gate:** Zero data loss or false-green verification across repeated real backups; full `verify` passes cleanly.

## M6 — Open-Source Release Readiness
- CLI help examples, shell completions (`bash`/`zsh`/`fish`), `kista.toml.example`, rsync migration guide, bare-metal Live USB DR guide (stating bootloader/EFI/initramfs limits honestly), `SECURITY.md`, dual `MIT OR Apache-2.0` license.
- CI matrix: `rustfmt --check`, `clippy -- -D warnings`, `cargo-deny` (licenses/RustSec/duplicate crypto), `cargo build --release --locked`, SHA-256 checksums, ext4 POSIX tests, `cargo-fuzz` smoke runs.
- **Exit Gate:** Fresh external-user install and cold-DR restore pass on clean Linux machine.
