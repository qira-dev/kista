# kista — Phase Checklist

## Phase 0: Spec & 1,000-Question Audit (`M0`)
- [x] Lock project name (`kista`), dual license (`MIT OR Apache-2.0`), and open-source intent
- [x] Separate directory structure (`architecture/`, `roadmap/`, `planning/`, `docs/adr/`)
- [x] Run Layers 1–5 `Decision_MCP` audit (`500 Qs`, `ledger_seq=16..20`, `chain_ok: true`)
- [x] Run Layers 6–10 deep-gap `Decision_MCP` audit (`500 Qs`, `ledger_seq=21..25`, `chain_ok: true`)
- [x] Re-interrogate all 11 prior flagged items (`10` resolved `YES`, `l10_re08` resolved by owner ruling)
- [x] Lock 3 owner rulings (`little-endian`, CBOR `uint_keys`, `release_lock_before_hook = false`)
- [x] Fold all locked decisions into `REPOSITORY_FORMAT.md`, `BLUEPRINT.md`, `ROADMAP.md`, `PLANNING.md`, and `PHASE_CHECKLIST.md`
- [x] Check `kista` availability on GitHub (`qira-dev/kista`) and `crates.io` (available)
- [x] Set up public GitHub repo, dual license (`MIT`/`Apache-2.0`), `SECURITY.md`, `CONTRIBUTING.md`, `deny.toml`, Dependabot, and multi-distro Linux GitHub Actions CI

## Phase 1: Iron Core Local (`M1`)
- [x] Scaffold Cargo workspace (`Cargo.lock`, MSRV, zero `unwrap()` in libs, `#![forbid(unsafe_code)]` outside `kista-meta`)
- [x] Implement `kista-crypto` (`Argon2id 256 MiB`, `BLAKE3 derive_key`, `XChaCha20-Poly1305` + `repo_id` AAD, `zeroize`; zero I/O, zero `unsafe`)
- [x] Implement `kista-chunker` (`FastCDC 512 KiB/2 MiB/8 MiB`, `BLAKE3-256`, `Zstd lvl3` bounded decompress)
- [x] Implement `kista-repo` (canonical CBOR, `32 MiB` packfiles, `20B` EOF footer, `16 MiB` trailer cap, flat `snapshots/`, `packs → index → snapshot`)
- [x] Implement `kista-backend` (`StorageBackend` trait + `local` with `put_atomic`, `get_range`, `0700`/`0600` perms)
- [x] Implement `kista-cli` (`clap`, `PR_SET_DUMPABLE=0` startup hardening via `kista-meta`, `kista.toml` `version = 1` + `deny_unknown`, `--password-file` `0600`, `flock` shared/exclusive, `--json` + `schema_version`, exit codes `0..143`, `plan`, `unlock`, `doctor`, `config-check`, `version`)
- [x] Pass 1-bit flip corruption, orphan `.tmp` crash resilience, and `LocalBackend` round-trip tests

## Phase 2: Linux Fidelity & Safe Reclaim (`M2`)
- [x] `kista-meta` via `rustix`: `openat(O_NOFOLLOW | O_CLOEXEC)` + `O_NOATIME` fallback, `statfs` virtual FS detection
- [x] Full POSIX metadata (`uid`/`gid`, `mode`, special bits, ns timestamps via `utimensat`, raw non-UTF-8 `OsStr`, symlinks, hardlinks, FIFOs metadata-only/sockets/devices)
- [x] `xattr` (incl. POSIX ACL xattrs), `chown -> chmod -> xattr` ordering, sparse extents (`SEEK_HOLE`/`SEEK_DATA` + dense fallback)
- [x] Bottom-up post-order dir restore, mode `0600` `.tmp` restore, `--allow-lossy-metadata` non-POSIX guard
- [x] `--one-file-system` default `true`, canonical excludes, direct `execve` hooks (env scrub, timeout kill, `release_lock_before_hook = false`)
- [x] Two-phase `prune` (`48h` grace, dry-run default, zero-delete guard) + `repack` (`30%`) + `verify --sample 5%`
- [x] Pass unit/integration tests for symlink/hardlink/read-only `0555` dir, excludes, `prune` dry-run & zero-delete guard, `repack` live-chunk preservation, and `verify --sample 5%` *(root-privilege ext4 device-node & `proptest` fuzz expansion deferred to `M5`/`M6` CI)*

## Phase 3: Remote Backends (`M3`)
- [x] `s3` adapter (`ureq` + `rustls`, pure-Rust `AWS4-HMAC-SHA256` SigV4, R2 `auto`/B2/MinIO/AWS, path/virtual style, HTTPS-only default, redirect auth-strip, no HTTPS→HTTP downgrade, bounded XXE-free `ListObjectsV2` XML parser, retry/backoff + `Retry-After`)
- [x] `sftp` adapter (`known_hosts` strict check, fingerprint diff on rotation, direct `ssh` transport with `BatchMode=yes`/`StrictHostKeyChecking=yes`/keepalive, atomic temp+rename put, lazy shard dir cache)
- [x] Multi-host safety (`RemoteLock` lease, heartbeat refresh with `abort_before_commit`, NTP drift warning, `--group-by host,path` grouping helper, `BLAKE3 + AEAD` over ETag)
- [x] Shared `StorageBackend` conformance suite passing on `memory`, `local`, and mock `sftp` *(live MinIO/SSH container drop-packet stress runs deferred to `M5`)*

## Phase 4: Independent Optional Modules (`M4`)
- [x] `--features mount` (read-only FUSE via `fuser 0.16.0`, `EROFS`, `EIO`, `128 MiB` LRU cache, stable `u64` inodes)
- [x] `--features serve-append` (`127.0.0.1`, hex route regex, `403`/`409`, `206`/`416` Range, streaming `80 MiB`, constant-time token, graceful `SIGTERM`, systemd unit)
- [x] `--features backend-webdav` (XXE-free bounded XML, HTTPS default, `423`/`507`/`429` error mapping)
- [x] Verify independent feature builds (`--no-default-features`, solo flags, `--all-features`) — CI run `51416705330` 13/13 green

## Phase 5: Dogfood, Cold DR & Release (`M5`–`M6`)
- [x] Dogfood on real `ext4` + fault-injection retry stress suite inside `4 GiB` RAM ceiling (`systemd-run --user -p MemoryMax=4G`; `528 MiB` logical → `256 MiB` packed, peak RSS `~525 MiB` full / `~260 MiB` incremental & verify, `15.6 KiB` delta on incremental pass; USB mount point was non-writable without `sudo`, live Docker MinIO/SSH container tests remain optional follow-up)
- [x] Cold-DR restore test on zero-cache directory with only passphrase (`16` files restored in `13.15s`, peak RSS `~260 MiB`, byte-for-byte diffs + symlink/hardlink clean, orphan `.tmp` ignored, 1-bit packfile flip caught non-zero)
- [x] `cargo-fuzz` targets (`fuzz/fuzz_targets/`: `fuzz_validate_key`, `fuzz_fastcdc`, `fuzz_sparse_extents`, `fuzz_webdav_xml`) + automated `.github/workflows/fuzz.yml` (`nightly` weekly & manual dispatch)
- [x] Docs, completions (`completions/kista.{bash,zsh,fish}`), `kista.toml.example`, `SECURITY.md`, rsync migration guide (`docs/MIGRATION_RSYNC.md`), Live USB DR guide (`docs/DISASTER_RECOVERY.md`), `MIT OR Apache-2.0`
- [x] CI gates (`fmt`, `clippy -D warnings`, `cargo-deny`, `--locked` release + verified `SHA256SUMS`)
