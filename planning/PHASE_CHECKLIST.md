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
- [ ] Scaffold Cargo workspace (`Cargo.lock`, MSRV, zero `unwrap()` in libs, `#![forbid(unsafe_code)]` outside `kista-meta`)
- [ ] Implement `kista-crypto` (`Argon2id 256 MiB`, `BLAKE3 derive_key`, `XChaCha20-Poly1305` + `repo_id` AAD, `zeroize`; zero I/O, zero `unsafe`)
- [ ] Implement `kista-chunker` (`FastCDC 512 KiB/2 MiB/8 MiB`, `BLAKE3-256`, `Zstd lvl3` bounded decompress)
- [ ] Implement `kista-repo` (RFC 8949 canonical CBOR `uint_keys`/LE, `32 MiB` packfiles, `20B` EOF footer, `16 MiB` trailer cap, flat `snapshots/`, shared/exclusive locks, `packs → index → snapshot`)
- [ ] Implement `kista-backend` (`StorageBackend` trait + `local` with `put_atomic`, `get_range`, `renameat2(RENAME_NOREPLACE)`, `fstatvfs` reserve)
- [ ] Implement `kista-cli` (`clap`, `PR_SET_DUMPABLE=0` startup hardening via `kista-meta`, `kista.toml` `version = 1` + `deny_unknown`, `--json` + `schema_version`, exit codes `0..143`, `doctor`, `version --json`)
- [ ] Pass 1-bit flip corruption, `ENOSPC`, `SIGKILL` resume fault tests + initial `cargo-fuzz` targets (`cbor`, `pack_trailer`)

## Phase 2: Linux Fidelity & Safe Reclaim (`M2`)
- [ ] `kista-meta` via `rustix`: `openat(O_NOFOLLOW | O_CLOEXEC)` + `fstat`, `O_NOATIME` fallback, `statx`, `statfs` virtual FS detection, paths `> PATH_MAX`
- [ ] Full POSIX metadata (`uid`/`gid`, `mode`, special bits, ns timestamps, raw non-UTF-8 `OsStr`, symlinks, hardlinks, FIFOs metadata-only/sockets/devices)
- [ ] `xattr` (`chown → chmod → xattr`), POSIX ACLs, sparse extents (`SEEK_HOLE`/`SEEK_DATA` + dense fallback + `FALLOC_FL_PUNCH_HOLE`)
- [ ] Bottom-up post-order dir restore, mode `0600` `.tmp` restore, `--allow-lossy-metadata` non-POSIX guard
- [ ] `--one-file-system` default `true`, canonical excludes, direct `execve` hooks (env scrub, timeout group-kill, `release_lock_before_hook = false`)
- [ ] Two-phase `prune` (`48h` grace, dry-run default, zero-delete guard) + `repack` (`30%`) + `verify --sample 5%`
- [ ] Pass `proptest` random tree equivalence & root-privilege ext4 POSIX round-trip test

## Phase 3: Remote Backends (`M3`)
- [ ] `s3` adapter (`rustls`, SigV4, R2 `auto`/B2/MinIO/AWS, path/virtual style, custom CA, proxy, IPv6, `8` default PUTs, multipart abort, auth-strip redirect)
- [ ] `sftp` adapter (`known_hosts` strict, fingerprint diff on rotation, SSH agent, keepalive, temp+rename atomic put)
- [ ] Multi-host retention (`--group-by host,path`), lock heartbeat refresh (`abort_before_commit`), NTP drift warning, `BLAKE3 + AEAD` over ETag
- [ ] Pass shared `StorageBackend` conformance suite on `local`, MinIO, and SSH/SFTP loopback

## Phase 4: Independent Optional Modules (`M4`)
- [ ] `--features mount` (read-only FUSE via `fuser`, `EROFS`, `EIO`, `128 MiB` LRU cache, stable `u64` inodes)
- [ ] `--features serve-append` (`127.0.0.1`, hex route regex, `403`/`409`, `206`/`416` Range, streaming `80 MiB`, constant-time token, graceful `SIGTERM`, systemd unit)
- [ ] `--features backend-webdav` (XXE-free bounded XML, HTTPS default, `423`/`507`/`429` error mapping)
- [ ] Verify independent feature builds (`--no-default-features`, solo flags, `--all-features`)

## Phase 5: Dogfood, Cold DR & Release (`M5`–`M6`)
- [ ] Dogfood on real USB `ext4` + remote backend inside `4 GiB` RAM ceiling
- [ ] Cold-DR restore test on zero-cache machine with only passphrase/recovery key
- [ ] Remaining `cargo-fuzz` targets (path validator, FastCDC, sparse extents, WebDAV XML)
- [ ] Docs, completions, `SECURITY.md`, rsync migration guide, Live USB DR guide, `MIT OR Apache-2.0`
- [ ] CI gates (`fmt`, `clippy -D warnings`, `cargo-deny`, `--locked` release + SHA-256 checksums)
