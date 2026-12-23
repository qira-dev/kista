# kista — System Architecture Blueprint

**Version:** `1.0-locked`  
**Status:** Specification locked by 1,000-question `Decision_MCP` audit (Layers 1–10, `ledger_seq=16..25`, `chain_ok: true`); ready for `M1` implementation  
**Target:** Pure-Rust single-binary CLI, Linux-first (kernel `>= 5.4 LTS` recommended), dual **MIT OR Apache-2.0** license

---

## 1. Core Philosophy

1. **Zero external sync dependency:** No `rsync`, no shell-out wrappers (`sh -c`), no hidden C daemons.
2. **Engine ≠ Storage:** The content-addressed backup engine is decoupled from storage via the `StorageBackend` trait.
3. **Encrypt before egress:** Every chunk, index, tree, lock, and snapshot manifest is compressed and authenticated-encrypted before leaving memory.
4. **Crash-proof by construction:** Power loss, USB unplug, `ENOSPC`, or `SIGKILL` mid-run never corrupts committed snapshots.
5. **Iron Core + Optional Features:** Valuable hard capabilities (`mount`, `serve-append`, `backend-webdav`) live behind independent Cargo feature flags — never dismissed as bloat, never forced onto `--no-default-features` builds.
6. **Zero telemetry:** Zero phone-home calls, zero crash reporting, zero hardcoded personal paths or usernames.

---

## 2. Three-Tier Architecture

### Tier 1 — Iron Core (always compiled)
- **Chunking & Dedup Engine (`kista-chunker`):** Pure CPU/stream `FastCDC` (`512 KiB / 2 MiB / 8 MiB`) + `BLAKE3-256` + `Zstd` level `3` (store raw when `compressed >= plaintext`).
- **Crypto Engine (`kista-crypto`):** Zero filesystem/network I/O, zero `unsafe`. `Argon2id` (`256 MiB` default, freed immediately after unwrap) → master key → `BLAKE3 derive_key` subkeys → `XChaCha20-Poly1305` (24B CSPRNG nonce, fixed `68B` AAD binding `repo_id + version + flags + kind + reserved + object_id`), `zeroize` on drop.
- **Repository Engine (`kista-repo`):** OS-agnostic, unsafe-free. Immutable `32 MiB` packfiles (range `16–64 MiB`), deterministic chunk ordering, fixed `20B` LE EOF footer, `16 MiB` trailer cap, RFC 8949 canonical CBOR (`uint_keys`, `little-endian`), shared/exclusive locks, crash resume, two-phase `prune` (`48h` grace, dry-run default, zero-delete guard), `repack` (`30%` threshold), `verify` (default full; `--sample 5%` scrub option).
- **Linux Metadata & Syscall Engine (`kista-meta`):** All Linux `unsafe`/syscall bindings isolated here via **`rustix`**.
  - `openat` + `O_NOFOLLOW | O_CLOEXEC` + `fstat(fd)` TOCTOU defense; `O_NOATIME` with `EPERM` fallback
  - `statx()` with fallback; `statfs()` virtual FS magic detection; `renameat2(RENAME_NOREPLACE)` with fallback
  - Full POSIX fidelity: `uid`/`gid`, `setuid`/`setgid`/`sticky`, ns timestamps (`utimensat` with `AT_SYMLINK_NOFOLLOW`), symlinks (incl. dangling; never followed into dirs), hardlinks (`linkat` inside root), FIFO (metadata only — never read!), sockets, char/block devices (`major`/`minor` `u32`), `xattr` (`chown → chmod → xattr` so `security.capability` isn't stripped!), POSIX ACLs, sparse extents (`SEEK_HOLE`/`SEEK_DATA` with dense fallback + `FALLOC_FL_PUNCH_HOLE`), raw non-UTF-8 `OsStr` paths, deep paths `> PATH_MAX`
  - **Restore ordering:** create `.tmp` with mode `0600` → write data → apply `fchown`/`fchmod`/`fsetxattr` → apply directory mode/mtime **bottom-up post-order**
  - **Hooks & Signals:** Direct `execve` (no shell), secret env scrubbing (`KISTA_PASSWORD`, S3 keys), timed-out process-group cleanup, `flock` held across post-backup hook by default (`release_lock_before_hook = false`); atomic-flag `SIGINT`/`SIGTERM` handler (1st = graceful flush, 2nd = force abort).
  - **Guards:** `--one-file-system` default `true`, non-POSIX restore warning requiring `--allow-lossy-metadata`, `ENOSPC` reserve (`512 MiB` default) + `fstatvfs` inode check, `RLIMIT_NOFILE` fd-cache bound, `POSIX_FADV_SEQUENTIAL` / optional `POSIX_FADV_DONTNEED`.
- **Storage Backend Trait (`kista-backend`):** `put_atomic`, `get`, `get_range`, `list`, `exists`, `delete` with typed errors (`NotFound`, `PermissionDenied`, `NoSpace`, `RateLimited`, `TransientNetwork`, `IntegrityMismatch`).
  - `local` — USB/SSD/HDD/NAS (`ext4`, `xfs`, `btrfs`; repo root `0700`, config `0600`)
  - `s3` — S3-compatible (R2 `auto`, B2, MinIO, AWS S3, Wasabi; `rustls` TLS 1.2+, SigV4, path/virtual style, custom CA, proxy env, IPv6, `8` default concurrent PUTs, conditional PUT where supported, best-effort multipart abort + 7-day lifecycle rule doc, redirect auth-strip + reject HTTPS→HTTP downgrade)
  - `sftp` — SSH/SFTP (`known_hosts` strict verification, fail with fingerprint diff on host key rotation, SSH agent, keepalive, temp+rename atomic put)
- **CLI & Config (`kista-cli`):** `clap` derive binary, thin presentation layer, `PR_SET_DUMPABLE=0` startup hardening via `kista-meta` on Linux release builds, `--json` on stdout (with `schema_version` + `lossy_plus_hex` non-UTF-8 paths) and progress strictly on stderr, `kista.toml` (`version = 1`, `deny_unknown`, IEC byte suffixes & duration units, `XDG_CONFIG_HOME` → `/etc/kista/kista.toml`), shell completions (`bash`/`zsh`/`fish`), `kista config check` / `doctor`, `kista version --json`.

### Tier 2 — Independent Optional Cargo Feature Modules
| Feature Flag | Crate | Contract |
|---|---|---|
| `mount` | `kista-mount` | Read-only FUSE (`fuser`): `lookup/getattr/readdir/open/read/release/statfs/readlink/getxattr/listxattr`, `EROFS` on writes, `EIO` on corrupt chunk (zero panics), stable session `u64` inodes, `128 MiB` bounded LRU cache, no `allow_other` by default, clean unmount on signal. |
| `serve-append` | `kista-serve` | Append-only HTTP server: loopback `127.0.0.1` default, strict route regex (`^[0-9a-f]{64}$`), reject URL-encoded traversal before routing, `X-Kista-Role` separation, `403` on DELETE/overwrite, `409` on duplicate immutable PUT, `206`/`416` Range, streaming temp-file uploads (`80 MiB` cap), constant-time token compare (`subtle`), graceful `SIGTERM` drain, `/healthz`, hardened systemd unit (`ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`, `CapabilityBoundingSet=`). |
| `backend-webdav` | `kista-backend` | Optional WebDAV (`MKCOL`, `PUT`+`MOVE`, `GET` Range, `HEAD`, `DELETE`, `PROPFIND` Depth: 1), XXE-free bounded XML parser, HTTPS required by default, maps `423`/`507`/`429`, shares full backend conformance suite. |

### Tier 3 — Explicit Non-Goals (True Bloat)
- **GUI / Web Dashboard**
- **Resident Background Daemon** (use `systemd timer` / `cron`)
- **`rsync` / External C Sync Binary / Consumer OAuth SDKs**

---

## 3. CLI Exit-Code Matrix

| Code | Meaning |
| :---: | :--- |
| `0` | Full success (zero errors, zero skipped items) |
| `1` | Fatal / unexpected error |
| `2` | Invalid CLI arguments or `kista.toml` validation error |
| `3` | Partial backup (snapshot committed, warnings/skipped items > 0) |
| `4` | Repository lock busy (contention) |
| `5` | Integrity / AEAD / `verify` mismatch |
| `6` | Authentication / wrong passphrase failure |
| `7` | Out of space (`ENOSPC`) / quota exhaustion |
| `8` | Transient network failure (safe for systemd retry) |
| `130` / `143` | Cancelled by `SIGINT` / `SIGTERM` |

---

## 4. Resource Ceilings, Security & Honest Limits

- **RAM ceiling:** Must complete `100+ GiB` backup comfortably inside **`4 GiB` RAM** (target `50–100 MiB` index RAM for `1M+` chunks; `<= 2× packfile_size_mib` per active upload worker; Argon2id buffer freed prior to upload pool).
- **Zero-knowledge storage:** Backend sees only encrypted opaque blobs. Losing **all** passphrases and recovery keys makes data mathematically unrecoverable.
- **Ransomware defense:** Plain `s3`/`sftp` credentials with delete permission allow wiping history; use `serve-append` or S3 Object Lock for immutability.
- **Multi-host dedup privacy:** Shared multi-host repos automatically deduplicate identical chunks; document timing/size correlation limits if hosts are mutually untrusted.
- **Live filesystem ceiling (`ext4`):** Open databases cannot be frozen atomically without LVM/Btrfs snapshots; use pre/post hooks and monitor exit code `3`.
- **Bare-metal DR limit:** `kista` restores files and POSIX metadata; it does **not** automatically rewrite EFI partitions, GRUB/systemd-boot, or initramfs.
- **Spec audit ≠ runtime proof:** The 1,000-question `Decision_MCP` audit verifies design completeness (`liquid-d1-3-ultra` single-model council). Real assurance requires `proptest`, `cargo-fuzz`, fault injection (`ENOSPC`/`EIO`/1-bit flip), and real-hardware Live USB restore tests.
