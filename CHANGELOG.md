# Changelog

All notable changes to `kista` are documented in this file.

## [2.2.0] - 2026-12-24

### Added
- **Official SVG Logo & CLI Identity:** Hand-crafted, light/dark adaptive `assets/kista-logo.svg` and `assets/kista-icon.svg` (64×64 integer grid, 4 primitives, two-tone restrained palette) plus austere `[k] kista` CLI header.
- **Automated Release Packaging (`.github/workflows/release.yml`):** Builds and publishes `x86_64-unknown-linux-musl` `.tar.gz`, Debian/Ubuntu `.deb`, Fedora/AlmaLinux/RHEL `.rpm`, Arch `PKGBUILD`, and verified `SHA256SUMS` automatically on `v*` tags.
- **Verified Installer & Arch Recipe:** Added `packaging/install.sh` (SHA-256 verified) and `packaging/arch/PKGBUILD`.
- **`prune` `grace_hours` Enforcement:** Added `StorageBackend::mtime_unix_secs` (`LocalBackend` implementation) with clock-skew fail-safe and fail-safe skip when timestamps are unavailable (`grace_hours > 0`).
- **Global `--config` & Remote URI Dispatch:** Wired `kista.toml` loading (`[s3]`, `[sftp]`, `[webdav]` sections) and `--repo` URI scheme dispatch (`file://`, `s3://`, `sftp://`, `https://`, `davs://`) into `kista-cli`.
- **Recovery Key & Strict Metadata:** Implemented `open_with_recovery_key` (`slot_kind == 2`, exact 64-hex, `Zeroizing`) and `--strict-metadata` flag (overrides `--allow-lossy-metadata`), plus CLI range validation (`1..=100`) on `verify --sample` and `repack --dead-threshold`.

### Fixed & Hardened (4-AI Deep Audit Remediation Batches 1–3)
- **Storage & SFTP Security:** Strict `validate_key` charset (`[a-zA-Z0-9._-/]`, max 512 bytes); POSIX `shell_quote`, `validate_remote_root`, `-o IdentitiesOnly=yes`, `-o ConnectTimeout=15`, `tail -c +N | head -c M`, ssh exit `255` handling, and concurrent stderr drain.
- **Append-Only Server (`kista-serve`):** Atomic `hard_link`+unlink commit (`409 Conflict`), reject missing `Content-Length` (`411`), chunked TE (`501`), ambiguous/conflicting headers (`400`), empty immutable PUT (`400`), and bounded `MAX_CONCURRENT_CONNS = 64` (`503`).
- **Metadata, Hooks & Locking:** `openat(O_NOFOLLOW)` + `fchmod(fd)` fixing Linux `EOPNOTSUPP`; `env_clear()` + strict allowlist and `process_group(0)` timeout kill in `run_hook_execve`; `unlock --stale` now probes `flock` and verifies `(dev, ino)` before unlinking.
- **Restore, Prune & Repack Safety:** Pre-scan + `openat(O_DIRECTORY|O_NOFOLLOW)` + deferred symlinks preventing symlink write-through escapes; fail-closed `prune`/`repack`/`verify` on empty/incomplete index; incremental pack flush during backup; consolidated index rewrite before pack deletion.
- **Bounds & Cloud Backends:** `MAX_ARGON2_PARALLELISM = 16`, `HARD_MAX_DECOMPRESS_BYTES = 64 MiB` + `window_log_max(27)`, checked `LocalBackend::get_range`, S3 `x-amz-security-token` + `rfc3986_encode` + `429 Retry-After`, WebDAV `MAX_PROPFIND_DIRS = 4096` + `Overwrite: F`, FUSE device/sparse/hardlink/`..` fixes.
- **Shell Completions & Hygiene:** Synced `completions/kista.{bash,zsh,fish}` with real CLI flags; updated `SECURITY.md` supported versions; fixed `m5_stress.rs` retry assertion; scrubbed personal paths and updated `.gitignore`.

## [1.0.1] - 2026-12-23
- Initial open-source release covering `M0`–`M6` (pure-Rust local/S3/SFTP/WebDAV/append-server/FUSE modules, 13-job CI matrix, and live S3/SSH conformance tests).
