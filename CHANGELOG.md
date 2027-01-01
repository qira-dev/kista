# Changelog

All notable changes to `kista` are documented in this file.

## [5.5.1] - 2027-01-01

### Fixed
- **Unix root-to-owner inheritance (`LocalBackend` & local flock):** When running elevated (`euid == 0`, e.g. `sudo kista backup --source /`) against an existing non-root-owned repository, newly created directories, atomic temp files (`fchown` before rename, zero-TOCTOU, zero `unsafe`), and `locks/local.flock` now inherit the repository root's `(uid, gid)` instead of leaving `root:root 0600` files that break subsequent non-root TUI/CLI commands.
- **Eliminated silent redundant full-disk double-chunking on repeat backups:** `kista backup` now checks destination free space against the fast metadata `scan_tree` first, skipping the full-disk dedup estimation pass whenever raw space is already sufficient or `--force` is set. When space is tight, `estimate_new_bytes_observed` reports live progress (`Phase::Estimate` / `Estimating`) and honours cancellation instead of appearing frozen after passphrase entry.
- **Accurate error codes & actionable hints:** `BackendError::NoSpace` now maps to `EXIT_NO_SPACE (7)` (instead of `EXIT_FATAL`), and `BackendError::PermissionDenied` includes an actionable ownership-repair hint.
- **Hardened `contrib/` USB templates:** `contrib/kista-usb-watch.service` now launches `kista-usb-backup.sh` inside a terminal emulator (instead of headless `Type=oneshot` without a TTY), and `contrib/kista-usb-backup.sh` adds TTY/dependency checks plus optional `KISTA_USE_SUDO=1` single-session ownership preservation.

## [5.5.0] - 2026-12-25

### Added
- **Pre-backup free-space check (`plan`, `backup`, TUI `2 Backup`):** Uses `rustix::fs::statvfs` (`f_bavail` respecting ext4 root reserve) with dedup-aware `estimate_new_bytes`, default safety buffer **`1%` clamped to `[512 MiB, 5 GiB]`**, `--min-free` / `min_free`, `--force` (`--ignore-space`), and dedicated exit code **`EXIT_NO_SPACE = 7`**. Remote/unsupported filesystems skip with a clear informational notice.
- **Persistent excludes, presets & `CACHEDIR.TAG`:** Added backwards-compatible `kista.toml` fields (`excludes`, `includes`, `exclude_presets`, `exclude_caches`), `.gitignore`-style relative glob matching with `!pattern` negation and `--include` overrides, strict **43-byte `CACHEDIR.TAG` magic signature** validation (spoofed files are never skipped), opt-in presets (`rust`, `node`, `python`, `go`, `java`, `os-junk`), and detailed `plan` / `--dry-run` rule breakdowns.
- **Post-backup durability & prioritized verify:** Default-on targeted POSIX `fsync`/`fdatasync` (`--no-sync` override), plus optional `--verify-sample <1..=100>` (and `verify_sample` in `kista.toml`) checking newly written chunks first; keeps snapshot intact on failure and exits `EXIT_VERIFY_FAIL = 5`.
- **Guarded `post_backup_hook`:** Direct `argv`-only execution (zero `/bin/sh -c`), `kista.toml` ownership and `mode & 0o022 == 0` guard, non-secret env metadata only, timeout isolation, and dedicated exit code **`EXIT_HOOK_FAIL = 8`**.
- **Dedicated `3 Restore` TUI tab:** Full 6-tab interface (`1 Snapshots · 2 Backup · 3 Restore · 4 Verify · 5 Prune · 6 Doctor`), live free-space/buffer indicator on `2 Backup`, and automatic application of `kista.toml` excludes/presets.
- **`contrib/` removable-drive templates:** Optional, zero-daemon example script (`contrib/kista-usb-backup.sh`), `systemd` user unit (`contrib/kista-usb-watch.service`), and setup guide (`contrib/README.md`).

### Fixed
- Skipped adding valid `CACHEDIR.TAG` directory entries themselves to snapshot manifests so restores never create empty cache shells.
- Fixed snapshot `chunks` truncation wrapping in the TUI.

## [4.4.0] - 2026-12-25

### Added
- Full-screen interface (`kista` with `--repo` and no command).
- `forget` (by ID or `--keep-last N`), `ls`, `--recovery-key-file`, hidden passphrase prompt, `--color`, `--theme`, and `color` / `theme` keys in `kista.toml`.
- Solid block progress bar (`█`/`░`), bold percentage, and live transfer rate (`MiB/s`) on running jobs.

### Changed
- **Breaking:** `prune --apply` needs `--yes` without a terminal; so do `forget --apply` and `unlock`.
- **Breaking:** `restore` refuses a target that is not empty.
- Snapshots record the source folder as an absolute path.
- CLI colors follow the six-role color system with a restrained green accent (`ansi`: `Green`, `dark`: `#52B788`, `light`: `#1B6E4A`).

### Fixed
- Wired `release_locks_on_signal()` into plain CLI commands so remote locks are released on `SIGINT`/`SIGTERM`/`SIGHUP`.
- Guarded small-terminal footer layout in the startup view against `height < 2` underflow.
- Removed unused `AppState.local` field and `ParsedRepoUri` import in the UI.
- `restore` could overwrite files in a non-empty target; an empty `--snapshot` was accepted.
- `plan` / `status` reported success for a wrong path; `--json` errors were plain text.
- `--keep-last` never groups older snapshots that hold a relative source path.

## [3.3.0] - 2026-12-24

### Added
- **Official Container Image (`ghcr.io/qira-dev/kista`):** Minimal `Dockerfile` (`alpine:3.21` + `ca-certificates` + `openssh-client` + OCI labels), `.dockerignore`, and automated `publish-container` job in `.github/workflows/release.yml` pushing `v3.3.0`, `3.3.0`, and `latest`.
- **Fuzzing Harnesses & CI Workflow:** Added isolated `fuzz/` workspace with 4 `cargo-fuzz` targets (`fuzz_validate_key`, `fuzz_fastcdc`, `fuzz_sparse_extents`, `fuzz_webdav_xml`) and `.github/workflows/fuzz.yml` (weekly + manual `nightly` run).
- **Repository Presentation:** Reorganized `README.md` with Mermaid architecture/sequence diagrams, measured `M5` performance, 15-command CLI & exit code reference, `CHANGELOG.md`, issue/PR templates, and clean GitHub About/Topics.

### Changed
- **Standalone Branding:** Removed `zero-rsync` framing from `README.md`, `Cargo.toml`, CLI `--help`, `release.yml`, `PKGBUILD`, and GitHub repo description.
- **Technical Accuracy:** Fixed Mermaid core engine crate attribute label (`#![forbid(unsafe_code)]` vs zero `unsafe` blocks across 8 crates), clarified `M5` unstripped `glibc` benchmark build vs stripped `musl` release assets, and documented feature-gated subcommand counts (`13`/`14`/`15`).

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
