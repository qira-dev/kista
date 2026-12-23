# kista

**kista** is a pure-Rust, zero-`rsync`, content-addressed, end-to-end encrypted backup CLI built for full Linux fidelity, crash-safe incremental snapshots, and pluggable storage backends.

Dual-licensed under **MIT OR Apache-2.0**.

## Build & Install

```bash
# Core local + S3 (rustls/SigV4) + SFTP binary (zero libfuse3-dev needed)
cargo build -p kista-cli --release --locked

# Optional independent modules (enable only what you need)
cargo build -p kista-cli --release --locked --features backend-webdav
cargo build -p kista-cli --release --locked --features serve-append
cargo build -p kista-cli --release --locked --features mount          # requires libfuse3-dev
cargo build -p kista-cli --release --locked --all-features           # requires libfuse3-dev
```

Shell completions are provided in `completions/kista.{bash,zsh,fish}`.

## Quick Start

```bash
# 1. Create a restricted (0600) passphrase file and validate config
install -m 0600 /dev/null ~/.config/kista/passphrase
kista config-check --config kista.toml.example

# 2. Initialize an encrypted repository (save the printed recovery key offline)
kista init --repo /path/to/repo --password-file ~/.config/kista/passphrase

# 3. Dry-run scan & incremental backup
kista plan --source /path/to/data
kista backup --repo /path/to/repo --password-file ~/.config/kista/passphrase --source /path/to/data

# 4. List, verify, and restore
kista snapshots --repo /path/to/repo --password-file ~/.config/kista/passphrase --json
kista verify --repo /path/to/repo --password-file ~/.config/kista/passphrase --sample 100
kista restore --repo /path/to/repo --password-file ~/.config/kista/passphrase --snapshot <ID> --target /path/to/restore
```

## Optional Feature Modules

- `--features backend-webdav` — Standard WebDAV backend (`MKCOL`, atomic `PUT`+`MOVE`, `GET` Range, `HEAD`, `DELETE`, bounded XXE-free `PROPFIND`), HTTPS-only by default.
- `--features serve-append` — Append-only HTTP server (`127.0.0.1` default, hex route allowlist, `X-Kista-Role`, `403`/`409`, `206`/`416` Range, `80 MiB` cap, constant-time bearer token, `--print-systemd-unit`).
- `--features mount` — Read-only FUSE snapshot browser via `fuser 0.16.0` (`EROFS` on writes, `EIO` on corrupt chunks, `128 MiB` LRU chunk cache, stable session `u64` inodes).

## Measured `M5` Dogfood Performance

Release build (`target/release/kista`, `3.6 MB`, `--features backend-webdav,serve-append`) on `ext4` under `systemd-run --user --scope -p MemoryMax=4G`:

- **Full backup (`~528 MiB` logical):** `17.33s`, `256 MiB` packed (~2.06× compression + dedup), peak RSS `~525 MiB`
- **Incremental backup (+1 small file):** `2.33s`, `15.6 KiB` repo delta (`1` new chunk, `178` reused), peak RSS `~260 MiB`
- **Full verify (`--sample 100`):** `1.44s`, peak RSS `~260 MiB`
- **Cold-DR restore (zero cache, passphrase only):** `13.15s`, peak RSS `~260 MiB`, byte-for-byte clean + orphan `.tmp` resilient + 1-bit flip caught non-zero

## Guides & Project Structure

- `kista.toml.example` — Annotated schema `v1` config template
- `docs/MIGRATION_RSYNC.md` — Side-by-side migration guide from `rsync` scripts
- `docs/DISASTER_RECOVERY.md` — Bare-metal Live USB cold-DR guide (with honest EFI/bootloader limits)
- `SECURITY.md` — Vulnerability reporting & security boundaries
- `CONTRIBUTING.md` — Contribution guidelines
- `architecture/` — `BLUEPRINT.md`, `REPOSITORY_FORMAT.md`
- `roadmap/ROADMAP.md` — Milestone roadmap (`M0`–`M6`)
- `planning/` — `PLANNING.md`, `PHASE_CHECKLIST.md`
- `docs/adr/` — Architecture Decision Records (`0001`–`0004`)

## Status

- **Milestones:** `M0`–`M6` complete (open-source pre-`1.0` release ready). Verified across 13 GitHub Actions CI jobs (fmt, clippy `-D warnings`, `cargo-deny`, 6 feature-flag combinations, 4 Linux distros, and static `musl` build).
- **Non-goals:** No GUI/dashboard, no resident background daemon, no external `rsync`/C-binary dependency, no telemetry.
- **License:** Dual `MIT OR Apache-2.0`.
