<p align="left">
  <img src="assets/kista-logo.svg" alt="kista" width="220" />
</p>

**kista** is a pure-Rust, zero-`rsync`, content-addressed, end-to-end encrypted backup CLI built for full Linux fidelity, crash-safe incremental snapshots, and pluggable storage backends.

Dual-licensed under **MIT OR Apache-2.0**.

## Install (Prebuilt Packages)

Download the release packages for `v2.2.0` from [GitHub Releases](https://github.com/qira-dev/kista/releases/tag/v2.2.0) (all assets verified via `SHA256SUMS`):

```bash
# Ubuntu / Debian (.deb)
sudo apt install ./kista_2.2.0_amd64.deb

# Fedora / AlmaLinux / RHEL (.rpm)
sudo dnf install ./kista-2.2.0-1.x86_64.rpm

# Arch Linux (PKGBUILD)
curl -fsSLO https://github.com/qira-dev/kista/releases/download/v2.2.0/PKGBUILD
makepkg -si

# Portable static archive (x86_64-unknown-linux-musl, any Linux distro)
curl -fsSLO https://github.com/qira-dev/kista/releases/download/v2.2.0/kista-v2.2.0-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/qira-dev/kista/releases/download/v2.2.0/SHA256SUMS
grep " kista-v2.2.0-x86_64-unknown-linux-musl.tar.gz$" SHA256SUMS | sha256sum -c -
tar -xzf kista-v2.2.0-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 kista-v2.2.0-x86_64-unknown-linux-musl/kista /usr/local/bin/kista
```

Verified installer script (`~/.local/bin/kista` + shell completions, checks SHA-256):

```bash
bash packaging/install.sh
```

Shell completions for `bash`, `zsh`, and `fish` are included automatically in `.deb`, `.rpm`, `PKGBUILD`, and the `.tar.gz` archive (also available in `completions/kista.{bash,zsh,fish}`).

## Build from Source

```bash
# Core local + S3 (rustls/SigV4) + SFTP binary (zero libfuse3-dev needed)
cargo build -p kista-cli --release --locked

# Optional independent modules (enable only what you need)
cargo build -p kista-cli --release --locked --features backend-webdav
cargo build -p kista-cli --release --locked --features serve-append
cargo build -p kista-cli --release --locked --features mount          # requires libfuse3-dev
cargo build -p kista-cli --release --locked --all-features           # requires libfuse3-dev
```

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

## Remote Backends & `kista.toml`

Pass `--config kista.toml` globally and use URI schemes on `--repo` (credentials stay in environment variables):

- Local: `/path/to/repo` or `file:///path/to/repo`
- S3-compatible: `s3://bucket/prefix` (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `KISTA_S3_ENDPOINT` / `AWS_REGION`)
- SFTP: `sftp://user@host:port/remote/root` (strict `known_hosts`, `KISTA_SFTP_KNOWN_HOSTS`, `KISTA_SFTP_IDENTITY`)
- WebDAV (`--features backend-webdav`): `https://...` or `davs://...` (`KISTA_WEBDAV_USER`, `KISTA_WEBDAV_PASSWORD`, `KISTA_WEBDAV_TOKEN`)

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

- `assets/` — Official hand-crafted SVGs (`kista-logo.svg`, `kista-icon.svg`)
- `packaging/` — Arch `PKGBUILD` and verified `install.sh`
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

- **Release:** **`v2.2.0`** (`M0`–`M6` complete + all 4-AI deep audit remediation batches). Verified across 13 GitHub Actions CI jobs (fmt, clippy `-D warnings`, `cargo-deny`, 6 feature-flag combinations, 4 Linux distros, and static `musl` build).
- **Non-goals:** No GUI/dashboard, no resident background daemon, no external `rsync`/C-binary dependency, no telemetry.
- **License:** Dual `MIT OR Apache-2.0`.
