<div align="center">

<img alt="kista" src="assets/kista-logo.svg" width="280">

**Content-Addressed, End-to-End Encrypted Backup CLI for Linux**

*FastCDC chunking, BLAKE3 content addressing, zstd compression, and XChaCha20-Poly1305 authenticated encryption with full Linux POSIX fidelity, crash-safe incremental snapshots, and pluggable storage backends (`local`, `S3`, `SFTP`, `WebDAV`)—single static Rust binary, no background daemon, no telemetry.*

[![CI](https://github.com/qira-dev/kista/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/kista/actions/workflows/ci.yml)
[![Release Packages](https://github.com/qira-dev/kista/actions/workflows/release.yml/badge.svg)](https://github.com/qira-dev/kista/releases/tag/v5.5.0)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust MSRV](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](Cargo.toml)
[![Backends](https://img.shields.io/badge/Backends-Local_%7C_S3_%7C_SFTP_%7C_WebDAV-teal.svg)](#remote-backends--kistatoml)
[![Crypto](https://img.shields.io/badge/Crypto-XChaCha20--Poly1305_%7C_Argon2id_%7C_BLAKE3-informational.svg)](#security--integrity-guarantees)
[![Output](https://img.shields.io/badge/Output-JSON_%7C_Exit_Codes_0--8-purple.svg)](#exit-code-matrix)

[**Architecture**](#system-architecture) · [**Security Model**](#security--integrity-guarantees) · [**Benchmarks**](#measured-m5-dogfood-performance) · [**Install**](#install) · [**Quickstart**](#quickstart) · [**CLI Reference (18 Commands)**](#cli-command-reference) · [**Backends & Config**](#remote-backends--kistatoml) · [**Workspace**](#workspace-architecture) · [**Docs**](#documentation)

</div>

---

## Why `kista`?

Most Linux backup setups fall into two fragile patterns:

1. **Shell scripts wrapping `rsync` / `tar` / `ssh`:** Easy to break on symlinks, sparse files, hardlinks, permissions, or interrupted runs—and they offer no built-in content-addressed deduplication, end-to-end encryption, or bit-rot verification.
2. **Heavy daemon-based backup suites:** Pull in large runtime stacks, background services, or complex web dashboards when all you want is a single, auditable, scriptable Linux CLI binary.

**`kista`** solves both with a minimal, systems-engineered Rust core:

- **Single Portable Static Binary:** Ships as a stripped `x86_64-unknown-linux-musl` executable (plus native `.deb`, `.rpm`, and Arch `PKGBUILD` packages) with zero external runtime C sync or OpenSSL dependencies.
- **Full Linux POSIX Fidelity:** Preserves regular files, directories, symlinks, hardlinks, modes, numeric `uid`/`gid`, nanosecond timestamps, xattrs, and sparse file extents (`SEEK_DATA`/`SEEK_HOLE`), with explicit `--strict-metadata` vs unprivileged lossy mode.
- **Crash-Safe Content-Addressed Storage:** `FastCDC` variable-size chunking, `BLAKE3` content IDs, optional bounded `zstd` compression, and `XChaCha20-Poly1305` AEAD envelopes bound via domain-separated AAD.
- **Fail-Closed Maintenance & Security:** Safe two-phase `prune` enforcing `grace_hours` and clock-skew protection, `O_NOFOLLOW` symlink-safe restore, `flock` advisory locks with inode verification, direct `execve` hooks with scrubbed secret environments, and strict `known_hosts` verification on SFTP.
- **Modular Optional Features:** Keep the core binary tiny; enable `backend-webdav`, `serve-append`, or read-only FUSE `mount` independently at compile time.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Surface["CLI & Automation Surface (kista-cli — 15 Subcommands)"]
        CLI["kista init · backup · restore · verify\nprune · repack · snapshots · doctor · status"]
        CFG["kista.toml (--config)\nURI Dispatch + 0600 Passphrase File"]
        HOOK["Direct execve Hooks\nenv_clear + Strict Allowlist + Timeout"]
    end

    subgraph Core["Pure-Rust Core Engine (Zero unsafe blocks across all 8 crates)"]
        CRYPTO["kista-crypto\nArgon2id (capped) · XChaCha20-Poly1305\nDomain-Separated AAD · Zeroize"]
        CHUNK["kista-chunker\nFastCDC · BLAKE3 IDs\nBounded zstd (64 MiB Bomb Defense)"]
        META["kista-meta\nPOSIX / xattrs / Sparse Extents\nflock · execve Hook Runner"]
        REPO["kista-repo\nPack/Index/Snapshot Commit\nTwo-Phase Prune · Repack · Verify"]
    end

    subgraph Backends["Pluggable Storage Backends (kista-backend) & Optional Modules"]
        LOCAL["LocalBackend\n0600 .tmp + fsync + rename"]
        S3["S3Backend (rustls / SigV4)\nHTTPS-Only · Retry-After"]
        SFTP["SftpBackend (System SSH)\nStrict known_hosts · POSIX Quote"]
        DAV["WebDavBackend\n(--features backend-webdav)"]
        SERVE["Append-Only HTTP Server\n(--features serve-append)"]
        MOUNT["Read-Only FUSE Mount\n(--features mount)"]
    end

    CLI & CFG --> REPO
    CLI --> HOOK
    REPO --> CRYPTO & CHUNK & META
    REPO --> LOCAL & S3 & SFTP & DAV
    SERVE --> LOCAL
    MOUNT --> REPO
```

### Crash-Safe Commit & Two-Phase `prune` Protocol

`kista` commits data strictly bottom-up so an interrupted backup never leaves a committed snapshot referencing missing bytes, and `prune` fails closed whenever metadata cannot prove safety:

```mermaid
sequenceDiagram
    participant CLI as kista backup / prune
    participant REPO as kista-repo
    participant STORE as StorageBackend

    Note over CLI,STORE: Backup Commit Order (pack -> index -> snapshot)
    CLI->>REPO: Stream chunks (FastCDC -> BLAKE3 -> zstd -> XChaCha20-Poly1305)
    REPO->>STORE: 1. put_atomic("packs/xx/<id>") [incremental flush]
    REPO->>STORE: 2. put_atomic("index/<id>")
    REPO->>STORE: 3. put_atomic("snapshots/<id>")

    Note over CLI,STORE: Fail-Closed Two-Phase Prune
    CLI->>REPO: prune --grace-hours 48 [--apply]
    REPO->>STORE: Load all snapshots + index + packs
    alt Empty/incomplete index or missing live pack
        REPO-->>CLI: Abort (UnsafeReclaim — zero deletions)
    else Unreferenced pack age < grace_hours (or future clock skew / unknown mtime)
        REPO-->>CLI: Spare pack (fail-safe)
    else Safe to reclaim
        REPO->>STORE: 1. Write consolidated index (live packs only)
        REPO->>STORE: 2. Delete obsolete index files
        REPO->>STORE: 3. Delete unreferenced packfiles
    end
```

---

## Security & Integrity Guarantees

| Subsystem | Primitive / Control | Protection Provided |
| :--- | :--- | :--- |
| **Encryption & KDF** | `XChaCha20-Poly1305` + `Argon2id` (`MAX_ARGON2_PARALLELISM = 16`) + `Zeroizing` | End-to-end authenticated encryption with domain-separated AAD, capped KDF DoS limits, and 64-hex recovery key slot (`slot_kind == 2`). |
| **Content Integrity** | `BLAKE3` + `zstd` (`HARD_MAX_DECOMPRESS_BYTES = 64 MiB`, `window_log_max(27)`) | Detects 1-bit silent corruption during `verify`/`restore` and defeats zip-bomb / decompression DoS attacks. |
| **Storage Keys** | Strict `validate_key` (`[a-zA-Z0-9._-/]`, max 512 bytes) | Blocks path traversal (`..`), leading/trailing slashes, null bytes, and shell metacharacters across all backends. |
| **Restore Safety** | Pre-scan + `openat(O_DIRECTORY \| O_NOFOLLOW)` + `O_CREAT \| O_EXCL \| O_NOFOLLOW` + deferred symlinks | Prevents symlink write-through escapes and hardlink symlink-target confusion attacks. |
| **Hooks & Locking** | `env_clear()` + allowlist (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR`), `process_group(0)` timeout kill, `flock` + `(dev, ino)` check | Prevents credential leakage (`AWS_*`, `KISTA_SERVE_TOKEN`) to hooks and prevents `unlock --stale` from unlinking an active lock. |
| **SFTP / S3 / WebDAV** | POSIX `shell_quote`, strict `known_hosts`, `rustls` HTTPS-only, redirect auth-strip, SigV4 `x-amz-security-token`, `Overwrite: F` | Blocks SSH command injection, MITM host-key rotation, HTTPS→HTTP downgrades, and cross-origin credential leaks. |
| **Append-Only Server** | `kista-serve`: `hard_link` + unlink commit, `409 Conflict`, `411`/`501`/`400` framing checks, `MAX_CONCURRENT_CONNS = 64`, constant-time bearer token | Enforces immutable append-only backups so a compromised client cannot delete or overwrite existing repository objects. |

---

## Measured `M5` Dogfood Performance

Unstripped `glibc` `M5` dogfood build (`3.6 MB`, `--features backend-webdav,serve-append`) on `ext4` under `systemd-run --user --scope -p MemoryMax=4G`:

| Operation | Workload | Wall Time | Repo Delta / Size | Peak RSS |
| :--- | :--- | :---: | :---: | :---: |
| **Full backup** | `~528 MiB` logical | **17.33 s** | `256 MiB` packed (`2.06×` ratio) | `~525 MiB` |
| **Incremental backup** | `+1` small file | **2.33 s** | `15.6 KiB` delta (`1` new chunk, `178` reused) | `~260 MiB` |
| **Full verify (`--sample 100`)** | Full repository | **1.44 s** | Read-only (`BLAKE3` + AEAD) | `~260 MiB` |
| **Cold-DR restore** | Zero cache, passphrase only (`16` files) | **13.15 s** | Byte-for-byte clean + orphan `.tmp` resilient | `~260 MiB` |

*Prebuilt `v5.5.0` stripped static `musl` release archive (`--features backend-webdav,serve-append`): `2.85 MB` (`2.72 MiB`) `.tar.gz`, `2.36 MB` (`2.25 MiB`) `.deb`, `2.84 MB` (`2.71 MiB`) `.rpm`.*

---

## Install

### Prebuilt Release Packages (`v5.5.0` — SHA-256 Verified)

Download assets from [GitHub Releases](https://github.com/qira-dev/kista/releases/tag/v5.5.0) (built automatically by [`.github/workflows/release.yml`](.github/workflows/release.yml) on every `v*` tag):

```bash
# Ubuntu / Debian (.deb)
sudo apt install ./kista_5.5.0_amd64.deb

# Fedora / AlmaLinux / RHEL (.rpm)
sudo dnf install ./kista-5.5.0-1.x86_64.rpm

# Arch Linux (PKGBUILD)
curl -fsSLO https://github.com/qira-dev/kista/releases/download/v5.5.0/PKGBUILD
makepkg -si

# Portable static archive (x86_64-unknown-linux-musl — any Linux distro)
curl -fsSLO https://github.com/qira-dev/kista/releases/download/v5.5.0/kista-v5.5.0-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/qira-dev/kista/releases/download/v5.5.0/SHA256SUMS
grep " kista-v5.5.0-x86_64-unknown-linux-musl.tar.gz$" SHA256SUMS | sha256sum -c -
tar -xzf kista-v5.5.0-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 kista-v5.5.0-x86_64-unknown-linux-musl/kista /usr/local/bin/kista

# Container image (GHCR — includes ca-certificates & openssh-client)
docker run --rm ghcr.io/qira-dev/kista:v5.5.0 --version
```

Verified installer script (installs `kista` + shell completions into `~/.local` after checking `SHA256SUMS`):

```bash
bash packaging/install.sh
```

Shell completions (`bash`, `zsh`, `fish`) are bundled in `.deb`, `.rpm`, `PKGBUILD`, and the `.tar.gz` archive (also under `completions/kista.{bash,zsh,fish}`).

### Build from Source

```bash
# Core local + S3 (rustls/SigV4) + SFTP binary (zero libfuse3-dev needed)
cargo build -p kista-cli --release --locked

# Optional independent modules (enable only what you need)
cargo build -p kista-cli --release --locked --features backend-webdav
cargo build -p kista-cli --release --locked --features serve-append
cargo build -p kista-cli --release --locked --features mount          # requires libfuse3-dev
cargo build -p kista-cli --release --locked --all-features           # requires libfuse3-dev
```

---

## Quickstart

```bash
# 1. Create a restricted (0600) passphrase file and validate config
install -m 0600 /dev/null ~/.config/kista/passphrase
kista config-check --config kista.toml.example

# 2. Initialize an encrypted repository (save the printed 64-hex recovery key offline)
kista init --repo /path/to/repo --password-file ~/.config/kista/passphrase

# 3. Dry-run scan & incremental backup
kista plan --source /path/to/data
kista backup --repo /path/to/repo --password-file ~/.config/kista/passphrase --source /path/to/data

# 4. List, verify, and restore
kista snapshots --repo /path/to/repo --password-file ~/.config/kista/passphrase --json
kista verify --repo /path/to/repo --password-file ~/.config/kista/passphrase --sample 100
kista restore --repo /path/to/repo --password-file ~/.config/kista/passphrase --snapshot <ID> --target /path/to/restore
```

---

## CLI Command Reference

All **18 subcommands** (`16` in default build, `17` in prebuilt release packages with `serve`, `18` with `--all-features`; global flags: `--repo`, `--password-file <PATH>`, `--recovery-key-file <PATH>`, `--config <PATH>`, `--json`, `--color <auto|always|never>`, `--theme <ansi|dark|light>`):

| Subcommand | Purpose | Key Flags |
| :--- | :--- | :--- |
| `init` | Initialize a new encrypted repository (prints one-time 64-hex recovery key) | `--repo <PATH\|URI>` |
| `config-check` | Strictly validate a `kista.toml` configuration file (`deny_unknown_fields`) | `--config <PATH>` |
| `plan` | Dry-run source scan reporting files, excludes, `CACHEDIR.TAG`, and destination space | `--source`, `--exclude`, `--include`, `--exclude-caches`, `--exclude-preset`, `--min-free`, `--cross-file-systems` |
| `backup` | Incremental encrypted backup with space guard, optional verify, and direct `execve` hooks | `--repo`, `--source`, `--exclude`, `--include`, `--exclude-caches`, `--exclude-preset`, `--min-free`, `--force`, `--no-sync`, `--verify-sample`, `--dry-run`, `--pre-hook`, `--post-hook`, `--hook-timeout-secs`, `--release-lock-before-hook` |
| `snapshots` | List committed snapshots with timestamps, sizes, and warning counts | `--repo` |
| `ls` | List the files inside a snapshot | `--repo`, `--snapshot`, `[PATH]` |
| `restore` | Symlink-safe restore into an **empty or new** directory | `--repo`, `--snapshot`, `--target`, `--allow-lossy-metadata`, `--strict-metadata` |
| `verify` | Verify pack IDs, AEAD tags, and chunk hashes | `--repo`, `--sample <1..=100>` |
| `forget` | Remove snapshots by ID or retention count (dry-run by default) | `--repo`, `<ID>…` or `--keep-last <N>`, `--apply`, `--yes` |
| `prune` | Two-phase safe prune of unreferenced packfiles (dry-run by default) | `--repo`, `--grace-hours <N>`, `--apply`, `--yes` |
| `repack` | Rewrite packfiles above dead-space threshold (dry-run by default) | `--repo`, `--dead-threshold <1..=100>`, `--apply` |
| `unlock` | Safely remove stale local advisory lock files (probes `flock` + inode) | `--repo`, `--stale`, `--yes` |
| `doctor` | Inspect repository config presence and object counts | `--repo` |
| `status` | Show repository pack/index/snapshot summary | `--repo` |
| `passwd` | Change repository passphrase without rewriting backup data | `--repo`, `--new-password-file` |
| `mount` | Read-only FUSE snapshot browser (`--features mount`) | `--repo`, `--snapshot`, `--mountpoint` |
| `serve` | Append-only HTTP repository server (`--features serve-append`) | `--repo`, `--bind`, `--token-env`, `--print-systemd-unit` |
| `version` | Print binary version, repo format version, and JSON schema version | `--json` |

### Full-screen interface

`kista --repo <REPO> [--source <DIR>]` with no command opens it (needs a terminal, at least 80×24).
Tabs: **1 Snapshots**, **2 Backup** (live free-space & buffer indicator; applies `kista.toml` excludes/presets), **3 Restore**, **4 Verify**, **5 Prune**, **6 Doctor**. Press `?` for the keys.

### Destructive commands

`forget --apply` and `prune --apply` ask you to type the repository name; `unlock --stale` asks too.
Without a terminal (cron, CI) they need `--yes`, so **existing scripts must add it**.

### Color

Six roles and three themes (`ansi` is the default and uses your terminal's palette). `NO_COLOR`,
`FORCE_COLOR`, `--color`, and `color` / `theme` in `kista.toml` are honoured.

### Exit Code Matrix

| Code | Meaning |
| :---: | :--- |
| `0` | Success (`EXIT_OK`) |
| `1` | Fatal I/O, network, or repository error (`EXIT_FATAL`) |
| `2` | Invalid CLI usage or configuration (`EXIT_USAGE`) |
| `3` | Partial backup completed with warnings (`EXIT_PARTIAL`) |
| `4` | Repository lock is held by another process (`EXIT_LOCK_BUSY`) |
| `5` | Integrity verification failure (`EXIT_VERIFY_FAIL`) |
| `6` | Authentication / passphrase / permissions error (`EXIT_AUTH_FAIL`) |
| `7` | Insufficient free space on destination (`EXIT_NO_SPACE`) |
| `8` | Post-backup hook failed (snapshot remains intact) (`EXIT_HOOK_FAIL`) |

---

## Remote Backends & `kista.toml`

Pass `--config kista.toml` globally and select backends via `--repo` URI schemes. Secrets are **never** stored in TOML—they are read exclusively from environment variables:

| Backend | `--repo` URI Scheme | Required Environment Variables |
| :--- | :--- | :--- |
| **Local** | `/path/to/repo` or `file:///path/to/repo` | *(none)* |
| **S3-Compatible** (AWS S3, R2, B2, MinIO) | `s3://bucket[/prefix]` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` *(optional: `AWS_SESSION_TOKEN`, `KISTA_S3_ENDPOINT` / `AWS_ENDPOINT_URL`, `KISTA_S3_REGION` / `AWS_REGION`)* |
| **SFTP** (Strict `known_hosts`) | `sftp://[user@]host[:port]/remote/root` | *(optional: `KISTA_SFTP_KNOWN_HOSTS`, `KISTA_SFTP_IDENTITY`)* |
| **WebDAV** (`--features backend-webdav`) | `https://...` or `davs://...` | *(optional: `KISTA_WEBDAV_USER`, `KISTA_WEBDAV_PASSWORD`, `KISTA_WEBDAV_TOKEN`)* |

```toml
version = 1
repo = "s3://my-backup-bucket/prod-host1"
packfile_size_mib = 32
release_lock_before_hook = false
exclude_caches = true
exclude_presets = ["rust", "node"]
min_free = "2GiB"
verify_sample = 10
sync = true
post_backup_hook = ["/usr/local/bin/notify.sh"]
hook_timeout_secs = 30

[s3]
endpoint = "https://s3.us-east-1.amazonaws.com"
region = "us-east-1"
path_style = true
```

---

## Workspace Architecture

```text
kista/
├── Cargo.toml                     # Workspace root (Rust 1.85+, MIT OR Apache-2.0)
├── deny.toml                      # cargo-deny license, advisory & ban policy
├── kista.toml.example             # Annotated schema v1 configuration template
├── assets/
│   ├── kista-logo.svg             # Official hand-crafted wordmark lockup (light/dark adaptive)
│   └── kista-icon.svg             # Standalone 64x64 integer-grid vault icon
├── completions/
│   ├── kista.bash                 # Bash completions (synced with CLI flags)
│   ├── kista.zsh                  # Zsh completions
│   └── kista.fish                 # Fish completions
├── contrib/
│   ├── kista-usb-backup.sh        # Generic UUID-matched, flock-guarded USB backup wrapper
│   ├── kista-usb-watch.service    # Example systemd --user oneshot unit template
│   └── README.md                  # Optional removable-drive template docs
├── packaging/
│   ├── arch/PKGBUILD              # Arch Linux kista-bin package recipe
│   └── install.sh                 # SHA-256 verified installer script
├── .github/
│   ├── workflows/ci.yml           # 13-job CI matrix (fmt, clippy, deny, musl, 4 distros, 6 feature sets)
│   ├── workflows/release.yml      # Automated v* tag packager (.tar.gz, .deb, .rpm, PKGBUILD, SHA256SUMS)
│   ├── ISSUE_TEMPLATE/            # Structured bug report & feature request forms
│   └── pull_request_template.md   # PR verification checklist
├── crates/
│   ├── kista-crypto/              # Argon2id, XChaCha20-Poly1305, domain AAD & zeroized keys
│   ├── kista-chunker/             # FastCDC chunking, BLAKE3 IDs & bomb-defended zstd
│   ├── kista-meta/                # POSIX metadata, xattrs, sparse extents, flock & execve hooks
│   ├── kista-backend/             # StorageBackend trait, Local, S3 (SigV4), SFTP, WebDAV & conformance suite
│   ├── kista-repo/                # Pack/index/snapshot engine, remote locks, prune, repack & verify
│   ├── kista-serve/               # Optional append-only HTTP server (--features serve-append)
│   ├── kista-mount/               # Optional read-only FUSE browser (--features mount)
│   └── kista-cli/                 # Single-binary `kista` CLI, kista.toml loader & URI dispatcher
├── architecture/
│   ├── BLUEPRINT.md               # System design & threat model
│   └── REPOSITORY_FORMAT.md       # On-disk repository & envelope format spec
├── docs/
│   ├── DISASTER_RECOVERY.md       # Bare-metal Live USB cold-DR guide
│   ├── MIGRATION_RSYNC.md         # Side-by-side migration guide from rsync scripts
│   └── adr/                       # Architecture Decision Records (0001-0004)
├── planning/                      # Engineering planning & phase checklist
└── roadmap/ROADMAP.md             # Milestone roadmap (M0-M6)
```

---

## Documentation

- [**`architecture/BLUEPRINT.md`**](architecture/BLUEPRINT.md) — Core architecture and security boundaries
- [**`architecture/REPOSITORY_FORMAT.md`**](architecture/REPOSITORY_FORMAT.md) — Repository layout, pack footer, index, and AEAD envelope format
- [**`docs/DISASTER_RECOVERY.md`**](docs/DISASTER_RECOVERY.md) — Bare-metal cold disaster recovery guide
- [**`docs/MIGRATION_RSYNC.md`**](docs/MIGRATION_RSYNC.md) — Migrating from `rsync` shell scripts
- [**`SECURITY.md`**](SECURITY.md) — Supported versions, vulnerability reporting, and trust model
- [**`CONTRIBUTING.md`**](CONTRIBUTING.md) — Contribution guidelines and verification commands
- [**`CHANGELOG.md`**](CHANGELOG.md) — Release history

---

## Contributing & Verification Gate

Before opening a pull request, run the local verification suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

All pull requests and pushes must pass all **13 GitHub Actions CI jobs** (`Spec & Repo Hygiene`, `Format, Clippy & Cargo-Deny`, static `musl` build, 4 Linux distro containers, and 6 feature-flag combinations).

---

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
