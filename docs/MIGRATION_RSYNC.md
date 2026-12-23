# Migrating from `rsync` to `kista`

`kista` replaces ad-hoc `rsync` scripts with encrypted, content-addressed, deduplicated snapshots — with **zero** dependency on external `rsync` or C sync binaries.

## Why Switch?

| Concern | Typical `rsync` Script | `kista` |
|---|---|---|
| **Encryption at rest** | Plaintext mirror (or separate LUKS/encfs) | Always-on `Argon2id` + `XChaCha20-Poly1305` (`repo_id` AAD) |
| **Point-in-time history** | Needs `--link-dest` hardlink trees | Native immutable snapshots with FastCDC dedup |
| **Silent bit-rot detection** | None unless manually checksummed | `kista verify --sample 5%` and full `--sample 100` |
| **Crash safety** | Partial overwrites / interrupted deletes | Atomic `.tmp → fsync → rename` commits (`packs → index → snapshot`) |
| **Ransomware resistance** | Writable mirror can be wiped | Optional `--features serve-append` (`403`/`409`) |
| **Cross-filesystem safety** | Easy to recurse into `/proc`, `/sys`, USB | `--one-file-system` default `true` + canonical excludes |

## Side-by-Side Command Mapping

### 1. Initialize a repository
Before (`rsync`):
```bash
mkdir -p /mnt/backup/host
```

After (`kista`):
```bash
install -m 0600 /dev/null ~/.config/kista/passphrase
# write a strong passphrase into ~/.config/kista/passphrase
kista init --repo /mnt/backup/kista-repo --password-file ~/.config/kista/passphrase
```
Store the printed **recovery key** offline. Losing both passphrase and recovery key makes the repository mathematically unrecoverable.

### 2. Dry-run size check
Before (`rsync`):
```bash
rsync -avhn --one-file-system /home/user /mnt/backup/host
```

After (`kista`):
```bash
kista plan --source /home/user
```

### 3. Incremental backup
Before (`rsync`):
```bash
rsync -aAXH --one-file-system --delete \
  --exclude='target/' --exclude='.cache/' \
  /home/user /mnt/backup/host
```

After (`kista`):
```bash
kista backup \
  --repo /mnt/backup/kista-repo \
  --password-file ~/.config/kista/passphrase \
  --source /home/user \
  --exclude 'target/' \
  --exclude '.cache/'
```

### 4. Verify integrity
After (`kista`):
```bash
kista verify --repo /mnt/backup/kista-repo --password-file ~/.config/kista/passphrase --sample 5
kista verify --repo /mnt/backup/kista-repo --password-file ~/.config/kista/passphrase --sample 100
```

### 5. Reclaim space safely
Unlike `rsync --delete` (which removes files immediately), `kista` uses two-phase dry-run-by-default reclaim:
```bash
kista prune --repo /mnt/backup/kista-repo --password-file ~/.config/kista/passphrase
kista repack --repo /mnt/backup/kista-repo --password-file ~/.config/kista/passphrase
```

## Notes for Live Databases
Do not back up active SQLite/PostgreSQL files directly on plain `ext4` without a consistent dump hook. Use `--pre-hook` (direct `execve`, no shell, scrubbed environment) to create a clean snapshot file before `kista` reads it.
