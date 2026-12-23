# Cold Disaster Recovery (Live USB Guide)

This guide restores data on a clean Linux machine or Live USB environment with **zero local cache** — using only your repository and passphrase (or offline recovery key).

## Honest Limits (Read First)

`kista` restores **files and POSIX metadata** (`uid`/`gid`, `mode`, special bits, timestamps, symlinks, hardlinks, sparse extents, `xattr`/ACLs). It does **not** automatically:
- Partition or format disks
- Rewrite UEFI/EFI boot entries (`efibootmgr`), GRUB/systemd-boot configs, or rebuild `initramfs`
- Recover data if **both** all passphrases **and** the recovery key are lost

After restoring a full OS tree on bare metal, verify `/etc/fstab` UUIDs, regenerate `initramfs`, and reinstall your bootloader from the Live USB chroot.

## Step 1: Obtain `kista` and Verify Checksum

Download or copy the static `kista` binary and its `SHA256SUMS` file onto the Live USB, then verify before running:
```bash
sha256sum -c SHA256SUMS
chmod +x ./kista
```

## Step 2: Mount Target Disk & Prepare Passphrase

```bash
# Example target filesystem already partitioned and formatted as ext4
sudo mount /dev/nvme0n1p2 /mnt/restore

# Store passphrase safely with 0600 permissions (avoid shell history)
install -m 0600 /dev/null /tmp/kista.pass
read -rsp "Repository passphrase: " PASS && printf '%s\n' "$PASS" > /tmp/kista.pass && unset PASS
```

## Step 3: Verify Repository & List Snapshots

```bash
./kista doctor --repo /mnt/backup/kista-repo --password-file /tmp/kista.pass
./kista verify --repo /mnt/backup/kista-repo --password-file /tmp/kista.pass --sample 100
./kista snapshots --repo /mnt/backup/kista-repo --password-file /tmp/kista.pass --json
```

If `verify` exits non-zero, **stop** and inspect reported corrupt packfiles/chunks before overwriting production disks.

## Step 4: Restore Snapshot

```bash
./kista restore \
  --repo /mnt/backup/kista-repo \
  --password-file /tmp/kista.pass \
  --snapshot <SNAPSHOT_ID> \
  --target /mnt/restore
```

For unprivileged or non-POSIX destination filesystems where `chown`/`xattr` returns `EPERM`, explicitly opt in with `--allow-lossy-metadata`.

## Step 5: Clean Up Temporary Secret

```bash
shred -u /tmp/kista.pass 2>/dev/null || rm -f /tmp/kista.pass
```
