# Contrib Templates

`kista` itself is a **zero-daemon** CLI/TUI binary. The files in this directory are optional,
generic templates for Linux desktop users who want removable-drive backup workflows without
bloating the core engine.

## Files

- `kista-usb-backup.sh` — UUID-matched, `flock`-guarded wrapper that runs a preflight `kista plan`
  (with free-space check), asks for explicit `y/N` confirmation, runs `kista backup --exclude-caches
  --verify-sample 10`, and **never** performs automatic `forget`, `prune`, or deletion.
- `kista-usb-watch.service` — Example `systemd --user` oneshot unit template.

## Setup

1. Find your backup drive's UUID:
   ```bash
   lsblk -f
   ```
2. Copy the script and make it executable:
   ```bash
   install -m 0755 contrib/kista-usb-backup.sh ~/.local/bin/kista-usb-backup.sh
   ```
3. Run it with your UUID (or put it in `~/.config/systemd/user/kista-usb-backup.service`):
   ```bash
   KISTA_DISK_UUID="<your-uuid>" ~/.local/bin/kista-usb-backup.sh
   ```
