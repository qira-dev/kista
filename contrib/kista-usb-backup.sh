#!/usr/bin/env bash
# Generic example script for manual/plug-in removable-drive backups with kista.
# Copy to ~/.local/bin/kista-usb-backup, chmod +x, and configure via environment variables.
#
# Safety guarantees:
#   - Matches disk by explicit UUID (never guesses /dev/sdX)
#   - Single-instance flock
#   - Runs preflight `kista plan` (with free-space check) before writing anything
#   - Requires explicit y/N user confirmation before backing up
#   - NEVER runs automatic forget, prune, or delete

set -euo pipefail

: "${KISTA_DISK_UUID:?Set KISTA_DISK_UUID to your backup drive UUID (check with lsblk -f)}"
: "${KISTA_BACKUP_SOURCE:=$HOME}"
: "${KISTA_REPO_SUBDIR:=kista-repo}"
: "${KISTA_VERIFY_SAMPLE:=10}"
: "${KISTA_LOCK_FILE:=${XDG_RUNTIME_DIR:-/tmp}/kista-usb-backup.lock}"

exec 9>"$KISTA_LOCK_FILE"
if ! flock -n 9; then
    echo "Another kista-usb-backup instance is already running." >&2
    exit 4
fi

DEV="/dev/disk/by-uuid/${KISTA_DISK_UUID}"
if [[ ! -e "$DEV" ]]; then
    echo "Backup drive (UUID=${KISTA_DISK_UUID}) is not connected." >&2
    exit 1
fi

MOUNT_POINT="$(findmnt -rn -S "UUID=${KISTA_DISK_UUID}" -o TARGET | head -n1 || true)"
if [[ -z "$MOUNT_POINT" ]]; then
    echo "Mounting ${DEV}..."
    udisksctl mount -b "$DEV" --no-user-interaction
    MOUNT_POINT="$(findmnt -rn -S "UUID=${KISTA_DISK_UUID}" -o TARGET | head -n1 || true)"
fi

if [[ -z "$MOUNT_POINT" ]]; then
    echo "Could not determine mount point for UUID=${KISTA_DISK_UUID}." >&2
    exit 1
fi

REPO="${MOUNT_POINT}/${KISTA_REPO_SUBDIR}"
if [[ ! -f "${REPO}/config" ]]; then
    echo "No kista repository found at ${REPO}." >&2
    echo "Initialize it once with: kista init --repo \"${REPO}\"" >&2
    exit 1
fi

echo "=== Preflight plan for ${KISTA_BACKUP_SOURCE} -> ${REPO} ==="
kista plan --repo "$REPO" --source "$KISTA_BACKUP_SOURCE" --exclude-caches

echo
read -r -p "Proceed with encrypted backup and ${KISTA_VERIFY_SAMPLE}% verify? [y/N] " REPLY
if [[ ! "$REPLY" =~ ^[Yy]$ ]]; then
    echo "Cancelled. Nothing was written."
    exit 0
fi

kista backup \
    --repo "$REPO" \
    --source "$KISTA_BACKUP_SOURCE" \
    --exclude-caches \
    --verify-sample "$KISTA_VERIFY_SAMPLE"

echo "Done. Safe to unmount when finished: udisksctl unmount -b ${DEV}"
