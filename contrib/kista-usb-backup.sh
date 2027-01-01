#!/usr/bin/env bash
# Generic example script for manual/plug-in removable-drive backups with kista.
# Copy to ~/.local/bin/kista-usb-backup, chmod +x, and configure via environment variables.
#
# Safety guarantees:
#   - Matches disk by explicit UUID (never guesses /dev/sdX)
#   - Single-instance flock (private XDG_RUNTIME_DIR)
#   - Runs preflight `kista plan` (with free-space check) before writing anything
#   - Requires explicit y/N user confirmation before backing up
#   - Optional KISTA_USE_SUDO=1 runs backup + chown inside ONE sudo session with EXIT trap
#   - NEVER runs automatic forget, prune, or delete

set -euo pipefail

: "${KISTA_DISK_UUID:?Set KISTA_DISK_UUID to your backup drive UUID (check with lsblk -f)}"
: "${KISTA_BACKUP_SOURCE:=$HOME}"
: "${KISTA_REPO_SUBDIR:=kista-repo}"
: "${KISTA_VERIFY_SAMPLE:=10}"
: "${KISTA_USE_SUDO:=0}"
: "${KISTA_LOCK_FILE:=${XDG_RUNTIME_DIR:-/tmp}/kista-usb-backup.lock}"

for dep in flock findmnt udisksctl kista; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        echo "Missing required command: ${dep}" >&2
        exit 1
    fi
done

if [[ ! -t 0 ]]; then
    echo "kista-usb-backup.sh requires an interactive terminal (TTY) for confirmation and passphrase entry." >&2
    exit 2
fi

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

if [[ -z "$MOUNT_POINT" || ! -d "$MOUNT_POINT" ]]; then
    echo "Could not determine mount point for UUID=${KISTA_DISK_UUID}." >&2
    exit 1
fi

REPO="${MOUNT_POINT}/${KISTA_REPO_SUBDIR}"
if [[ ! -f "${REPO}/config" ]]; then
    echo "No kista repository found at ${REPO}." >&2
    echo "Initialize it once with: kista init --repo \"${REPO}\"" >&2
    exit 1
fi

USER_GRP="$(id -un):$(id -gn)"

echo "=== Preflight plan for ${KISTA_BACKUP_SOURCE} -> ${REPO} ==="
if [[ "$KISTA_USE_SUDO" == "1" ]]; then
    sudo kista plan --repo "$REPO" --source "$KISTA_BACKUP_SOURCE" --exclude-caches
else
    kista plan --repo "$REPO" --source "$KISTA_BACKUP_SOURCE" --exclude-caches
fi

echo
read -r -p "Proceed with encrypted backup and ${KISTA_VERIFY_SAMPLE}% verify? [y/N] " REPLY || exit 0
if [[ ! "$REPLY" =~ ^[Yy]$ ]]; then
    echo "Cancelled. Nothing was written."
    exit 0
fi

if [[ "$KISTA_USE_SUDO" == "1" ]]; then
    # Run backup + ownership repair + sync inside one sudo session so sudo never times out mid-run.
    sudo bash -c '
        set -u
        repo="$1"; user_grp="$2"; shift 2
        fix_owner() { chown -R "$user_grp" "$repo" 2>/dev/null || true; sync; }
        trap fix_owner EXIT
        "$@"
        rc=$?
        trap - EXIT
        chown -R "$user_grp" "$repo" || exit 99
        sync
        exit "$rc"
    ' _ "$REPO" "$USER_GRP" \
        kista backup \
            --repo "$REPO" \
            --source "$KISTA_BACKUP_SOURCE" \
            --exclude-caches \
            --verify-sample "$KISTA_VERIFY_SAMPLE"
else
    kista backup \
        --repo "$REPO" \
        --source "$KISTA_BACKUP_SOURCE" \
        --exclude-caches \
        --verify-sample "$KISTA_VERIFY_SAMPLE"
    sync
fi

echo "Done. Safe to unmount when finished: udisksctl unmount -b ${DEV}"
