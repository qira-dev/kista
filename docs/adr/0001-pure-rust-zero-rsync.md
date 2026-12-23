# ADR-0001: Pure-Rust Single Binary, Zero `rsync` Dependency

- **Status:** Accepted (Locked in `M0`)
- **Date:** 2026-12-24

## Context
Legacy shell wrappers around `rsync -aAXHv -x --delete` are reliable for simple local mirrors, but lack content-defined deduplication, built-in end-to-end encryption, packfile storage for object stores, and silent bit-rot detection.

## Decision
Build `kista` as a 100% pure-Rust single-binary CLI with zero runtime dependency on `rsync`, shell-out wrappers (`sh -c`), or external C sync tools. Isolate Linux-specific syscall bindings cleanly in `kista-meta` via `rustix`.

## Consequences
- **Positive:** Full control over crash consistency, encryption before egress, unified `StorageBackend` trait, clean open-source distribution, reproducible `--locked` builds.
- **Trade-off:** We must explicitly implement and test Linux POSIX fidelity (`xattr`, POSIX ACL, hardlinks, sparse files, special nodes, non-UTF-8 paths, TOCTOU-safe `openat`) that `rsync` already handles.
