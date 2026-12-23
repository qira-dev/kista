# ADR-0003: Iron Core vs. Optional Feature Flags vs. True Bloat

- **Status:** Accepted (Locked in `M0`)
- **Date:** 2026-12-24

## Context
During early design review, valuable but complex features (read-only FUSE snapshot mount, append-only remote server handler, WebDAV backend) risked being prematurely discarded as "bloat."

## Decision
Strictly separate capabilities into three tiers:
1. **Iron Core (always compiled):** Chunking, encryption, packfiles, Linux metadata, `local`/`s3`/`sftp` backends, `verify`, safe `prune`, `repack`, CLI + `--json`.
2. **Independent Optional Cargo Feature Flags:** `mount` (read-only FUSE via `fuser`), `serve-append` (append-only remote anti-ransomware HTTP server), `backend-webdav` (standard WebDAV adapter). Each flag is independently combinable with zero cross-feature dependency leaks.
3. **True Bloat (excluded):** GUI/dashboard, resident background daemon, external `rsync`/C sync dependency, consumer OAuth SDKs, telemetry.

## Consequences
- **Positive:** Core binary stays lean and auditable while preserving every genuinely powerful capability without shortcuts.
- **Trade-off:** CI must independently test `--no-default-features`, each solo flag (`mount`, `serve-append`, `backend-webdav`), and `--all-features`.
