# ADR-0002: FastCDC + BLAKE3 + Zstd + XChaCha20-Poly1305 Pipeline

- **Status:** Accepted (Locked in `M0`)
- **Date:** 2026-12-24

## Context
The repository must handle shifted bytes inside large mutable files, deduplicate across snapshots, minimize USB/cloud I/O, protect data on untrusted backends, and detect silent corruption.

## Decision
Use a single unified pipeline:
`FastCDC` (`512 KiB` min / `2 MiB` avg / `8 MiB` max) → `BLAKE3-256` (content ID & integrity) → `Zstd` (compress-if-smaller, default level `3`, bounded decompression) → `XChaCha20-Poly1305` (24B CSPRNG nonce + fixed 68B AAD binding `repo_id`, version, flags, `blob_kind`, reserved byte, and `object_id`) with `Argon2id` (`256 MiB` default, freed immediately after key unwrap) + `BLAKE3 derive_key` domain-separated subkeys → immutable `16–64 MiB` packfiles (default `32 MiB`, fixed `20B` LE EOF footer `KEND`).

## Consequences
- **Positive:** High dedup ratio, single fast cryptographic hash, zero nonce-reuse risk across retries/crashes, repack without re-encryption (`object_id = plaintext chunk BLAKE3`), avoids inode/PUT storms on USB `ext4` and S3.
- **Trade-off:** Lost passphrase + lost recovery key means permanent unrecoverable data loss; index RAM scales with chunk count (tuned via `2 MiB` average chunk size).
