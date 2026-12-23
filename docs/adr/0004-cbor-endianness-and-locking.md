# ADR-0004: Canonical CBOR (`uint_keys`), Little-Endian Integers & Hook Locking

- **Status:** Accepted (Owner Final Ruling, Locked in `M0`)
- **Date:** 2026-12-24

## Context
The 1,000-question `Decision_MCP` audit surfaced three final policy trade-offs requiring explicit, unambiguous locks before implementation:
1. Fixed-width integer endianness (`l1_q035` little-endian vs `l6_c088` big-endian).
2. Canonical CBOR map key style (`l6_c081` `text_keys` `0.5199` vs `uint_keys`).
3. Releasing local `flock` before slow post-backup user hooks (`l10_re08` `UNCERTAIN`, `p=0.5942`).

## Decision
1. **Endianness:** Use **`little-endian` (`LE`)** everywhere for fixed-width binary headers and footers (matches Linux `x86_64`/`ARM64` native byte order and `BLAKE3`).
2. **CBOR Map Keys:** Use **RFC 8949 Section 4.2.1 Core Deterministic Encoding** with compact unsigned integer keys (**`uint_keys`**) documented by schema version in `REPOSITORY_FORMAT.md`. Metadata is encrypted and CLI-consumed, so compact/fast keys beat human-readable text keys.
3. **Lock Hierarchy & Post-Backup Hooks:** Use **shared locks** for `backup`/`restore` and **exclusive locks** for `prune`/`repack`/`unlock`. Keep local `flock` **held across post-backup hooks by default** (`release_lock_before_hook = false`); users with slow independent hooks may explicitly opt in to `true`.

## Consequences
- **Positive:** Zero byte-swap overhead, minimal index/tree footprint, deterministic serialization, and safe-by-default protection against `prune` racing a hook that inspects the repository.
- **Trade-off:** Developers inspecting decrypted CBOR must consult the `uint_keys` schema table; slow hooks will delay `prune` unless `release_lock_before_hook = true` is explicitly configured.
