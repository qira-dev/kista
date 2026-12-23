# kista

**kista** is a pure-Rust, zero-`rsync`, content-addressed, end-to-end encrypted backup CLI built for full Linux fidelity, crash-safe incremental snapshots, and pluggable storage backends.

Personal-first, designed from day one for clean open-source release under dual **MIT OR Apache-2.0** licensing.

## Project Structure

Each concern lives in its own dedicated directory — nothing is dumped into a single catch-all folder:

- `architecture/`
  - `BLUEPRINT.md` — Locked system architecture, data pipeline, storage contract, exit codes, security model, and honest ceilings.
  - `REPOSITORY_FORMAT.md` — On-disk and remote repository layout, RFC 8949 canonical CBOR (`uint_keys`, little-endian), packfile 20B footer, encryption envelope, AAD math, and atomic commit rules.
- `roadmap/`
  - `ROADMAP.md` — Milestone-by-milestone delivery path (`M0`–`M6`) with measurable exit gates.
- `planning/`
  - `PLANNING.md` — Engineering execution plan, 1,000-question audit summary, risk register, fuzz/test matrix, and CI gates.
  - `PHASE_CHECKLIST.md` — Concrete task checklist per phase.
- `docs/adr/` — Architecture Decision Records capturing the rationale behind every major lock:
  - `0001-pure-rust-zero-rsync.md`
  - `0002-fastcdc-blake3-zstd-xchacha.md`
  - `0003-core-vs-optional-features.md`
  - `0004-cbor-endianness-and-locking.md`

## Status

- **Phase:** Specification locked (`M0` complete except GitHub/`crates.io` name check). Verified by a 1,000-question, 10-layer `Decision_MCP` audit (local `AUDIT/`, gitignored). Ready for `M1` implementation when initiated.
- **Language:** Rust (single-binary CLI, `--json` scriptable output, independent optional Cargo feature modules).
- **License:** Dual `MIT OR Apache-2.0`.
- **Non-goals (true bloat):** No GUI/dashboard, no resident background daemon, no external `rsync`/C-binary dependency, no telemetry.
