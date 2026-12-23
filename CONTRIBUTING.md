# Contributing to kista

Thank you for your interest in contributing to **kista**.

## Before Opening a PR

1. Read `architecture/BLUEPRINT.md`, `architecture/REPOSITORY_FORMAT.md`, and `docs/adr/` first.
2. Keep the core architecture clean:
   - Zero `rsync`, zero `sh -c` wrappers on user paths, zero telemetry.
   - Zero `unsafe` outside `kista-meta` (use `rustix` for Linux syscalls).
   - No `unwrap()` / `expect()` in production library crates.
   - Keep optional features (`mount`, `serve-append`, `backend-webdav`) independent with zero cross-feature dependency leaks.
3. Never commit personal paths, local configs (`kista.toml`), secrets, or local audit outputs (`AUDIT/`).

## Quality Gates

Once the Cargo workspace is initialized (`M1+`), every PR must pass:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-default-features
cargo test --workspace --all-features
cargo deny check
```

## Licensing

Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in `kista` is dual-licensed under **MIT OR Apache-2.0**, without any additional terms or conditions.
