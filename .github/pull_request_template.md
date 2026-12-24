## Summary

Describe the change, root cause, or feature concisely.

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `cargo test --workspace --locked` passes
- [ ] No secrets, tokens, private paths, or `AUDIT/` files included
- [ ] Relevant docs (`README.md`, `CHANGELOG.md`, `completions/`) updated if CLI flags changed
