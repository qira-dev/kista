# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for suspected security vulnerabilities (especially cryptography, authentication, path traversal, TOCTOU, privilege handling, or `serve-append` authorization).

Report privately via **GitHub Security Advisories** (Repository → Security → Report a vulnerability).

Include:
- Affected version/commit and Linux distribution/kernel version
- Minimal reproduction steps (no real secrets or private backups)
- Expected vs. actual behavior and impact estimate

## Scope & Honest Security Limits

`kista` is designed around zero-knowledge encrypted storage (`Argon2id` + `BLAKE3 derive_key` + `XChaCha20-Poly1305`), strict TOCTOU-safe Linux traversal (`openat` + `O_NOFOLLOW` + `O_CLOEXEC`), and optional append-only ransomware defense (`serve-append` / S3 Object Lock).

What `kista` does **not** protect against:
- Losing **all** passphrases and recovery keys (data is mathematically unrecoverable)
- A live compromised `root` user reading unencrypted source files before backup
- Unencrypted plaintext storage (forbidden by design; no silent fallback)
- Live database corruption on plain `ext4` without LVM/Btrfs snapshots or pre/post hooks
- Bootloader/EFI/initramfs rewriting during bare-metal Live USB recovery

## Supported Versions

Security fixes are released on the latest `1.x` minor line and `main`:

| Version | Supported |
|---|---|
| `1.0.x` (latest) / `main` | Yes |
| `< 1.0` | No |
