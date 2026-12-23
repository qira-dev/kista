#![forbid(unsafe_code)]
//! Read-only FUSE snapshot mount for `kista` (`--features mount`).
//!
//! Pure-Rust cache and inode management live in [`cache`]. The live `fuser::Filesystem`
//! adapter is gated behind `feature = "mount"` so `--no-default-features` and musl static
//! builds never require `libfuse3-dev`.

pub mod cache;

#[cfg(feature = "mount")]
mod fuse_fs;

#[cfg(feature = "mount")]
pub use fuse_fs::{mount_snapshot_readonly, KistaFuseFs, MountError};
