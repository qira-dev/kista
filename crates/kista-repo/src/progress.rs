//! Progress reporting and cooperative cancellation for long-running repository operations.
//!
//! The engine has no UI dependencies: callers implement [`Observer`] and decide how (or whether)
//! to show updates. Cancellation is checked between entries and between chunks.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Backup: preflight dedup-aware space estimation. `done` is in logical bytes.
    Estimate,
    /// Backup: reading, chunking and packing files. `done` is in logical bytes.
    Pack,
    /// Backup: writing the final index and the snapshot manifest.
    Commit,
    /// Restore: writing files. `done`/`total` are in logical bytes.
    Restore,
    /// Verify: checking packfile IDs. `done`/`total` are packs.
    Packs,
    /// Verify: decrypting and hashing chunks. `done`/`total` are chunks.
    Chunks,
}

#[derive(Debug, Clone, Copy)]
pub struct Update<'a> {
    pub phase: Phase,
    pub done: u64,
    /// `None` when the engine does not know the total (backup: the caller scans first).
    pub total: Option<u64>,
    /// Regular files processed so far (backup and restore).
    pub files: u64,
    pub current: Option<&'a Path>,
    /// Encrypted bytes of chunks that were not already stored (backup).
    pub new_bytes: u64,
    /// Chunks skipped because they were already stored (backup).
    pub reused_chunks: u64,
}

impl Update<'_> {
    pub fn new(phase: Phase, done: u64, total: Option<u64>) -> Self {
        Self {
            phase,
            done,
            total,
            files: 0,
            current: None,
            new_bytes: 0,
            reused_chunks: 0,
        }
    }
}

pub trait Observer {
    fn progress(&self, _update: Update<'_>) {}
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Observer that reports nothing and never cancels.
pub struct Silent;

impl Observer for Silent {}
