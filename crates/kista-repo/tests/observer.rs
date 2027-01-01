//! Behaviour added for the CLI/TUI: progress, cancellation, forget, sampling and scanning.

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

use kista_backend::MemoryBackend;
use kista_crypto::KdfParams;
use kista_repo::{
    scan_tree, BackupOptions, Observer, Phase, RepoError, Repository, Silent, Update,
};

fn fast_kdf() -> KdfParams {
    KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kista-observer-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("temp dir");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Recorder {
    cancel: bool,
    last_estimate: Cell<(u64, u64)>,
    last_pack: Cell<u64>,
    last_restore: Cell<(u64, u64)>,
}

impl Observer for Recorder {
    fn progress(&self, u: Update<'_>) {
        match u.phase {
            Phase::Estimate => self.last_estimate.set((u.done, u.total.unwrap_or(0))),
            Phase::Pack => self.last_pack.set(u.done),
            Phase::Restore => self.last_restore.set((u.done, u.total.unwrap_or(0))),
            _ => {}
        }
    }
    fn is_cancelled(&self) -> bool {
        self.cancel
    }
}

#[test]
fn scan_matches_backup_and_progress_reaches_total() {
    let src = TempDir::new("scan-src");
    fs::create_dir(src.0.join("sub")).unwrap();
    fs::create_dir(src.0.join("skip")).unwrap();
    fs::write(src.0.join("a"), vec![7u8; 5000]).unwrap();
    fs::write(src.0.join("sub/b"), b"hello").unwrap();
    fs::write(src.0.join("skip/c"), b"ignored").unwrap();
    let opts = BackupOptions {
        one_file_system: true,
        excludes: vec!["skip".to_string()],
        ..BackupOptions::default()
    };

    let scan = scan_tree(&src.0, &opts).unwrap();
    assert_eq!((scan.files, scan.bytes), (2, 5005));

    let backend = MemoryBackend::new();
    Repository::init(&backend, b"pw", fast_kdf()).unwrap();
    let repo = Repository::open_with_passphrase(&backend, b"pw").unwrap();
    let obs = Recorder::default();
    let sum = repo.backup_dir_observed(&src.0, &opts, &obs).unwrap();
    assert_eq!(sum.regular_files, 2);
    assert_eq!(obs.last_pack.get(), scan.bytes);

    let out = TempDir::new("scan-out");
    repo.restore_observed(&sum.snapshot_id, &out.0, true, &obs)
        .unwrap();
    assert_eq!(obs.last_restore.get(), (5005, 5005));
}

#[test]
fn cancelled_backup_saves_no_snapshot() {
    let src = TempDir::new("cancel-src");
    fs::write(src.0.join("a"), b"data").unwrap();
    let backend = MemoryBackend::new();
    Repository::init(&backend, b"pw", fast_kdf()).unwrap();
    let repo = Repository::open_with_passphrase(&backend, b"pw").unwrap();
    let obs = Recorder {
        cancel: true,
        ..Recorder::default()
    };
    let res = repo.backup_dir_observed(&src.0, &BackupOptions::default(), &obs);
    assert!(matches!(res, Err(RepoError::Cancelled)));
    assert!(repo.list_snapshots().unwrap().is_empty());
}

#[test]
fn symlinked_source_is_not_saved_empty() {
    let base = TempDir::new("link");
    fs::create_dir(base.0.join("real")).unwrap();
    fs::write(base.0.join("real/a"), b"data").unwrap();
    std::os::unix::fs::symlink(base.0.join("real"), base.0.join("link")).unwrap();
    let scan = scan_tree(&base.0.join("link"), &BackupOptions::default()).unwrap();
    assert_eq!(scan.files, 1);
}

#[test]
fn forget_keeps_at_least_one_snapshot() {
    let src = TempDir::new("forget-src");
    let backend = MemoryBackend::new();
    Repository::init(&backend, b"pw", fast_kdf()).unwrap();
    let repo = Repository::open_with_passphrase(&backend, b"pw").unwrap();
    fs::write(src.0.join("a"), b"one").unwrap();
    let first = repo.backup_dir(&src.0).unwrap().snapshot_id;
    fs::write(src.0.join("a"), b"two").unwrap();
    let second = repo.backup_dir(&src.0).unwrap().snapshot_id;

    let both = [first.clone(), second.clone()];
    assert!(matches!(
        repo.forget_snapshots(&both),
        Err(RepoError::UnsafeReclaim(_))
    ));
    assert!(matches!(
        repo.forget_snapshots(&["nope".to_string()]),
        Err(RepoError::SnapshotNotFound(_))
    ));
    assert_eq!(repo.forget_snapshots(&[first]).unwrap(), 1);
    let left = repo.list_snapshots().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].0, second);
}

#[test]
fn sample_percentage_is_what_it_says() {
    let src = TempDir::new("sample-src");
    for i in 0..10u8 {
        fs::write(src.0.join(format!("f{i}")), [i; 100]).unwrap();
    }
    let backend = MemoryBackend::new();
    Repository::init(&backend, b"pw", fast_kdf()).unwrap();
    let repo = Repository::open_with_passphrase(&backend, b"pw").unwrap();
    repo.backup_dir(&src.0).unwrap();
    for (pct, expected) in [(100u8, 10usize), (60, 6), (40, 4), (1, 1)] {
        let rep = repo.verify_observed(pct, &Silent).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.chunks_total, 10);
        assert_eq!(rep.chunks_checked, expected, "sample {pct}%");
    }
}

/// `--source .` run in two folders must not let `--keep-last` delete the first folder's backup.
#[test]
fn relative_source_roots_are_never_grouped_together() {
    use kista_repo::SnapshotManifest;
    let snapshot = |root: &str, at: i64| SnapshotManifest {
        version: 1,
        created_at_ns: at,
        host: "h".to_string(),
        source_root: root.to_string(),
        files_total: 0,
        logical_bytes: 0,
        warnings_count: 0,
        stats: None,
        files: Vec::new(),
    };
    let groups = kista_repo::remote_lock::group_snapshots_by_host_path(vec![
        ("a".into(), snapshot(".", 1)),
        ("b".into(), snapshot(".", 2)),
        ("c".into(), snapshot("/srv/data", 3)),
        ("d".into(), snapshot("/srv/data", 4)),
    ]);
    assert_eq!(groups.len(), 3);
}

#[test]
fn estimate_new_bytes_observed_reports_progress_and_honours_cancel() {
    let src = TempDir::new("est-src");
    fs::write(src.0.join("a.bin"), vec![1u8; 4096]).unwrap();
    fs::write(src.0.join("b.bin"), vec![2u8; 4096]).unwrap();
    let backend = MemoryBackend::new();
    Repository::init(&backend, b"pw", fast_kdf()).unwrap();
    let repo = Repository::open_with_passphrase(&backend, b"pw").unwrap();
    repo.backup_dir(&src.0).unwrap();

    // Add a new file so incremental estimate has both reused and new chunks.
    fs::write(src.0.join("c.bin"), vec![3u8; 4096]).unwrap();
    let opts = BackupOptions::default();
    let scan = scan_tree(&src.0, &opts).unwrap();

    let rec = Recorder::default();
    let est = repo
        .estimate_new_bytes_observed(&src.0, &opts, &scan, &rec)
        .unwrap();
    assert_eq!(est, 4096);
    assert_eq!(rec.last_estimate.get(), (scan.bytes, scan.bytes));

    // Cancelled observer stops immediately with RepoError::Cancelled.
    let rec_cancel = Recorder {
        cancel: true,
        ..Default::default()
    };
    let err = repo
        .estimate_new_bytes_observed(&src.0, &opts, &scan, &rec_cancel)
        .unwrap_err();
    assert!(matches!(err, RepoError::Cancelled));
}
