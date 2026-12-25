//! Worker threads: all repository I/O happens here, never on the UI thread.

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kista_backend::StorageBackend;
use kista_meta::EntryKind;
use kista_repo::remote_lock::remove_stale_remote_locks;
use kista_repo::{scan_tree, BackupOptions, Observer, Phase, RepoError, Update};

use crate::commands::{check_restore_target, check_source, entry_path, regular_files};
use crate::output::{Fail, EXIT_FATAL};
use crate::repo::{self, Credential, KistaConfig};
use crate::ui::app::{
    Action, BackupResult, DoctorInfo, ErrorInfo, Event, FileRow, Overview, Progress, PrunePlan,
    RestoreResult, SnapshotRow, VerifyResult,
};
use crate::ui::symbols::clean;

/// Same default as `kista prune --grace-hours`.
const GRACE_HOURS: u64 = 48;

pub(crate) struct WorkerCtx {
    pub spec: String,
    pub cfg: Option<KistaConfig>,
    pub credential: Credential,
    pub cancel: Arc<AtomicBool>,
    pub tx: Sender<Event>,
}

impl WorkerCtx {
    fn send(&self, event: Event) {
        // The receiver is gone only when the interface is closing.
        let _ = self.tx.send(event);
    }
}

enum Stop {
    Cancelled,
    Failed(Fail),
}

impl From<RepoError> for Stop {
    fn from(e: RepoError) -> Self {
        match e {
            RepoError::Cancelled => Stop::Cancelled,
            other => Stop::Failed(other.into()),
        }
    }
}

impl From<Fail> for Stop {
    fn from(f: Fail) -> Self {
        Stop::Failed(f)
    }
}

/// Forwards engine progress to the UI, at most ten times a second.
struct Forward<'a> {
    ctx: &'a WorkerCtx,
    /// The remote lease was lost.
    lost: Arc<AtomicBool>,
    last: Cell<Option<(Instant, Phase)>>,
}

impl<'a> Forward<'a> {
    fn new(ctx: &'a WorkerCtx, lost: Arc<AtomicBool>) -> Self {
        Self {
            ctx,
            lost,
            last: Cell::new(None),
        }
    }
}

impl Observer for Forward<'_> {
    fn progress(&self, u: Update<'_>) {
        let previous = self.last.get();
        let same_phase = previous.is_some_and(|(_, p)| p == u.phase);
        if same_phase && previous.is_some_and(|(at, _)| at.elapsed() < Duration::from_millis(100)) {
            return;
        }
        if !same_phase {
            let index = match u.phase {
                Phase::Pack | Phase::Chunks => 1,
                Phase::Commit => 2,
                Phase::Restore | Phase::Packs => 0,
            };
            self.ctx.send(Event::Phase(index));
        }
        self.last.set(Some((Instant::now(), u.phase)));
        let current = u
            .current
            .map(|p| clean(&p.display().to_string()))
            .unwrap_or_default();
        self.ctx.send(Event::Progress(
            Progress {
                done: u.done,
                total: u.total,
                files: u.files,
                new_bytes: u.new_bytes,
                reused_chunks: u.reused_chunks,
            },
            current,
        ));
    }

    fn is_cancelled(&self) -> bool {
        self.ctx.cancel.load(Ordering::SeqCst) || self.lost.load(Ordering::SeqCst)
    }
}

pub(crate) fn spawn(ctx: Arc<WorkerCtx>, action: Action) -> JoinHandle<()> {
    thread::spawn(move || {
        let failure = |fail: Fail| {
            let holder = ctx
                .local_path()
                .filter(|_| fail.code == crate::output::EXIT_LOCK_BUSY)
                .and_then(|p| repo::lock_holder(&p));
            ctx.send(Event::Failed(ErrorInfo {
                action: action.clone(),
                message: clean(&fail.message),
                hint: fail.hint.clone(),
                code: fail.code,
                holder: fail.holder.as_deref().cloned().or(holder),
            }));
        };
        match catch_unwind(AssertUnwindSafe(|| run(&ctx, &action))) {
            Ok(Ok(())) => {}
            Ok(Err(Stop::Cancelled)) => ctx.send(Event::Cancelled),
            Ok(Err(Stop::Failed(fail))) => failure(fail),
            Err(_) => failure(Fail::new(
                EXIT_FATAL,
                "internal error in the background task",
            )),
        }
    })
}

/// Report who holds the lock: every two seconds on disk, every thirty on a remote, where
/// each look costs requests.
pub(crate) fn watch_lock(spec: String, cfg: Option<KistaConfig>, tx: Sender<Event>) {
    thread::spawn(move || match repo::parse_repo_uri(&spec) {
        Ok(repo::ParsedRepoUri::Local(path)) => {
            while tx.send(Event::Lock(Some(repo::lock_holder(&path)))).is_ok() {
                thread::sleep(Duration::from_secs(2));
            }
        }
        _ => {
            let Ok((backend, _)) = repo::open_backend(&spec, cfg.as_ref(), false) else {
                return;
            };
            loop {
                // Unknown, not "free", when the server cannot be asked.
                let state = repo::remote_lock_holder(&backend).ok();
                if tx.send(Event::Lock(state)).is_err() {
                    break;
                }
                thread::sleep(Duration::from_secs(30));
            }
        }
    });
}

impl WorkerCtx {
    /// A stop because the lease was lost is a failure to report, not the user's cancel.
    fn stopped(&self, e: RepoError, lock: &repo::LockGuard) -> Stop {
        if matches!(e, RepoError::Cancelled)
            && lock.lost().load(Ordering::SeqCst)
            && !self.cancel.load(Ordering::SeqCst)
        {
            return Stop::Failed(e.into());
        }
        e.into()
    }

    fn local_path(&self) -> Option<PathBuf> {
        match repo::parse_repo_uri(&self.spec) {
            Ok(repo::ParsedRepoUri::Local(p)) => Some(p),
            _ => None,
        }
    }
}

fn run(ctx: &WorkerCtx, action: &Action) -> Result<(), Stop> {
    let first = matches!(action, Action::Load);
    let (backend, local) = repo::open_existing(&ctx.spec, ctx.cfg.as_ref())?;
    let local = local.as_deref();

    // These two need no passphrase.
    match action {
        Action::Doctor => {
            let count =
                |prefix: &str| -> Result<usize, RepoError> { Ok(backend.list(prefix)?.len()) };
            let private = local.and_then(|p| {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(p)
                    .ok()
                    .map(|m| m.permissions().mode() & 0o077 == 0)
            });
            ctx.send(Event::Doctor(DoctorInfo {
                packs: count("packs/")?,
                indexes: count("index/")?,
                snapshots: count("snapshots/")?,
                private,
            }));
            return Ok(());
        }
        Action::Unlock => {
            match local {
                Some(path) => {
                    repo::remove_stale_lock(path)?;
                }
                None => {
                    let (_, active) = remove_stale_remote_locks(&backend)?;
                    if let Some(held) = active.first() {
                        return Err(repo::locked_by(Some(repo::remote_holder(held))).into());
                    }
                }
            }
            ctx.send(Event::UnlockDone);
            return Ok(());
        }
        _ => {}
    }

    if first {
        ctx.send(Event::Step(1));
    }
    let exclusive = matches!(action, Action::Apply(_));
    let command = match action {
        Action::Load | Action::Files(_) => "kista snapshots",
        Action::Backup(_) => "kista backup",
        Action::Verify => "kista verify",
        Action::Restore { .. } => "kista restore",
        Action::Plan => "kista prune (preview)",
        Action::Apply(_) => "kista prune",
        Action::Doctor | Action::Unlock => "kista",
    };
    let lock = repo::lock_repo(
        &ctx.spec,
        ctx.cfg.as_ref(),
        &backend,
        local,
        exclusive,
        command,
    )?;
    let repository = ctx.credential.open(&backend)?;
    let started = Instant::now();

    match action {
        Action::Load => {
            ctx.send(Event::Step(2));
            let rows = repository
                .list_snapshots()?
                .into_iter()
                .map(|(id, m)| SnapshotRow {
                    id,
                    created_at_ns: m.created_at_ns,
                    files: regular_files(&m),
                    chunks: m.files.iter().map(|f| f.chunks.len() as u64).sum(),
                    logical_bytes: m.logical_bytes,
                    warnings: m.warnings_count,
                    stats: m.stats,
                    host: clean(&m.host),
                    source_root: clean(&m.source_root),
                })
                .collect();
            ctx.send(Event::Step(3));
            // One request per pack: cheap on disk, slow on a remote.
            let stored_bytes = match local {
                Some(_) => {
                    let mut sum = 0u64;
                    for key in backend.list("packs/").map_err(RepoError::from)? {
                        sum += backend.len(&key).map_err(RepoError::from)?;
                    }
                    Some(sum)
                }
                None => None,
            };
            ctx.send(Event::Loaded(Overview { rows, stored_bytes }));
        }
        Action::Files(id) => {
            let (_, manifest) = repository.load_snapshot(id)?;
            let files = manifest
                .files
                .iter()
                .map(|f| {
                    let kind = EntryKind::from_u8(f.kind);
                    let mut path = clean(&String::from_utf8_lossy(&entry_path(f)));
                    if kind == EntryKind::Directory {
                        path.push('/');
                    }
                    FileRow {
                        path,
                        size: (kind == EntryKind::Regular).then_some(f.size),
                    }
                })
                .collect();
            ctx.send(Event::Files(id.clone(), files));
        }
        Action::Backup(source) => {
            check_source(source)?;
            ctx.send(Event::Phase(0));
            let opts = repo::build_backup_options(
                ctx.cfg.as_ref(),
                true,
                &[],
                &[],
                &[],
                false,
                false,
            )
            .unwrap_or_else(|_| BackupOptions::default());
            let scan = scan_tree(source, &opts)?;
            ctx.send(Event::Scanned {
                files: scan.files,
                bytes: scan.bytes,
            });
            let sum = repository
                .backup_dir_observed(source, &opts, &Forward::new(ctx, lock.lost()))
                .map_err(|e| ctx.stopped(e, &lock))?;
            ctx.send(Event::BackupDone(BackupResult {
                snapshot_id: sum.snapshot_id,
                files: sum.regular_files,
                logical_bytes: sum.logical_bytes,
                added_bytes: sum.written_pack_bytes,
                warnings: sum.warnings_count,
                elapsed: started.elapsed(),
            }));
        }
        Action::Verify => {
            let rep = repository
                .verify_observed(100, &Forward::new(ctx, lock.lost()))
                .map_err(|e| ctx.stopped(e, &lock))?;
            ctx.send(Event::VerifyDone(VerifyResult {
                ok: rep.ok,
                chunks_checked: rep.chunks_checked,
                chunks_total: rep.chunks_total,
                packs_checked: rep.packs_checked,
                snapshots_checked: rep.snapshots_checked,
                errors: rep.errors.iter().map(|e| clean(e)).collect(),
                elapsed: started.elapsed(),
            }));
        }
        Action::Restore { id, target } => {
            let path = repo::expand_tilde(target);
            check_restore_target(&path)?;
            let entries = repository
                .restore_observed(id, &path, true, &Forward::new(ctx, lock.lost()))
                .map_err(|e| ctx.stopped(e, &lock))?;
            ctx.send(Event::RestoreDone(RestoreResult {
                entries,
                target: clean(&path.display().to_string()),
                elapsed: started.elapsed(),
            }));
        }
        Action::Plan => {
            ctx.send(Event::Plan(preview(&repository.prune(GRACE_HOURS, true)?)));
        }
        Action::Apply(shown) => {
            // We hold the exclusive lock, so what is computed now is what gets deleted.
            ctx.send(Event::Phase(0));
            let now = preview(&repository.prune(shown.grace_hours, true)?);
            if now != *shown {
                ctx.send(Event::PlanChanged(now));
                return Ok(());
            }
            if ctx.cancel.load(Ordering::SeqCst) {
                return Err(Stop::Cancelled);
            }
            if lock.lost().load(Ordering::SeqCst) {
                return Err(ctx.stopped(RepoError::Cancelled, &lock));
            }
            ctx.send(Event::Phase(1));
            let rep = repository.prune(shown.grace_hours, false)?;
            // The interface reloads on this event, so the exclusive lock must be free first.
            drop(lock);
            ctx.send(Event::PruneDone {
                packs: rep.packs_deleted,
                bytes: rep.reclaimed_bytes,
            });
        }
        Action::Doctor | Action::Unlock => {}
    }
    Ok(())
}

fn preview(rep: &kista_repo::PruneReport) -> PrunePlan {
    PrunePlan {
        grace_hours: GRACE_HOURS,
        snapshots_kept: rep.snapshots_kept,
        packs_scanned: rep.packs_scanned,
        unreferenced: rep.unreferenced_packs,
        reclaim_bytes: rep.reclaimed_bytes,
    }
}
