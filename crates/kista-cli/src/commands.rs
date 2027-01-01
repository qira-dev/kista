//! The plain (non-interactive) commands.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kista_backend::StorageBackend;
use kista_crypto::KdfParams;
use kista_meta::{run_hook_execve, verify_config_safe_for_hook, EntryKind};
use kista_repo::remote_lock::{group_snapshots_by_host_path, remove_stale_remote_locks};
use kista_repo::{
    scan_tree, BackupOptions, BackupSummary, PruneReport, RepoError, Repository, SnapshotFileEntry,
    SnapshotManifest,
};
use zeroize::Zeroizing;

use crate::output::{
    ask, eline, interactive, out, prompt_hidden, Fail, Ui, EXIT_AUTH_FAIL, EXIT_FATAL,
    EXIT_HOOK_FAIL, EXIT_NO_SPACE, EXIT_OK, EXIT_PARTIAL, EXIT_VERIFY_FAIL, SCHEMA_VERSION,
};
use crate::repo::{self, CliBackend, Credential, KistaConfig, LockGuard, ParsedRepoUri};
use crate::ui::symbols::{
    clean, current_utc_year, display_width, format_bytes_iec, format_count, format_utc_ns, pad,
    plural, shell_quote, truncate_middle,
};
use crate::ui::theme::Role;

pub(crate) type CmdResult = Result<u8, Fail>;

pub(crate) struct Ctx {
    pub ui: Ui,
    pub cfg: Option<KistaConfig>,
    pub config_path: Option<PathBuf>,
    pub repo_flag: Option<String>,
    pub password_file: Option<PathBuf>,
    pub recovery_key_file: Option<PathBuf>,
}

struct Target {
    spec: String,
    backend: CliBackend,
    local: Option<PathBuf>,
    credential: Credential,
}

pub(crate) struct BackupArgs {
    pub source: PathBuf,
    pub opts: BackupOptions,
    pub min_free_bytes: Option<u64>,
    pub force: bool,
    pub verify_sample: Option<u8>,
    pub pre_hook: Vec<String>,
    pub post_hook: Vec<String>,
    pub post_hook_from_config: bool,
    pub hook_timeout: Duration,
    pub release_lock_before_hook: bool,
}

/// Whether there already is a repository at `spec`.
pub(crate) fn repository_exists(spec: &str, cfg: Option<&KistaConfig>) -> Result<bool, Fail> {
    let (backend, _) = repo::open_backend(spec, cfg, false).map_err(Fail::fatal)?;
    Ok(backend.exists("config").map_err(RepoError::from)?)
}

/// Create the repository and return its recovery key.
pub(crate) fn create_repository(
    spec: &str,
    cfg: Option<&KistaConfig>,
    passphrase: &[u8],
) -> Result<String, Fail> {
    if passphrase.is_empty() {
        return Err(Fail::new(EXIT_AUTH_FAIL, "The passphrase is empty"));
    }
    let (backend, _) = repo::open_backend(spec, cfg, true).map_err(Fail::fatal)?;
    let (_, recovery_key) = Repository::init(&backend, passphrase, KdfParams::default())?;
    Ok(recovery_key)
}

/// A remote lease that was lost must stop anything that deletes.
fn still_locked(lock: &LockGuard) -> Result<(), Fail> {
    if lock.lost().load(Ordering::SeqCst) {
        return Err(RepoError::Cancelled.into());
    }
    Ok(())
}

/// Regular files in a snapshot (`files_total` also counts directories and links).
pub(crate) fn regular_files(m: &SnapshotManifest) -> u64 {
    m.files
        .iter()
        .filter(|f| EntryKind::from_u8(f.kind) == EntryKind::Regular)
        .count() as u64
}

/// Relative path of a snapshot entry as raw bytes joined with `/`.
pub(crate) fn entry_path(f: &SnapshotFileEntry) -> Vec<u8> {
    f.segments.join(&b'/')
}

/// An empty or very short ID would silently match (and restore) an arbitrary snapshot.
pub(crate) fn validate_snapshot_id(id: &str) -> Result<(), Fail> {
    if id.len() < 4 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Fail::usage(format!(
            "'{}' is not a snapshot ID (at least 4 hex characters)",
            clean(id)
        ))
        .hint("Run kista snapshots to list IDs."));
    }
    Ok(())
}

/// Restore must never overwrite: the target has to be missing or empty. A lone `lost+found`
/// is allowed so that a freshly formatted disk can be restored into.
pub(crate) fn check_restore_target(target: &Path) -> Result<(), Fail> {
    let shown = clean(&target.display().to_string());
    match fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Fail::usage(format!("Cannot use target {shown}: {e}"))),
        Ok(_) => {}
    }
    let entries =
        fs::read_dir(target).map_err(|e| Fail::usage(format!("Cannot use target {shown}: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| Fail::usage(format!("Cannot read {shown}: {e}")))?;
        if entry.file_name() != "lost+found" {
            return Err(
                Fail::usage(format!("Target is not empty: {shown}")).hint(format!(
                    "Choose an empty folder, for example --target {}-restore-check",
                    shown.trim_end_matches('/')
                )),
            );
        }
    }
    Ok(())
}

pub(crate) fn check_source(source: &Path) -> Result<(), Fail> {
    fs::read_dir(source).map(drop).map_err(|e| {
        Fail::usage(format!(
            "Source is not a readable folder: {} ({e})",
            clean(&source.display().to_string())
        ))
    })
}

fn seconds(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s < 60.0 {
        format!("{s:.2} s")
    } else {
        format!("{} m {:02} s", d.as_secs() / 60, d.as_secs() % 60)
    }
}

impl Ctx {
    fn spec(&self) -> Result<String, Fail> {
        repo::resolve_repo_spec(self.repo_flag.clone(), self.cfg.as_ref()).map_err(Fail::usage)
    }

    /// Recovery key file, password file, `KISTA_PASSWORD`, then a prompt without echo.
    pub(crate) fn credential(&self) -> Result<Credential, Fail> {
        if let Some(ref path) = self.recovery_key_file {
            let key = repo::read_private_file(path)?;
            return Ok(Credential::RecoveryKey(Zeroizing::new(
                key.trim().to_string(),
            )));
        }
        if let Some(c) = self.given_passphrase()? {
            return Ok(c);
        }
        if !self.ui.json && interactive() {
            return Ok(Credential::Passphrase(
                self.prompt_passphrase("Passphrase: ")?,
            ));
        }
        Err(Fail::new(EXIT_AUTH_FAIL, "No passphrase given")
            .hint("Use --password-file (mode 0600) or set KISTA_PASSWORD."))
    }

    fn given_passphrase(&self) -> Result<Option<Credential>, Fail> {
        if let Some(ref path) = self.password_file {
            let text = repo::read_private_file(path)?;
            return Ok(Some(Credential::Passphrase(Zeroizing::new(
                text.as_bytes().to_vec(),
            ))));
        }
        Ok(std::env::var("KISTA_PASSWORD")
            .ok()
            .map(|p| Credential::Passphrase(Zeroizing::new(p.into_bytes()))))
    }

    fn prompt_passphrase(&self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, Fail> {
        let text = prompt_hidden(prompt)
            .map_err(|e| Fail::new(EXIT_AUTH_FAIL, format!("passphrase not read: {e}")))?;
        if text.is_empty() {
            return Err(Fail::new(EXIT_AUTH_FAIL, "The passphrase is empty"));
        }
        Ok(Zeroizing::new(text.as_bytes().to_vec()))
    }

    fn target(&self) -> Result<Target, Fail> {
        let spec = self.spec()?;
        let (backend, local) = repo::open_existing(&spec, self.cfg.as_ref())?;
        let credential = self.credential()?;
        Ok(Target {
            spec,
            backend,
            local,
            credential,
        })
    }

    pub(crate) fn version(&self) -> CmdResult {
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "format_version": 1,
                    "schema_version": SCHEMA_VERSION,
                }),
            );
        } else {
            out(format!(
                "kista {} (repo format v1)",
                env!("CARGO_PKG_VERSION")
            ));
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn config_check(&self) -> CmdResult {
        // `main` has already loaded and validated the file.
        let (Some(path), Some(cfg)) = (&self.config_path, &self.cfg) else {
            return Err(Fail::usage("No configuration file found")
                .hint("Pass --config FILE, or create ~/.config/kista/kista.toml."));
        };
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "config": path.display().to_string(),
                    "version": cfg.version,
                    "repo": cfg.repo,
                    "packfile_size_mib": cfg.packfile_size_mib.unwrap_or(32),
                    "release_lock_before_hook": cfg.release_lock_before_hook,
                    "excludes": cfg.excludes,
                    "includes": cfg.includes,
                    "exclude_caches": cfg.exclude_caches,
                    "exclude_presets": cfg.exclude_presets,
                    "min_free": cfg.min_free,
                    "verify_sample": cfg.verify_sample,
                    "sync": cfg.sync.unwrap_or(true),
                    "post_backup_hook": cfg.post_backup_hook,
                    "hook_timeout_secs": cfg.hook_timeout_secs.unwrap_or(30),
                }),
            );
        } else {
            self.ui.ok(&format!("config OK: {}", path.display()));
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn plan(
        &self,
        source: &Path,
        opts: &BackupOptions,
        min_free_bytes: Option<u64>,
    ) -> CmdResult {
        check_source(source)?;
        let scan = scan_tree(source, opts)?;
        let shown = clean(&source.display().to_string());
        let local_repo = self
            .spec()
            .ok()
            .and_then(|s| repo::parse_repo_uri(&s).ok())
            .and_then(|p| match p {
                ParsedRepoUri::Local(path) => Some(path),
                _ => None,
            });
        let space = local_repo
            .as_deref()
            .and_then(|p| repo::check_local_free_space(p, scan.bytes, min_free_bytes));
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "source": source.display().to_string(),
                    "files": scan.files,
                    "logical_bytes": scan.bytes,
                    "unreadable": scan.unreadable,
                    "excluded_files": scan.excluded_files,
                    "excluded_bytes": scan.excluded_bytes,
                    "cachedir_tags": scan.cachedir_tags,
                    "matched_rules": scan.matched_rules.iter().map(|(k, (f, b))| {
                        serde_json::json!({ "rule": k, "files": f, "bytes": b })
                    }).collect::<Vec<_>>(),
                    "space_check": space,
                }),
            );
        } else {
            out(format!(
                "Plan for {shown}: {} {} {}",
                plural(scan.files, "file"),
                self.ui.sym.dot,
                format_bytes_iec(scan.bytes)
            ));
            if scan.excluded_files > 0 || !scan.cachedir_tags.is_empty() {
                self.ui.detail(&format!(
                    "excluded: {} ({})",
                    plural(scan.excluded_files, "file"),
                    format_bytes_iec(scan.excluded_bytes)
                ));
                for (rule, (f, b)) in &scan.matched_rules {
                    self.ui.note(&format!(
                        "  {rule}: {} ({})",
                        plural(*f, "file"),
                        format_bytes_iec(*b)
                    ));
                }
            }
            if let Some(sc) = space {
                let status = if sc.sufficient { "OK" } else { "LOW" };
                self.ui.detail(&format!(
                    "destination space: {} free {} {} buffer {} {} needed ({status})",
                    format_bytes_iec(sc.available_bytes),
                    self.ui.sym.dot,
                    format_bytes_iec(sc.buffer_bytes),
                    self.ui.sym.dot,
                    format_bytes_iec(sc.required_bytes),
                ));
            }
            if scan.unreadable > 0 {
                self.ui.caution(&format!(
                    "{} could not be read",
                    plural(scan.unreadable, "item")
                ));
            }
            self.ui.note("Nothing was written.");
        }
        Ok(if scan.unreadable > 0 {
            EXIT_PARTIAL
        } else {
            EXIT_OK
        })
    }

    pub(crate) fn init(&self) -> CmdResult {
        if self.recovery_key_file.is_some() {
            return Err(Fail::usage("init needs a passphrase, not a recovery key"));
        }
        let spec = self.spec()?;
        if repository_exists(&spec, self.cfg.as_ref())? {
            return Err(Fail::fatal(format!(
                "A repository already exists at {spec}"
            )));
        }
        let credential = match self.given_passphrase()? {
            Some(c) => c,
            None if !self.ui.json && interactive() => {
                let first = self.prompt_passphrase("New passphrase: ")?;
                let again = self.prompt_passphrase("Repeat passphrase: ")?;
                if first.as_slice() != again.as_slice() {
                    return Err(Fail::new(EXIT_AUTH_FAIL, "The passphrases do not match")
                        .hint("Nothing was created. Run kista init again."));
                }
                Credential::Passphrase(first)
            }
            None => {
                return Err(Fail::new(EXIT_AUTH_FAIL, "No passphrase given")
                    .hint("Use --password-file (mode 0600) or set KISTA_PASSWORD."))
            }
        };
        let Credential::Passphrase(pass) = credential else {
            return Err(Fail::usage("init needs a passphrase"));
        };
        let recovery_key = create_repository(&spec, self.cfg.as_ref(), &pass)?;
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({ "repo": spec, "recovery_key": recovery_key }),
            );
        } else {
            self.ui
                .ok(&format!("Created encrypted repository at {}", clean(&spec)));
            out("");
            out(format!("SAVE THIS RECOVERY KEY OFFLINE: {recovery_key}"));
            out("");
            self.ui.caution(
                "It is shown only once. Without the passphrase or this key, data cannot be recovered.",
            );
            self.ui
                .note("Use it with --recovery-key-file FILE (mode 0600).");
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn backup(&self, args: BackupArgs) -> CmdResult {
        let spec = self.spec()?;
        // A pre-hook may be what makes the repository available (mounting a disk).
        let (backend, local) = if args.pre_hook.is_empty() {
            repo::open_existing(&spec, self.cfg.as_ref())?
        } else {
            repo::open_backend(&spec, self.cfg.as_ref(), false).map_err(Fail::fatal)?
        };
        let credential = self.credential()?;
        let mut lock = Some(repo::lock_repo(
            &spec,
            self.cfg.as_ref(),
            &backend,
            local.as_deref(),
            false,
            "kista backup",
        )?);
        if !args.pre_hook.is_empty() {
            run_hook_execve(&args.pre_hook, args.hook_timeout, &[("KISTA_PHASE", "pre")])
                .map_err(|e| Fail::fatal(format!("pre-hook failed: {e}")))?;
        }
        // Checked after the pre-hook, which may create the source (a database dump).
        check_source(&args.source)?;
        let repository = credential.open(&backend)?;

        // Pre-backup destination free-space check:
        // 1. Fast metadata-only scan_tree first.
        // 2. If local space is already sufficient for the raw logical size (or --force is set),
        //    skip the expensive full-disk dedup estimation pass completely.
        // 3. Only when space is tight on a local destination, run an observed (progress-reporting,
        //    cancellable) dedup-aware estimate before deciding whether to abort.
        let preflight_scan = scan_tree(&args.source, &args.opts)?;
        if let Some(ref repo_path) = local {
            if !args.force {
                match repo::check_local_free_space(
                    repo_path,
                    preflight_scan.bytes,
                    args.min_free_bytes,
                ) {
                    Some(sc) if !sc.sufficient => {
                        let lost = lock.as_ref().map(LockGuard::lost).unwrap_or_default();
                        let progress = self.ui.progress(Some(preflight_scan.bytes), lost);
                        let estimated_new_bytes = repository.estimate_new_bytes_observed(
                            &args.source,
                            &args.opts,
                            &preflight_scan,
                            &progress,
                        )?;
                        drop(progress);
                        if let Some(dedup_sc) = repo::check_local_free_space(
                            repo_path,
                            estimated_new_bytes,
                            args.min_free_bytes,
                        ) {
                            if !dedup_sc.sufficient {
                                let short = dedup_sc
                                    .required_bytes
                                    .saturating_sub(dedup_sc.available_bytes);
                                return Err(Fail::new(
                                    EXIT_NO_SPACE,
                                    format!(
                                        "Not enough free space on destination: {} free, {} needed ({} est. new + {} safety buffer; {} short)",
                                        format_bytes_iec(dedup_sc.available_bytes),
                                        format_bytes_iec(dedup_sc.required_bytes),
                                        format_bytes_iec(dedup_sc.estimated_new_bytes),
                                        format_bytes_iec(dedup_sc.buffer_bytes),
                                        format_bytes_iec(short),
                                    ),
                                )
                                .hint("Free space, adjust excludes/--min-free, or pass --force to override."));
                            }
                        }
                    }
                    None if !self.ui.json => {
                        self.ui.note(
                            "Destination filesystem does not report statvfs space; skipping space check.",
                        );
                    }
                    _ => {}
                }
            }
        } else if !self.ui.json {
            self.ui
                .note("Remote backend: skipping local statvfs free-space check.");
        }

        let started = Instant::now();
        let sum = {
            let lost = lock.as_ref().map(LockGuard::lost).unwrap_or_default();
            let mut progress = self.ui.progress(None, Arc::clone(&lost));
            if progress.enabled {
                progress = self.ui.progress(Some(preflight_scan.bytes), lost);
            }
            repository.backup_dir_observed(&args.source, &args.opts, &progress)?
        };
        let elapsed = started.elapsed();

        // Optional post-backup sampled verification (prioritizing newly written chunks).
        let mut verify_failed = false;
        if let Some(sample_pct) = args.verify_sample {
            let lost = lock.as_ref().map(LockGuard::lost).unwrap_or_default();
            let progress = self.ui.progress(None, lost);
            let rep = repository.verify_observed_prioritized(
                sample_pct,
                &sum.new_chunk_ids,
                &progress,
            )?;
            if !rep.ok {
                verify_failed = true;
                self.ui.fail(
                    &Fail::new(
                        EXIT_VERIFY_FAIL,
                        format!(
                            "Post-backup verify failed: {}",
                            plural(rep.errors.len() as u64, "problem")
                        ),
                    )
                    .hint(format!(
                        "Snapshot {} was kept (never auto-deleted). Do not prune until resolved.",
                        short_id(&sum.snapshot_id)
                    )),
                );
                for err in &rep.errors {
                    eline(format!("  {}", clean(err)));
                }
            } else if !self.ui.json {
                self.ui.detail(&format!(
                    "verified {} of {} chunks ({sample_pct}% sample, new chunks first)",
                    format_count(rep.chunks_checked as u64),
                    format_count(rep.chunks_total as u64)
                ));
            }
        }

        if args.release_lock_before_hook {
            lock.take();
        }
        let mut hook_failed = false;
        if !args.post_hook.is_empty() {
            if args.post_hook_from_config {
                if let Some(ref cfg_path) = self.config_path {
                    if let Err(e) = verify_config_safe_for_hook(cfg_path) {
                        hook_failed = true;
                        self.ui.warn(&e.to_string());
                    }
                }
            }
            if !hook_failed {
                let bytes_added_s = sum.written_pack_bytes.to_string();
                let files_total_s = sum.files_total.to_string();
                let status_s = if verify_failed {
                    "verify_failed"
                } else if sum.warnings_count > 0 {
                    "partial"
                } else {
                    "ok"
                };
                if let Err(e) = run_hook_execve(
                    &args.post_hook,
                    args.hook_timeout,
                    &[
                        ("KISTA_PHASE", "post"),
                        ("KISTA_SNAPSHOT_ID", &sum.snapshot_id),
                        ("KISTA_STATUS", status_s),
                        ("KISTA_BYTES_ADDED", &bytes_added_s),
                        ("KISTA_FILES_TOTAL", &files_total_s),
                    ],
                ) {
                    hook_failed = true;
                    self.ui.fail(
                        &Fail::new(EXIT_HOOK_FAIL, format!("post-hook failed: {e}")).hint(format!(
                            "Snapshot {} was saved and remains intact.",
                            short_id(&sum.snapshot_id)
                        )),
                    );
                }
            }
        }
        drop(lock);
        self.report_backup(&sum, elapsed);
        if verify_failed {
            return Ok(EXIT_VERIFY_FAIL);
        }
        if hook_failed {
            return Ok(EXIT_HOOK_FAIL);
        }
        Ok(if sum.warnings_count > 0 {
            EXIT_PARTIAL
        } else {
            EXIT_OK
        })
    }

    fn report_backup(&self, sum: &BackupSummary, elapsed: Duration) {
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "snapshot_id": sum.snapshot_id,
                    "files_total": sum.files_total,
                    "regular_files": sum.regular_files,
                    "logical_bytes": sum.logical_bytes,
                    "new_chunks": sum.new_chunks,
                    "reused_chunks": sum.reused_chunks,
                    "written_pack_bytes": sum.written_pack_bytes,
                    "warnings_count": sum.warnings_count,
                }),
            );
            return;
        }
        let id = short_id(&sum.snapshot_id);
        if sum.warnings_count > 0 {
            self.ui.caution(&format!(
                "Snapshot {id} saved with {}",
                plural(sum.warnings_count, "warning")
            ));
            self.ui
                .note("Some items could not be read and are not in this snapshot.");
        } else {
            self.ui.ok(&format!("Snapshot {id} saved"));
        }
        let dot = self.ui.sym.dot;
        self.ui.detail(&format!(
            "{} {dot} {} {dot} {} added {dot} {}",
            plural(sum.regular_files, "file"),
            format_bytes_iec(sum.logical_bytes),
            format_bytes_iec(sum.written_pack_bytes),
            seconds(elapsed)
        ));
    }

    pub(crate) fn snapshots(&self) -> CmdResult {
        let t = self.target()?;
        let _lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            false,
            "kista snapshots",
        )?;
        let repository = t.credential.open(&t.backend)?;
        let snaps = repository.list_snapshots()?;
        if self.ui.json {
            let list: Vec<_> = snaps
                .iter()
                .map(|(id, m)| {
                    serde_json::json!({
                        "id": id,
                        "created_at_ns": m.created_at_ns,
                        "host": m.host,
                        "source_root": m.source_root,
                        "files_total": m.files_total,
                        "regular_files": regular_files(m),
                        "logical_bytes": m.logical_bytes,
                        "warnings_count": m.warnings_count,
                        "added_bytes": m.stats.map(|s| s.added_bytes),
                        "new_chunks": m.stats.map(|s| s.new_chunks),
                        "reused_chunks": m.stats.map(|s| s.reused_chunks),
                        "duration_ms": m.stats.map(|s| s.duration_ms),
                    })
                })
                .collect();
            self.ui.emit_json(true, list);
        } else if snaps.is_empty() {
            out("No snapshots yet.");
            self.ui
                .note("Run kista backup --source DIR to create the first one.");
        } else {
            self.print_snapshots(&snaps);
            out(self
                .ui
                .theme
                .paint(&plural(snaps.len() as u64, "snapshot"), Role::Muted));
        }
        Ok(EXIT_OK)
    }

    fn print_snapshots(&self, snaps: &[(String, SnapshotManifest)]) {
        let theme = &self.ui.theme;
        let sym = &self.ui.sym;
        let year = current_utc_year();
        let host_w = snaps
            .iter()
            .map(|(_, m)| display_width(&clean(&m.host)))
            .max()
            .unwrap_or(0)
            .clamp(4, 20);
        let time_w = snaps
            .iter()
            .map(|(_, m)| format_utc_ns(m.created_at_ns, year).len())
            .max()
            .unwrap_or(0)
            .max(10);
        let header = format!(
            "{}  {}  {}  {:>7}  {:>10}  {:>10}  STATUS",
            pad("ID", 12),
            pad("TIME (UTC)", time_w),
            pad("HOST", host_w),
            "FILES",
            "LOGICAL",
            "ADDED",
        );
        out(theme.paint_bold(&header, Role::Text));
        for (id, m) in snaps {
            let status = if m.warnings_count > 0 {
                format!(
                    "{} {} warn",
                    theme.paint(sym.warn, Role::Warning),
                    m.warnings_count
                )
            } else {
                format!("{} ok", theme.paint(sym.ok, Role::Success))
            };
            out(format!(
                "{}  {}  {}  {:>7}  {:>10}  {:>10}  {status}",
                short_id(id),
                pad(&format_utc_ns(m.created_at_ns, year), time_w),
                pad(&truncate_middle(&clean(&m.host), host_w, sym), host_w),
                format_count(regular_files(m)),
                format_bytes_iec(m.logical_bytes),
                m.stats
                    .map_or_else(|| "-".to_string(), |s| format_bytes_iec(s.added_bytes)),
            ));
        }
    }

    pub(crate) fn ls(&self, snapshot: &str, path: Option<&str>) -> CmdResult {
        validate_snapshot_id(snapshot)?;
        let t = self.target()?;
        let _lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            false,
            "kista ls",
        )?;
        let repository = t.credential.open(&t.backend)?;
        let (id, manifest) = repository.load_snapshot(snapshot)?;
        let prefix = path
            .map(|p| p.trim_start_matches("./").trim_matches('/'))
            .filter(|p| !p.is_empty() && *p != ".")
            .map(str::as_bytes);
        let selected: Vec<&SnapshotFileEntry> = manifest
            .files
            .iter()
            .filter(|f| {
                prefix.is_none_or(|p| {
                    let full = entry_path(f);
                    full.strip_prefix(p)
                        .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
                })
            })
            .collect();
        if selected.is_empty() && prefix.is_some() {
            return Err(Fail::fatal(format!(
                "Snapshot {} has nothing at {}",
                short_id(&id),
                clean(path.unwrap_or_default())
            )));
        }
        if self.ui.json {
            let list: Vec<_> = selected
                .iter()
                .map(|f| {
                    let raw = entry_path(f);
                    let mut item = serde_json::json!({
                        "path": String::from_utf8_lossy(&raw),
                        "kind": kind_name(EntryKind::from_u8(f.kind)),
                        "size": f.size,
                        "mode": f.mode,
                        "mtime_sec": f.mtime_sec,
                    });
                    if std::str::from_utf8(&raw).is_err() {
                        item["path_hex"] = raw
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                            .into();
                    }
                    item
                })
                .collect();
            self.ui.emit_json(
                true,
                serde_json::json!({ "snapshot_id": id, "entries": list }),
            );
            return Ok(EXIT_OK);
        }
        for f in selected {
            let name = clean(&String::from_utf8_lossy(&entry_path(f)));
            let (size, suffix) = match EntryKind::from_u8(f.kind) {
                EntryKind::Directory => ("-".to_string(), "/".to_string()),
                EntryKind::Symlink => (
                    "-".to_string(),
                    f.symlink_target.as_ref().map_or_else(String::new, |t| {
                        format!(" -> {}", clean(&String::from_utf8_lossy(t)))
                    }),
                ),
                _ => (format_bytes_iec(f.size), String::new()),
            };
            out(format!("{size:>10}  {name}{suffix}"));
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn restore(&self, snapshot: &str, target: &Path, lossy: bool) -> CmdResult {
        validate_snapshot_id(snapshot)?;
        check_restore_target(target)?;
        let t = self.target()?;
        let lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            false,
            "kista restore",
        )?;
        let repository = t.credential.open(&t.backend)?;
        let started = Instant::now();
        let count = {
            let progress = self.ui.progress(None, lock.lost());
            repository.restore_observed(snapshot, target, lossy, &progress)?
        };
        if self.ui.json {
            self.ui
                .emit_json(true, serde_json::json!({ "restored_files": count }));
        } else {
            self.ui.ok(&format!(
                "Restored {count} {} to {}",
                if count == 1 { "entry" } else { "entries" },
                clean(&target.display().to_string())
            ));
            self.ui.detail(&seconds(started.elapsed()));
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn verify(&self, sample: u8) -> CmdResult {
        if !(1..=100).contains(&sample) {
            return Err(Fail::usage("--sample must be between 1 and 100"));
        }
        let t = self.target()?;
        let lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            false,
            "kista verify",
        )?;
        let repository = t.credential.open(&t.backend)?;
        let started = Instant::now();
        let rep = {
            let progress = self.ui.progress(None, lock.lost());
            repository.verify_observed(sample, &progress)?
        };
        if self.ui.json {
            self.ui.emit_json(
                rep.ok,
                serde_json::json!({
                    "sample": sample,
                    "packs_checked": rep.packs_checked,
                    "chunks_checked": rep.chunks_checked,
                    "chunks_total": rep.chunks_total,
                    "snapshots_checked": rep.snapshots_checked,
                    "errors": rep.errors,
                }),
            );
        } else if rep.ok {
            let time = seconds(started.elapsed());
            let checked = if sample == 100 {
                format!(
                    "All {} verified",
                    plural(rep.chunks_checked as u64, "chunk")
                )
            } else {
                format!(
                    "{} of {} chunks verified ({sample}% sample)",
                    format_count(rep.chunks_checked as u64),
                    format_count(rep.chunks_total as u64)
                )
            };
            self.ui.ok(&format!("{checked} in {time}"));
            self.ui.detail(&format!(
                "{} hashed {} {} checked",
                plural(rep.packs_checked as u64, "pack"),
                self.ui.sym.dot,
                plural(rep.snapshots_checked as u64, "snapshot")
            ));
            if sample < 100 {
                self.ui
                    .note("Sample only. Run kista verify to check everything.");
            }
        } else {
            self.ui.fail(
                &Fail::new(
                    EXIT_VERIFY_FAIL,
                    format!(
                        "Verification failed: {}",
                        plural(rep.errors.len() as u64, "problem")
                    ),
                )
                .hint("Keep the repository as it is and do not prune until this is resolved."),
            );
            for err in &rep.errors {
                eline(format!("  {}", clean(err)));
            }
        }
        Ok(if rep.ok { EXIT_OK } else { EXIT_VERIFY_FAIL })
    }

    /// Destructive actions need the repository name typed, or `--yes` when nobody can be asked.
    fn require_yes_without_terminal(&self, apply: bool, yes: bool) -> Result<(), Fail> {
        if apply && !yes && (self.ui.json || !interactive()) {
            return Err(Fail::usage("--apply deletes data and needs --yes here")
                .hint("Add --yes in scripts, after checking the preview without --apply."));
        }
        Ok(())
    }

    fn confirm_by_name(&self, spec: &str, yes: bool, action: &str) -> Result<(), Fail> {
        if yes {
            return Ok(());
        }
        let name = repo::repo_name(spec);
        self.ui.warn("This cannot be undone.");
        let typed = ask(&format!("Type the repository name ({name}) to {action}: "))
            .map_err(|e| Fail::fatal(format!("no answer: {e}")))?;
        if typed != name {
            return Err(Fail::fatal("The name does not match. Nothing was deleted."));
        }
        Ok(())
    }

    pub(crate) fn forget(
        &self,
        ids: &[String],
        keep_last: Option<usize>,
        apply: bool,
        yes: bool,
    ) -> CmdResult {
        match (ids.is_empty(), keep_last) {
            (true, None) => {
                return Err(Fail::usage("Name snapshot IDs, or use --keep-last N"));
            }
            (false, Some(_)) => {
                return Err(Fail::usage(
                    "Use either snapshot IDs or --keep-last, not both",
                ));
            }
            (_, Some(0)) => return Err(Fail::usage("--keep-last must be at least 1")),
            _ => {}
        }
        for id in ids {
            validate_snapshot_id(id)?;
        }
        self.require_yes_without_terminal(apply, yes)?;
        let t = self.target()?;
        let lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            apply,
            "kista forget",
        )?;
        let repository = t.credential.open(&t.backend)?;
        let all = repository.list_snapshots()?;
        let total = all.len();
        let relative = all
            .iter()
            .filter(|(_, m)| !m.source_root.starts_with('/'))
            .count();
        if keep_last.is_some() && relative > 0 {
            self.ui.warn(&format!(
                "{} saved with a relative source path {} kept; remove by ID if unwanted.",
                plural(relative as u64, "snapshot"),
                if relative == 1 { "is" } else { "are" }
            ));
        }

        let mut doomed: Vec<(String, SnapshotManifest)> = Vec::new();
        if let Some(keep) = keep_last {
            // Each host and source folder keeps its own newest N.
            for (_, mut group) in group_snapshots_by_host_path(all) {
                group.truncate(group.len().saturating_sub(keep));
                doomed.append(&mut group);
            }
        } else {
            for id in ids {
                let mut found = all.iter().filter(|(full, _)| full.starts_with(id.as_str()));
                let Some(first) = found.next() else {
                    return Err(RepoError::SnapshotNotFound(id.clone()).into());
                };
                if found.next().is_some() {
                    return Err(Fail::usage(format!(
                        "'{id}' matches more than one snapshot"
                    )));
                }
                if !doomed.iter().any(|(d, _)| d == &first.0) {
                    doomed.push(first.clone());
                }
            }
        }
        doomed.sort_by_key(|(_, m)| m.created_at_ns);
        if !doomed.is_empty() && doomed.len() >= total {
            return Err(Fail::fatal("That would remove every snapshot")
                .hint("Keep at least one. Nothing was removed."));
        }
        let doomed_ids: Vec<String> = doomed.iter().map(|(id, _)| id.clone()).collect();

        if !self.ui.json {
            if doomed.is_empty() {
                out("Nothing to forget.");
                return Ok(EXIT_OK);
            }
            self.print_snapshots(&doomed);
            out(format!(
                "{} to remove, {} to keep",
                plural(doomed.len() as u64, "snapshot"),
                format_count((total - doomed.len()) as u64)
            ));
        }
        let mut removed = 0;
        if apply && !doomed.is_empty() {
            self.confirm_by_name(&t.spec, yes, "forget these snapshots")?;
            still_locked(&lock)?;
            removed = repository.forget_snapshots(&doomed_ids)?;
        }
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "dry_run": !apply,
                    "selected": doomed_ids,
                    "removed": removed,
                    "kept": total - removed,
                }),
            );
        } else if apply {
            self.ui
                .ok(&format!("Forgot {}", plural(removed as u64, "snapshot")));
            self.ui.note("Run kista prune to reclaim the space.");
        } else {
            self.ui
                .note("Nothing was removed. Add --apply to remove them.");
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn prune(&self, grace_hours: u64, apply: bool, yes: bool) -> CmdResult {
        self.require_yes_without_terminal(apply, yes)?;
        let t = self.target()?;
        let lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            apply,
            "kista prune",
        )?;
        let repository = t.credential.open(&t.backend)?;
        let preview = repository.prune(grace_hours, true)?;
        if !self.ui.json {
            self.print_prune(&preview, grace_hours);
        }
        let mut report = preview;
        if apply && report.unreferenced_packs > 0 {
            if grace_hours == 0 {
                self.ui
                    .warn("--grace-hours 0 also deletes packs that were just written.");
            }
            let action = format!(
                "{} {}",
                self.ui.err_theme.paint_danger_word("delete"),
                plural(report.unreferenced_packs as u64, "pack")
            );
            self.confirm_by_name(&t.spec, yes, &action)?;
            // More packs may have aged past the grace period while we were waiting.
            let again = repository.prune(grace_hours, true)?;
            if (again.unreferenced_packs, again.reclaimed_bytes)
                != (report.unreferenced_packs, report.reclaimed_bytes)
            {
                return Err(Fail::fatal(
                    "The plan changed since the preview. Nothing was deleted.",
                )
                .hint("Run the command again to see the new preview."));
            }
            still_locked(&lock)?;
            report = repository.prune(grace_hours, false)?;
        } else if apply {
            report = repository.prune(grace_hours, false)?;
        }
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "dry_run": report.dry_run,
                    "snapshots_kept": report.snapshots_kept,
                    "packs_scanned": report.packs_scanned,
                    "unreferenced_packs": report.unreferenced_packs,
                    "packs_deleted": report.packs_deleted,
                    "reclaimed_bytes": report.reclaimed_bytes,
                }),
            );
        } else if apply && report.packs_deleted > 0 {
            self.ui.ok(&format!(
                "Deleted {} {} reclaimed {}",
                plural(report.packs_deleted as u64, "pack"),
                self.ui.sym.dot,
                format_bytes_iec(report.reclaimed_bytes)
            ));
        } else if report.unreferenced_packs > 0 {
            self.ui
                .note("Nothing was deleted. Add --apply to delete these packs.");
        } else {
            self.ui.note("Nothing to delete.");
        }
        Ok(EXIT_OK)
    }

    fn print_prune(&self, rep: &PruneReport, grace_hours: u64) {
        let theme = &self.ui.theme;
        out(theme.paint_bold("Prune preview", Role::Text));
        let row = |label: &str, value: String| {
            out(format!(
                "  {}{value}",
                theme.paint(&format!("{label:<22}"), Role::Muted)
            ));
        };
        row("snapshots kept", format_count(rep.snapshots_kept as u64));
        row("packs scanned", format_count(rep.packs_scanned as u64));
        row(
            "unreferenced packs",
            format!(
                "{} older than {grace_hours}h",
                format_count(rep.unreferenced_packs as u64)
            ),
        );
        row("space to reclaim", format_bytes_iec(rep.reclaimed_bytes));
    }

    pub(crate) fn repack(&self, dead_threshold: u8, apply: bool) -> CmdResult {
        if !(1..=100).contains(&dead_threshold) {
            return Err(Fail::usage("--dead-threshold must be between 1 and 100"));
        }
        let t = self.target()?;
        let lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            apply,
            "kista repack",
        )?;
        let repository = t.credential.open(&t.backend)?;
        still_locked(&lock)?;
        let rep = repository.repack(dead_threshold, !apply)?;
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "dry_run": rep.dry_run,
                    "packs_scanned": rep.packs_scanned,
                    "candidate_packs": rep.candidate_packs,
                    "packs_repacked": rep.packs_repacked,
                    "new_pack_bytes": rep.new_pack_bytes,
                    "reclaimed_bytes": rep.reclaimed_bytes,
                }),
            );
        } else if apply {
            self.ui.ok(&format!(
                "Repacked {} {} reclaimed {}",
                plural(rep.packs_repacked as u64, "pack"),
                self.ui.sym.dot,
                format_bytes_iec(rep.reclaimed_bytes)
            ));
        } else {
            out(format!(
                "{} of {} are at least {dead_threshold}% unused",
                plural(rep.candidate_packs as u64, "pack"),
                format_count(rep.packs_scanned as u64)
            ));
            self.ui.note("Nothing was changed. Add --apply to repack.");
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn unlock(&self, stale: bool, yes: bool) -> CmdResult {
        if !stale {
            return Err(Fail::usage("unlock only removes stale lock files")
                .hint("Run kista unlock --stale."));
        }
        let spec = self.spec()?;
        let path = match repo::parse_repo_uri(&spec).map_err(Fail::usage)? {
            ParsedRepoUri::Local(p) => p,
            _ => return self.unlock_remote(&spec),
        };
        repo::open_existing(&spec, self.cfg.as_ref())?;
        let file = repo::lock_path(&path);
        let mut removed = false;
        if file.exists() {
            if !yes {
                if self.ui.json || !interactive() {
                    return Err(Fail::usage("unlock needs --yes without a terminal"));
                }
                let answer = ask(&format!("Remove the lock file {}? [y/N] ", file.display()))
                    .map_err(|e| Fail::fatal(format!("no answer: {e}")))?;
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    return Err(Fail::fatal("Kept the lock file."));
                }
            }
            removed = repo::remove_stale_lock(&path)?;
        }
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({ "unlocked": true, "removed": removed }),
            );
        } else if removed {
            self.ui
                .ok(&format!("Removed the stale lock file {}", file.display()));
        } else {
            self.ui.ok("No lock file; nothing to unlock");
        }
        Ok(EXIT_OK)
    }

    /// Only locks nobody holds are removed: expired ones, or those of a process on this
    /// machine that is gone. That needs no confirmation.
    fn unlock_remote(&self, spec: &str) -> CmdResult {
        let (backend, _) = repo::open_existing(spec, self.cfg.as_ref())?;
        let (removed, active) = remove_stale_remote_locks(&backend)?;
        if let Some(held) = active.first() {
            return Err(repo::locked_by(Some(repo::remote_holder(held))));
        }
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({ "unlocked": true, "removed": removed > 0 }),
            );
        } else if removed > 0 {
            self.ui
                .ok(&format!("Removed {}", plural(removed as u64, "stale lock")));
        } else {
            self.ui.ok("No lock; nothing to unlock");
        }
        Ok(EXIT_OK)
    }

    pub(crate) fn doctor(&self) -> CmdResult {
        let spec = self.spec()?;
        let (backend, local) =
            repo::open_backend(&spec, self.cfg.as_ref(), false).map_err(Fail::fatal)?;
        let has_config = backend.exists("config").map_err(RepoError::from)?;
        let count = |prefix: &str| -> Result<usize, Fail> {
            Ok(backend.list(prefix).map_err(RepoError::from)?.len())
        };
        let (packs, indexes, snapshots) = if has_config {
            (count("packs/")?, count("index/")?, count("snapshots/")?)
        } else {
            (0, 0, 0)
        };
        let holder = match local.as_deref() {
            Some(path) => repo::lock_holder(path),
            None => repo::remote_lock_holder(&backend)?,
        };
        let mode = local.as_deref().and_then(|p| {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(p).ok().map(|m| m.permissions().mode() & 0o777)
        });
        if self.ui.json {
            self.ui.emit_json(
                has_config,
                serde_json::json!({
                    "repo": spec,
                    "has_config": has_config,
                    "packs": packs,
                    "indexes": indexes,
                    "snapshots": snapshots,
                    "locked": holder.is_some(),
                    "private_permissions": mode.map(|m| m & 0o077 == 0),
                }),
            );
        } else if !has_config {
            self.ui.fail(
                &Fail::fatal(format!("No kista repository at {spec}"))
                    .hint("Check the --repo path, or create one with kista init."),
            );
        } else {
            self.ui.ok("repository config found");
            self.ui.ok(&format!(
                "{}, {}, {}",
                plural(packs as u64, "pack"),
                plural(indexes as u64, "index file"),
                plural(snapshots as u64, "snapshot")
            ));
            match &holder {
                Some(h) => self
                    .ui
                    .caution(&format!("in use by {h} on {}", clean(&h.host))),
                None => self.ui.ok("not locked"),
            }
            if let Some(mode) = mode {
                if mode & 0o077 == 0 {
                    self.ui.ok("folder is private to you");
                } else {
                    self.ui.caution(&format!(
                        "other users can open the folder (mode {mode:o}); data stays encrypted"
                    ));
                    self.ui
                        .note(&format!("To restrict it: chmod 700 {}", shell_quote(&spec)));
                }
            }
            self.ui.note("Run kista verify to check the stored data.");
        }
        Ok(if has_config { EXIT_OK } else { EXIT_FATAL })
    }

    pub(crate) fn status(&self) -> CmdResult {
        let spec = self.spec()?;
        let (backend, _) = repo::open_existing(&spec, self.cfg.as_ref())?;
        if !backend.exists("config").map_err(RepoError::from)? {
            return Err(RepoError::NotInitialized.into());
        }
        let count = |prefix: &str| -> Result<usize, Fail> {
            Ok(backend.list(prefix).map_err(RepoError::from)?.len())
        };
        let (packs, indexes, snapshots) =
            (count("packs/")?, count("index/")?, count("snapshots/")?);
        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "repo": spec,
                    "packs": packs,
                    "indexes": indexes,
                    "snapshots": snapshots,
                }),
            );
        } else {
            let theme = &self.ui.theme;
            for (label, value) in [
                ("repository", clean(&spec)),
                ("snapshots", format_count(snapshots as u64)),
                ("packs", format_count(packs as u64)),
                ("indexes", format_count(indexes as u64)),
            ] {
                out(format!(
                    "{}{value}",
                    theme.paint(&format!("{label:<12}"), Role::Muted)
                ));
            }
        }
        Ok(EXIT_OK)
    }

    #[cfg(feature = "mount")]
    pub(crate) fn mount(&self, snapshot: &str, mountpoint: &Path) -> CmdResult {
        validate_snapshot_id(snapshot)?;
        let t = self.target()?;
        let _lock = repo::lock_repo(
            &t.spec,
            self.cfg.as_ref(),
            &t.backend,
            t.local.as_deref(),
            false,
            "kista mount",
        )?;
        let repository = t.credential.open(&t.backend)?;
        kista_mount::mount_snapshot_readonly(&repository, snapshot, mountpoint)
            .map_err(|e| Fail::fatal(format!("mount failed: {e}")))?;
        Ok(EXIT_OK)
    }

    #[cfg(feature = "serve-append")]
    pub(crate) fn serve(&self, bind: &str, token_env: &str, print_unit: bool) -> CmdResult {
        let spec = self.spec()?;
        let ParsedRepoUri::Local(path) = repo::parse_repo_uri(&spec).map_err(Fail::usage)? else {
            return Err(Fail::usage("serve needs a local repository path"));
        };
        if print_unit {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "/usr/local/bin/kista".to_string());
            out(kista_serve::render_systemd_unit(
                &exe,
                &path.display().to_string(),
                bind,
            ));
            return Ok(EXIT_OK);
        }
        let addr: std::net::SocketAddr = bind
            .parse()
            .map_err(|e| Fail::usage(format!("invalid --bind address '{bind}': {e}")))?;
        let token = std::env::var(token_env)
            .ok()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Fail::new(
                    EXIT_AUTH_FAIL,
                    format!("environment variable '{token_env}' is empty or unset"),
                )
            })?;
        let mut cfg = kista_serve::ServeConfig::localhost(path, token);
        cfg.bind_addr = addr;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        kista_serve::run_server(cfg, stop)
            .map_err(|e| Fail::fatal(format!("serve failed: {e}")))?;
        Ok(EXIT_OK)
    }

    pub(crate) fn passwd(&self, new_password_file: Option<&Path>) -> CmdResult {
        let target = self.target()?;
        let _lock = repo::lock_repo(
            &target.spec,
            self.cfg.as_ref(),
            &target.backend,
            target.local.as_deref(),
            true,
            "passwd",
        )?;
        let repo = target.credential.open(&target.backend)?;

        let new_pass = if let Some(path) = new_password_file {
            let text = repo::read_private_file(path)?;
            if text.is_empty() {
                return Err(Fail::new(EXIT_AUTH_FAIL, "The new passphrase is empty"));
            }
            Zeroizing::new(text.as_bytes().to_vec())
        } else if !self.ui.json && interactive() {
            let first = self.prompt_passphrase("New passphrase: ")?;
            let again = self.prompt_passphrase("Repeat new passphrase: ")?;
            if first.as_slice() != again.as_slice() {
                return Err(Fail::new(EXIT_AUTH_FAIL, "The passphrases do not match")
                    .hint("Nothing was changed. Run kista passwd again."));
            }
            first
        } else {
            return Err(Fail::new(EXIT_AUTH_FAIL, "No new passphrase given")
                .hint("Use --new-password-file FILE (mode 0600) or run interactively."));
        };

        let slot_id = repo
            .change_passphrase(&new_pass, KdfParams::default())
            .map_err(|e| Fail::fatal(format!("failed to change passphrase: {e}")))?;

        if self.ui.json {
            self.ui.emit_json(
                true,
                serde_json::json!({
                    "repo": target.spec,
                    "slot_id": short_id(&slot_id),
                }),
            );
        } else {
            self.ui.ok(&format!(
                "Passphrase changed (key slot {})",
                short_id(&slot_id)
            ));
            self.ui
                .note("Backup data was not rewritten. Your recovery key still works.");
        }
        Ok(EXIT_OK)
    }
}

pub(crate) fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Regular => "file",
        EntryKind::Directory => "dir",
        EntryKind::Symlink => "symlink",
        _ => "special",
    }
}
