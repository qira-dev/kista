//! Application state and `update`. Pure: no terminal and no I/O, so every flow is testable.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::repo::{expand_tilde, repo_name, LockHolder};
use crate::ui::symbols::shell_quote;
use kista_repo::SnapshotStats;

/// Rows a PageUp/PageDown moves.
const PAGE: isize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Snapshots,
    Backup,
    Restore,
    Verify,
    Prune,
    Doctor,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Snapshots,
        Tab::Backup,
        Tab::Restore,
        Tab::Verify,
        Tab::Prune,
        Tab::Doctor,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Snapshots => "1 Snapshots",
            Tab::Backup => "2 Backup",
            Tab::Restore => "3 Restore",
            Tab::Verify => "4 Verify",
            Tab::Prune => "5 Prune",
            Tab::Doctor => "6 Doctor",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Startup,
    Normal,
    Filter,
    /// File list of one snapshot.
    Detail,
    RestoreTarget,
    RestoreConfirm,
    /// Typing the folder the Backup tab saves.
    SourceInput,
    PruneType,
    UnlockConfirm,
    QuitConfirm,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Interrupt,
    Back,
    Enter,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    Backspace,
    ClearLine,
    Char(char),
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotRow {
    pub id: String,
    pub created_at_ns: i64,
    pub host: String,
    pub source_root: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub chunks: u64,
    pub warnings: u64,
    /// `None` for snapshots made before kista recorded it.
    pub stats: Option<SnapshotStats>,
}

#[derive(Debug, Clone, Default)]
pub struct Overview {
    pub rows: Vec<SnapshotRow>,
    /// Bytes in packfiles; `None` when asking would be slow (remote repositories).
    pub stored_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct FileRow {
    pub path: String,
    /// `None` for folders and links.
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrunePlan {
    pub grace_hours: u64,
    pub snapshots_kept: usize,
    pub packs_scanned: usize,
    pub unreferenced: usize,
    pub reclaim_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub ok: bool,
    pub chunks_checked: usize,
    pub chunks_total: usize,
    pub packs_checked: usize,
    pub snapshots_checked: usize,
    pub errors: Vec<String>,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
pub struct BackupResult {
    pub snapshot_id: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub added_bytes: u64,
    pub warnings: u64,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
pub struct RestoreResult {
    pub entries: u64,
    pub target: String,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct DoctorInfo {
    pub packs: usize,
    pub indexes: usize,
    pub snapshots: usize,
    /// Folder mode is private; `None` for remote repositories.
    pub private: Option<bool>,
}

/// Work the runner performs on a worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Load,
    Backup(PathBuf),
    Verify,
    Restore { id: String, target: String },
    Plan,
    Apply(PrunePlan),
    Doctor,
    Unlock,
    Files(String),
}

impl Action {
    /// Jobs change or read a lot of data; only one runs at a time.
    pub fn is_job(&self) -> bool {
        matches!(
            self,
            Action::Backup(_)
                | Action::Verify
                | Action::Restore { .. }
                | Action::Apply(_)
                | Action::Unlock
        )
    }

    pub fn tab(&self) -> Tab {
        match self {
            Action::Load | Action::Files(_) => Tab::Snapshots,
            Action::Backup(_) => Tab::Backup,
            Action::Restore { .. } => Tab::Restore,
            Action::Verify => Tab::Verify,
            Action::Plan | Action::Apply(_) => Tab::Prune,
            Action::Doctor | Action::Unlock => Tab::Doctor,
        }
    }

    pub fn phases(&self) -> &'static [&'static str] {
        match self {
            Action::Backup(_) => &["Scan", "Pack", "Save"],
            Action::Verify => &["Packs", "Chunks"],
            Action::Restore { .. } => &["Restore"],
            Action::Apply(_) => &["Recheck", "Delete"],
            _ => &[],
        }
    }

    /// "Verify did not start".
    pub fn name(&self) -> &'static str {
        match self {
            Action::Load => "Opening the repository",
            Action::Backup(_) => "Backup",
            Action::Verify => "Verify",
            Action::Restore { .. } => "Restore",
            Action::Plan => "Prune preview",
            Action::Apply(_) => "Prune",
            Action::Doctor => "Doctor",
            Action::Unlock => "Unlock",
            Action::Files(_) => "Listing files",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    None,
    Run(Action),
    Copy(String),
}

#[derive(Debug, Clone)]
pub struct ErrorInfo {
    pub action: Action,
    pub message: String,
    pub hint: Option<String>,
    pub code: u8,
    /// Who held the lock when `code` is "locked".
    pub holder: Option<LockHolder>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Progress {
    pub done: u64,
    pub total: Option<u64>,
    pub files: u64,
    pub new_bytes: u64,
    pub reused_chunks: u64,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub action: Action,
    pub phase: usize,
    pub progress: Progress,
    pub current: String,
    /// From the scan that precedes a backup.
    pub scanned: Option<(u64, u64)>,
    pub started: Instant,
}

/// Messages from worker threads.
#[derive(Debug)]
pub enum Event {
    Step(usize),
    Loaded(Overview),
    /// `None`: not known (remote). `Some(None)`: free.
    Lock(Option<Option<LockHolder>>),
    Files(String, Vec<FileRow>),
    Doctor(DoctorInfo),
    Plan(PrunePlan),
    PlanChanged(PrunePlan),
    Phase(usize),
    Scanned {
        files: u64,
        bytes: u64,
    },
    Progress(Progress, String),
    BackupDone(BackupResult),
    VerifyDone(VerifyResult),
    RestoreDone(RestoreResult),
    PruneDone {
        packs: usize,
        bytes: u64,
    },
    UnlockDone,
    /// The tool that put the text on the clipboard; `None` when only the terminal was asked.
    Copied(Option<&'static str>),
    Cancelled,
    Failed(ErrorInfo),
}

pub struct AppState {
    pub repo_spec: String,
    pub source: PathBuf,
    pub tab: Tab,
    pub mode: Mode,
    help_return: Mode,
    quit_return: Mode,
    pub should_quit: bool,
    pub exit_code: u8,
    pub tick: usize,
    pub opened_at: Instant,
    pub startup_step: usize,
    loaded: bool,
    pub lock: Option<Option<LockHolder>>,
    pub rows: Vec<SnapshotRow>,
    pub stored_bytes: Option<u64>,
    /// Index into the filtered rows.
    pub selected: usize,
    pub filter: String,
    pub files: Option<(String, Vec<FileRow>)>,
    pub scroll: usize,
    pub input: String,
    restore_id: String,
    pub confirm_yes: bool,
    pub plan: Option<PrunePlan>,
    pub pruned: Option<(usize, u64)>,
    pub verify: Option<(VerifyResult, Instant)>,
    pub backup: Option<BackupResult>,
    pub restored: Option<RestoreResult>,
    pub doctor: Option<DoctorInfo>,
    /// A background read (preview, doctor, file list) is in flight.
    pub loading: bool,
    pub job: Option<Job>,
    pub error: Option<ErrorInfo>,
    pub notice: Option<(String, Instant)>,
    pub cancel: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(repo_spec: String, source: PathBuf) -> Self {
        Self {
            repo_spec,
            source,
            tab: Tab::Snapshots,
            mode: Mode::Startup,
            help_return: Mode::Normal,
            quit_return: Mode::Normal,
            should_quit: false,
            exit_code: 0,
            tick: 0,
            opened_at: Instant::now(),
            startup_step: 0,
            loaded: false,
            lock: None,
            rows: Vec::new(),
            stored_bytes: None,
            selected: 0,
            filter: String::new(),
            files: None,
            scroll: 0,
            input: String::new(),
            restore_id: String::new(),
            confirm_yes: false,
            plan: None,
            pruned: None,
            verify: None,
            backup: None,
            restored: None,
            doctor: None,
            loading: false,
            job: None,
            error: None,
            notice: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn filtered(&self) -> Vec<&SnapshotRow> {
        let needle = self.filter.to_lowercase();
        self.rows
            .iter()
            .filter(|r| {
                needle.is_empty()
                    || [&r.id, &r.host, &r.source_root]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn selected_row(&self) -> Option<&SnapshotRow> {
        self.filtered().get(self.selected).copied()
    }

    pub fn restore_row(&self) -> Option<&SnapshotRow> {
        self.rows.iter().find(|r| r.id == self.restore_id)
    }

    /// Something animates, so the screen needs regular redraws.
    pub fn is_busy(&self) -> bool {
        self.job.is_some() || self.loading || self.mode == Mode::Startup
    }

    pub fn say(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now()));
    }

    /// Start `action`, unless a job is already running.
    fn start(&mut self, action: Action) -> Effect {
        if action.is_job() {
            if self.job.is_some() {
                self.say("A job is already running. Wait for it to finish.");
                return Effect::None;
            }
            self.cancel.store(false, Ordering::SeqCst);
            self.job = Some(Job {
                action: action.clone(),
                phase: 0,
                progress: Progress::default(),
                current: String::new(),
                scanned: None,
                started: Instant::now(),
            });
        } else {
            self.loading = true;
        }
        match action {
            Action::Load => {
                self.mode = Mode::Startup;
                self.startup_step = 0;
                self.opened_at = Instant::now();
            }
            Action::Backup(_) => self.backup = None,
            Action::Verify => self.verify = None,
            _ => {}
        }
        self.error = None;
        self.tab = action.tab();
        Effect::Run(action)
    }

    fn open_tab(&mut self, tab: Tab) -> Effect {
        self.tab = tab;
        self.mode = Mode::Normal;
        self.error = None;
        self.confirm_yes = false;
        // Previews are read again on every visit so they are never stale.
        match tab {
            Tab::Prune if self.job.is_none() => {
                self.plan = None;
                self.pruned = None;
                self.start(Action::Plan)
            }
            Tab::Doctor if self.job.is_none() => {
                self.doctor = None;
                self.start(Action::Doctor)
            }
            _ => Effect::None,
        }
    }

    pub fn on_event(&mut self, event: Event) -> Effect {
        match event {
            Event::Step(n) => self.startup_step = n,
            Event::Loaded(overview) => {
                self.rows = overview.rows;
                self.rows
                    .sort_by_key(|r| std::cmp::Reverse(r.created_at_ns));
                self.stored_bytes = overview.stored_bytes;
                self.selected = self.selected.min(self.filtered().len().saturating_sub(1));
                self.loaded = true;
                self.loading = false;
                if self.mode == Mode::Startup {
                    self.mode = Mode::Normal;
                }
            }
            Event::Lock(lock) => self.lock = lock,
            Event::Files(id, files) => {
                self.files = Some((id, files));
                self.loading = false;
            }
            Event::Doctor(info) => {
                self.doctor = Some(info);
                self.loading = false;
            }
            Event::Plan(plan) => {
                self.plan = Some(plan);
                self.loading = false;
            }
            Event::PlanChanged(plan) => {
                self.plan = Some(plan);
                self.job = None;
                self.confirm_yes = false;
                self.say("The plan changed. Nothing was deleted; check the new preview.");
            }
            Event::Phase(phase) => {
                if let Some(job) = self.job.as_mut() {
                    job.phase = phase;
                    job.progress.done = 0;
                    job.progress.total = None;
                }
            }
            Event::Scanned { files, bytes } => {
                if let Some(job) = self.job.as_mut() {
                    job.scanned = Some((files, bytes));
                }
            }
            Event::Progress(progress, current) => {
                if let Some(job) = self.job.as_mut() {
                    job.progress = progress;
                    if !current.is_empty() {
                        job.current = current;
                    }
                }
            }
            Event::BackupDone(result) => {
                self.job = None;
                self.backup = Some(result);
                self.doctor = None;
                return self.reload();
            }
            Event::VerifyDone(result) => {
                self.job = None;
                self.verify = Some((result, Instant::now()));
            }
            Event::RestoreDone(result) => {
                self.job = None;
                self.say(format!(
                    "Restored {} entries to {} in {:.1} s",
                    result.entries,
                    result.target,
                    result.elapsed.as_secs_f64()
                ));
                self.restored = Some(result);
            }
            Event::PruneDone { packs, bytes } => {
                self.job = None;
                self.plan = None;
                self.pruned = Some((packs, bytes));
                self.doctor = None;
                return self.reload();
            }
            Event::Copied(tool) => self.say(match tool {
                Some(tool) => format!("Restore command copied ({tool})."),
                None => {
                    "Restore command sent to the terminal clipboard (not every terminal takes it)."
                        .to_string()
                }
            }),
            Event::UnlockDone => {
                self.job = None;
                self.error = None;
                self.say("No stale lock remains.");
            }
            Event::Cancelled => {
                let what = self.job.take().map(|j| j.action);
                self.say(match what {
                    Some(Action::Backup(_)) => "Backup cancelled. No snapshot was saved.",
                    Some(Action::Restore { .. }) => {
                        "Restore cancelled. The target holds only part of the files."
                    }
                    _ => "Cancelled.",
                });
            }
            Event::Failed(error) => {
                if error.action.is_job() {
                    self.job = None;
                } else {
                    self.loading = false;
                }
                if !self.loaded {
                    self.exit_code = error.code;
                }
                if !matches!(self.mode, Mode::QuitConfirm | Mode::Help) {
                    self.mode = Mode::Normal;
                }
                self.tab = error.action.tab();
                self.error = Some(error);
            }
        }
        Effect::None
    }

    /// Re-read the snapshot list without showing the startup screen.
    fn reload(&mut self) -> Effect {
        Effect::Run(Action::Load)
    }

    fn quit(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.should_quit = true;
    }

    fn ask_quit(&mut self) {
        if self.job.is_some() {
            self.quit_return = self.mode;
            self.confirm_yes = false;
            self.mode = Mode::QuitConfirm;
        } else {
            self.quit();
        }
    }

    pub fn on_key(&mut self, key: Key) -> Effect {
        self.notice = None;
        match key {
            Key::Interrupt if self.mode == Mode::QuitConfirm => {
                self.quit();
                return Effect::None;
            }
            Key::Interrupt => {
                self.ask_quit();
                return Effect::None;
            }
            _ => {}
        }
        match self.mode {
            Mode::Startup => {
                if matches!(key, Key::Back | Key::Char('q')) {
                    self.quit();
                }
                Effect::None
            }
            Mode::Help => {
                if matches!(key, Key::Back | Key::Char('?' | 'q') | Key::Enter) {
                    self.mode = self.help_return;
                }
                Effect::None
            }
            Mode::Filter => self.on_filter_key(key),
            Mode::RestoreTarget | Mode::PruneType | Mode::SourceInput => self.on_prompt_key(key),
            Mode::RestoreConfirm | Mode::UnlockConfirm | Mode::QuitConfirm => {
                self.on_confirm_key(key)
            }
            Mode::Detail => self.on_detail_key(key),
            Mode::Normal => self.on_normal_key(key),
        }
    }

    fn move_selection(&mut self, key: Key) {
        let last = self.filtered().len().saturating_sub(1);
        let now = self.selected as isize;
        let next = match key {
            Key::Up | Key::Char('k') => now - 1,
            Key::Down | Key::Char('j') => now + 1,
            Key::PageUp => now - PAGE,
            Key::PageDown => now + PAGE,
            Key::Home => 0,
            Key::End => last as isize,
            _ => now,
        };
        self.selected = next.clamp(0, last as isize) as usize;
    }

    fn on_filter_key(&mut self, key: Key) -> Effect {
        match key {
            Key::Back => {
                self.filter.clear();
                self.selected = 0;
                self.mode = Mode::Normal;
            }
            Key::Enter => self.mode = Mode::Normal,
            Key::Backspace => {
                self.filter.pop();
                self.selected = 0;
            }
            Key::ClearLine => {
                self.filter.clear();
                self.selected = 0;
            }
            Key::Char(c) => {
                self.filter.push(c);
                self.selected = 0;
            }
            Key::Up | Key::Down | Key::PageUp | Key::PageDown => self.move_selection(key),
            _ => {}
        }
        Effect::None
    }

    fn on_prompt_key(&mut self, key: Key) -> Effect {
        match key {
            Key::Back => self.mode = Mode::Normal,
            Key::Backspace => {
                self.input.pop();
            }
            Key::ClearLine => self.input.clear(),
            Key::Char(c) => self.input.push(c),
            Key::Enter if self.mode == Mode::RestoreTarget => {
                if !self.input.trim().is_empty() {
                    self.confirm_yes = false;
                    self.mode = Mode::RestoreConfirm;
                }
            }
            Key::Enter if self.mode == Mode::SourceInput => {
                let typed = self.input.trim();
                if !typed.is_empty() {
                    self.source = expand_tilde(typed);
                    self.backup = None;
                }
                self.mode = Mode::Normal;
            }
            Key::Enter => {
                self.mode = Mode::Normal;
                if self.input != repo_name(&self.repo_spec) {
                    self.say("The name does not match. Nothing was deleted.");
                } else if let Some(plan) = self.plan.clone() {
                    return self.start(Action::Apply(plan));
                }
            }
            _ => {}
        }
        Effect::None
    }

    fn on_confirm_key(&mut self, key: Key) -> Effect {
        let mode = self.mode;
        let back = match mode {
            Mode::RestoreConfirm => Mode::RestoreTarget,
            Mode::QuitConfirm => self.quit_return,
            _ => Mode::Normal,
        };
        match key {
            Key::Up | Key::Down | Key::Char('j' | 'k') => self.confirm_yes = !self.confirm_yes,
            Key::Back | Key::Char('n') => self.mode = back,
            Key::Enter if !self.confirm_yes => {
                self.mode = if mode == Mode::QuitConfirm {
                    back
                } else {
                    Mode::Normal
                };
            }
            Key::Enter => {
                self.mode = Mode::Normal;
                self.confirm_yes = false;
                match mode {
                    Mode::QuitConfirm => self.quit(),
                    Mode::UnlockConfirm => return self.start(Action::Unlock),
                    _ => {
                        let action = Action::Restore {
                            id: self.restore_id.clone(),
                            target: self.input.trim().to_string(),
                        };
                        return self.start(action);
                    }
                }
            }
            _ => {}
        }
        Effect::None
    }

    fn on_detail_key(&mut self, key: Key) -> Effect {
        let len = self.files.as_ref().map_or(0, |(_, f)| f.len());
        let last = len.saturating_sub(1) as isize;
        let now = self.scroll as isize;
        let next = match key {
            Key::Up | Key::Char('k') => now - 1,
            Key::Down | Key::Char('j') => now + 1,
            Key::PageUp => now - PAGE,
            Key::PageDown => now + PAGE,
            Key::Home => 0,
            Key::End => last,
            Key::Back => {
                self.mode = Mode::Normal;
                self.error = None;
                return Effect::None;
            }
            Key::Char('q') => {
                self.ask_quit();
                return Effect::None;
            }
            Key::Char('r') => return self.restore_prompt(),
            Key::Char('y') => return self.copy_command(),
            _ => now,
        };
        self.scroll = next.clamp(0, last.max(0)) as usize;
        Effect::None
    }

    fn restore_prompt(&mut self) -> Effect {
        if let Some(id) = self.selected_row().map(|r| r.id.clone()) {
            self.restore_id = id;
            self.restored = None;
            self.input.clear();
            self.tab = Tab::Restore;
            self.mode = Mode::RestoreTarget;
        }
        Effect::None
    }

    pub fn restore_command(&self, id: &str) -> String {
        format!(
            "kista restore --repo {} --snapshot {} --target DIR",
            shell_quote(&self.repo_spec),
            id.get(..12).unwrap_or(id)
        )
    }

    fn copy_command(&mut self) -> Effect {
        match self.selected_row().map(|r| r.id.clone()) {
            Some(id) => Effect::Copy(self.restore_command(&id)),
            None => Effect::None,
        }
    }

    fn on_escape(&mut self) -> Effect {
        if self.error.is_some() {
            self.error = None;
            if self.loaded {
                return Effect::None;
            }
            self.quit();
        } else if self.tab == Tab::Snapshots && !self.filter.is_empty() {
            self.filter.clear();
            self.selected = 0;
        } else {
            self.tab = Tab::Snapshots;
            self.confirm_yes = false;
        }
        Effect::None
    }

    fn on_normal_key(&mut self, key: Key) -> Effect {
        // Nothing can be browsed until the repository has opened once.
        if !self.loaded {
            return match key {
                Key::Char('q') | Key::Back => {
                    self.quit();
                    Effect::None
                }
                Key::Char('r') => self.start(Action::Load),
                _ => Effect::None,
            };
        }
        match key {
            Key::Char('q') => self.ask_quit(),
            Key::Char('?') => {
                self.help_return = self.mode;
                self.mode = Mode::Help;
            }
            Key::Char(c @ '1'..='6') => {
                return self.open_tab(Tab::ALL[c as usize - '1' as usize]);
            }
            Key::Left | Key::Right => {
                let step = if key == Key::Right { 1 } else { 5 };
                return self.open_tab(Tab::ALL[(self.tab.index() + step) % 6]);
            }
            Key::Char('b') => return self.open_tab(Tab::Backup),
            Key::Char('v') => return self.open_tab(Tab::Verify),
            Key::Char('p') => return self.open_tab(Tab::Prune),
            Key::Char('e') if self.tab == Tab::Backup && self.job.is_none() => {
                self.error = None;
                self.input = self.source.display().to_string();
                self.mode = Mode::SourceInput;
            }
            Key::Char('u') => {
                if self.job.is_none() {
                    self.confirm_yes = false;
                    self.mode = Mode::UnlockConfirm;
                }
            }
            Key::Back => return self.on_escape(),
            Key::Char('r') => {
                if let Some(action) = self.error.as_ref().map(|e| e.action.clone()) {
                    return self.start(action);
                }
                if self.tab == Tab::Snapshots || self.tab == Tab::Restore {
                    return self.restore_prompt();
                }
            }
            Key::Char('y') if self.tab == Tab::Snapshots || self.tab == Tab::Restore => {
                return self.copy_command()
            }
            Key::Char('/') if self.tab == Tab::Snapshots => self.mode = Mode::Filter,
            Key::Enter => return self.on_enter(),
            _ if self.tab == Tab::Snapshots || self.tab == Tab::Restore => self.move_selection(key),
            Key::Up | Key::Down | Key::Char('j' | 'k') if self.can_prune() => {
                self.confirm_yes = !self.confirm_yes;
            }
            _ => {}
        }
        Effect::None
    }

    /// The prune menu is on screen.
    pub fn can_prune(&self) -> bool {
        self.tab == Tab::Prune
            && self.job.is_none()
            && self.error.is_none()
            && self.plan.as_ref().is_some_and(|p| p.unreferenced > 0)
    }

    fn on_enter(&mut self) -> Effect {
        if self.error.is_some() {
            return Effect::None;
        }
        match self.tab {
            Tab::Snapshots => {
                if let Some(id) = self.selected_row().map(|r| r.id.clone()) {
                    self.mode = Mode::Detail;
                    self.scroll = 0;
                    self.files = None;
                    return self.start(Action::Files(id));
                }
            }
            Tab::Backup if self.job.is_none() => {
                return self.start(Action::Backup(self.source.clone()))
            }
            Tab::Restore if self.job.is_none() => return self.restore_prompt(),
            Tab::Verify if self.job.is_none() => return self.start(Action::Verify),
            Tab::Doctor if self.job.is_none() => return self.start(Action::Doctor),
            Tab::Prune if self.can_prune() => {
                if self.confirm_yes {
                    self.confirm_yes = false;
                    self.input.clear();
                    self.mode = Mode::PruneType;
                } else {
                    self.tab = Tab::Snapshots;
                }
            }
            _ => {}
        }
        Effect::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded() -> AppState {
        let mut s = AppState::new("/srv/prod-host1".into(), "/data".into());
        let row = |id: &str, at| SnapshotRow {
            id: id.to_string(),
            created_at_ns: at,
            host: "h".into(),
            ..SnapshotRow::default()
        };
        s.on_event(Event::Loaded(Overview {
            rows: vec![row("aaaaaaaaaaaaaaaa", 1), row("bbbbbbbbbbbbbbbb", 2)],
            stored_bytes: None,
        }));
        s
    }

    fn keys(s: &mut AppState, list: &[Key]) -> Effect {
        list.iter().fold(Effect::None, |_, k| s.on_key(*k))
    }

    fn plan() -> PrunePlan {
        PrunePlan {
            unreferenced: 3,
            ..PrunePlan::default()
        }
    }

    #[test]
    fn newest_first_and_selection_stays_in_range() {
        let mut s = loaded();
        assert_eq!(s.selected_row().unwrap().id, "bbbbbbbbbbbbbbbb");
        keys(&mut s, &[Key::Down, Key::Down, Key::Down]);
        assert_eq!(s.selected, 1);
        keys(&mut s, &[Key::Char('/'), Key::Char('b'), Key::Enter]);
        assert_eq!(s.filtered().len(), 1);
        keys(&mut s, &[Key::Back]);
        assert_eq!(s.filtered().len(), 2);
    }

    #[test]
    fn prune_defaults_to_no_and_needs_the_name() {
        let mut s = loaded();
        assert_eq!(s.on_key(Key::Char('5')), Effect::Run(Action::Plan));
        s.on_event(Event::Plan(plan()));
        assert_eq!(s.on_key(Key::Enter), Effect::None);
        assert_eq!(s.tab, Tab::Snapshots);

        s.on_key(Key::Char('5'));
        s.on_event(Event::Plan(plan()));
        keys(&mut s, &[Key::Down, Key::Enter]);
        assert_eq!(s.mode, Mode::PruneType);
        keys(&mut s, &[Key::Char('x'), Key::Enter]);
        assert!(s.job.is_none());

        keys(&mut s, &[Key::Down, Key::Enter]);
        for c in "prod-host1".chars() {
            s.on_key(Key::Char(c));
        }
        assert_eq!(s.on_key(Key::Enter), Effect::Run(Action::Apply(plan())));
    }

    #[test]
    fn quit_during_a_job_asks_and_keeps_running_by_default() {
        let mut s = loaded();
        s.on_key(Key::Char('2'));
        assert_eq!(
            s.on_key(Key::Enter),
            Effect::Run(Action::Backup("/data".into()))
        );
        s.on_key(Key::Char('q'));
        assert_eq!(s.mode, Mode::QuitConfirm);
        s.on_key(Key::Enter);
        assert!(!s.should_quit && s.job.is_some());
        keys(&mut s, &[Key::Interrupt, Key::Interrupt]);
        assert!(s.should_quit);
        assert!(s.cancel.load(Ordering::SeqCst));
    }

    #[test]
    fn only_one_job_runs_at_a_time() {
        let mut s = loaded();
        keys(&mut s, &[Key::Char('2'), Key::Enter]);
        s.on_key(Key::Char('3'));
        assert_eq!(s.on_key(Key::Enter), Effect::None);
        assert_eq!(
            s.job.as_ref().unwrap().action,
            Action::Backup("/data".into())
        );
        keys(
            &mut s,
            &[Key::Char('1'), Key::Char('r'), Key::Char('x'), Key::Enter],
        );
        assert_eq!(keys(&mut s, &[Key::Down, Key::Enter]), Effect::None);
        assert_eq!(
            s.job.as_ref().unwrap().action,
            Action::Backup("/data".into())
        );
    }

    #[test]
    fn restore_is_confirmed_and_retry_repeats_the_same_restore() {
        let mut s = loaded();
        keys(
            &mut s,
            &[Key::Char('r'), Key::Char('/'), Key::Char('o'), Key::Enter],
        );
        assert_eq!(s.mode, Mode::RestoreConfirm);
        let action = Action::Restore {
            id: "bbbbbbbbbbbbbbbb".into(),
            target: "/o".into(),
        };
        assert_eq!(
            keys(&mut s, &[Key::Down, Key::Enter]),
            Effect::Run(action.clone())
        );
        s.on_event(Event::Failed(ErrorInfo {
            action: action.clone(),
            message: "locked".into(),
            hint: None,
            code: 4,
            holder: None,
        }));
        assert!(s.job.is_none());
        assert_eq!(s.on_key(Key::Char('r')), Effect::Run(action));
    }

    #[test]
    fn a_failed_first_load_only_allows_retry_or_quit() {
        let mut s = AppState::new("/r".into(), "/d".into());
        s.on_event(Event::Failed(ErrorInfo {
            action: Action::Load,
            message: "authentication failed".into(),
            hint: None,
            code: 6,
            holder: None,
        }));
        assert_eq!(s.on_key(Key::Char('2')), Effect::None);
        assert_eq!(s.on_key(Key::Char('r')), Effect::Run(Action::Load));
        s.on_key(Key::Char('q'));
        assert!(s.should_quit);
        assert_eq!(s.exit_code, 6);
    }

    #[test]
    fn the_backup_source_can_be_changed() {
        let mut s = loaded();
        keys(&mut s, &[Key::Char('2'), Key::Char('e'), Key::ClearLine]);
        for c in "/etc".chars() {
            s.on_key(Key::Char(c));
        }
        keys(&mut s, &[Key::Enter]);
        assert_eq!(s.mode, Mode::Normal);
        assert_eq!(
            s.on_key(Key::Enter),
            Effect::Run(Action::Backup("/etc".into()))
        );
    }

    #[test]
    fn copy_quotes_the_repository() {
        let mut s = loaded();
        s.repo_spec = "/my repo".into();
        let Effect::Copy(cmd) = s.on_key(Key::Char('y')) else {
            panic!("expected copy");
        };
        assert_eq!(
            cmd,
            "kista restore --repo '/my repo' --snapshot bbbbbbbbbbbb --target DIR"
        );
    }
}
