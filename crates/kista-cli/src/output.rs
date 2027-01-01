//! Plain-CLI output: exit codes, errors with a next step, JSON envelopes, the progress line and
//! prompts. Results go to stdout; warnings, errors, prompts and progress go to stderr.

use std::cell::Cell;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use kista_backend::BackendError;
use kista_repo::{Observer, Phase, RepoError, Update};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::repo::{locked_by, remote_holder, LockHolder};
use crate::ui::symbols::{clean, display_width, format_bytes_iec, format_count, Symbols};
use crate::ui::theme::{Role, Theme};

pub const EXIT_OK: u8 = 0;
pub const EXIT_FATAL: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_PARTIAL: u8 = 3;
pub const EXIT_LOCK_BUSY: u8 = 4;
pub const EXIT_VERIFY_FAIL: u8 = 5;
pub const EXIT_AUTH_FAIL: u8 = 6;
pub const EXIT_NO_SPACE: u8 = 7;
pub const EXIT_HOOK_FAIL: u8 = 8;

pub const SCHEMA_VERSION: u32 = 1;

pub fn exit_name(code: u8) -> &'static str {
    match code {
        EXIT_OK => "EXIT_OK",
        EXIT_USAGE => "EXIT_USAGE",
        EXIT_PARTIAL => "EXIT_PARTIAL",
        EXIT_LOCK_BUSY => "EXIT_LOCK_BUSY",
        EXIT_VERIFY_FAIL => "EXIT_VERIFY_FAIL",
        EXIT_AUTH_FAIL => "EXIT_AUTH_FAIL",
        EXIT_NO_SPACE => "EXIT_NO_SPACE",
        EXIT_HOOK_FAIL => "EXIT_HOOK_FAIL",
        _ => "EXIT_FATAL",
    }
}

/// A failure: what happened, and what to do next.
#[derive(Debug, Clone)]
pub struct Fail {
    pub code: u8,
    pub message: String,
    pub hint: Option<String>,
    /// Who holds the lock, when `code` is "locked".
    pub holder: Option<Box<LockHolder>>,
}

impl Fail {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            holder: None,
        }
    }
    pub fn fatal(message: impl Into<String>) -> Self {
        Self::new(EXIT_FATAL, message)
    }
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(EXIT_USAGE, message)
    }
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl From<RepoError> for Fail {
    fn from(e: RepoError) -> Self {
        if let RepoError::LockBusy(lock) = &e {
            return locked_by(Some(remote_holder(lock)));
        }
        // Plain commands cancel only when their remote lease is lost.
        if matches!(e, RepoError::Cancelled) {
            return Self::new(EXIT_LOCK_BUSY, "The repository lock was lost")
                .hint("Nothing was committed. Run the command again.");
        }
        let (code, hint) = match &e {
            RepoError::AuthFailed | RepoError::Crypto(_) => (
                EXIT_AUTH_FAIL,
                Some("Check the passphrase, or use --recovery-key-file."),
            ),
            RepoError::CorruptPack(_) | RepoError::MissingChunk(_) => (
                EXIT_VERIFY_FAIL,
                Some("Run kista verify to see what is damaged."),
            ),
            RepoError::NotInitialized => (
                EXIT_FATAL,
                Some("Check the --repo path, or create one with kista init."),
            ),
            RepoError::SnapshotNotFound(_) => {
                (EXIT_FATAL, Some("Run kista snapshots to list IDs."))
            }
            RepoError::UnsafeReclaim(_) => (EXIT_FATAL, Some("Nothing was deleted.")),
            RepoError::Backend(BackendError::PermissionDenied(_)) => (
                EXIT_FATAL,
                Some("Check repository file ownership/permissions (if a prior backup ran with sudo, run: sudo chown -R \"$(id -un):$(id -gn)\" <repo>)."),
            ),
            RepoError::Backend(BackendError::NoSpace(_)) => (
                EXIT_NO_SPACE,
                Some("Free space on the destination or adjust excludes, then retry."),
            ),
            _ => (EXIT_FATAL, None),
        };
        Self {
            code,
            message: e.to_string(),
            hint: hint.map(str::to_string),
            holder: None,
        }
    }
}

/// `println!` that does not panic when the reader goes away (`kista snapshots | head`).
pub fn out(line: impl AsRef<str>) {
    let _ = writeln!(io::stdout().lock(), "{}", line.as_ref());
}

pub fn eline(line: impl AsRef<str>) {
    let _ = writeln!(io::stderr().lock(), "{}", line.as_ref());
}

#[derive(Serialize)]
struct JsonEnvelope<T: Serialize> {
    schema_version: u32,
    ok: bool,
    data: T,
}

pub struct Ui {
    pub json: bool,
    /// Styling for stdout.
    pub theme: Theme,
    /// Styling for stderr.
    pub err_theme: Theme,
    pub sym: Symbols,
}

impl Ui {
    pub fn emit_json<T: Serialize>(&self, ok: bool, data: T) {
        let env = JsonEnvelope {
            schema_version: SCHEMA_VERSION,
            ok,
            data,
        };
        if let Ok(s) = serde_json::to_string_pretty(&env) {
            out(s);
        }
    }

    /// `✓ message` on stdout.
    pub fn ok(&self, msg: &str) {
        out(format!(
            "{} {msg}",
            self.theme.paint(self.sym.ok, Role::Success)
        ));
    }

    /// `⚠ message` on stdout: part of the result, not a diagnostic.
    pub fn caution(&self, msg: &str) {
        out(format!(
            "{} {msg}",
            self.theme.paint(self.sym.warn, Role::Warning)
        ));
    }

    pub fn detail(&self, msg: &str) {
        out(format!("  {msg}"));
    }

    pub fn note(&self, msg: &str) {
        out(format!("  {}", self.theme.paint(msg, Role::Muted)));
    }

    pub fn warn(&self, msg: &str) {
        eline(format!(
            "{} {msg}",
            self.err_theme.paint(self.sym.warn, Role::Warning)
        ));
    }

    pub fn fail(&self, f: &Fail) {
        if self.json {
            self.emit_json(
                false,
                serde_json::json!({
                    "error": {
                        "code": f.code,
                        "name": exit_name(f.code),
                        "message": f.message,
                        "hint": f.hint,
                    }
                }),
            );
            return;
        }
        eline(format!(
            "{} {}",
            self.err_theme.paint(self.sym.err, Role::Danger),
            clean(&f.message)
        ));
        if let Some(ref hint) = f.hint {
            eline(format!("  {hint}"));
        }
    }

    /// A progress line that also stops the work once `lost` turns true.
    pub fn progress(&self, total: Option<u64>, lost: Arc<AtomicBool>) -> CliProgress<'_> {
        CliProgress {
            ui: self,
            lost,
            total,
            enabled: !self.json && self.err_theme.attrs && io::stderr().is_terminal(),
            last: Cell::new(None),
            tick: Cell::new(0),
        }
    }
}

pub fn phase_label(phase: Phase) -> &'static str {
    match phase {
        Phase::Estimate => "Estimating",
        Phase::Pack => "Packing",
        Phase::Commit => "Saving snapshot",
        Phase::Restore => "Restoring",
        Phase::Packs => "Checking packs",
        Phase::Chunks => "Checking chunks",
    }
}

/// One self-redrawing line on stderr; cleared when dropped.
pub struct CliProgress<'a> {
    ui: &'a Ui,
    total: Option<u64>,
    lost: Arc<AtomicBool>,
    pub enabled: bool,
    last: Cell<Option<(Instant, Phase)>>,
    tick: Cell<usize>,
}

impl Observer for CliProgress<'_> {
    fn is_cancelled(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    fn progress(&self, u: Update<'_>) {
        if !self.enabled {
            return;
        }
        if let Some((at, phase)) = self.last.get() {
            if phase == u.phase && at.elapsed() < Duration::from_millis(100) {
                return;
            }
        }
        self.last.set(Some((Instant::now(), u.phase)));
        self.tick.set(self.tick.get() + 1);

        let sym = &self.ui.sym;
        let theme = &self.ui.err_theme;
        let cols = crossterm::terminal::size().map(|(c, _)| c).unwrap_or(80) as usize;
        let head = format!("{:<15}", phase_label(u.phase));
        let mut line = format!(
            "{} {head}",
            theme.paint(sym.spinner_frame(self.tick.get()), Role::Accent)
        );
        let total = u.total.or(self.total).filter(|t| *t > 0);
        let amount = match (u.phase, total) {
            (Phase::Packs | Phase::Chunks, Some(t)) => {
                format!("{} / {}", format_count(u.done), format_count(t))
            }
            (_, Some(t)) => format!(
                "{} / {}",
                format_bytes_iec(u.done.min(t)),
                format_bytes_iec(t)
            ),
            (_, None) => format_bytes_iec(u.done),
        };
        let fixed = 2 + display_width(&head) + 8 + display_width(&amount);
        if let Some(t) = total {
            let ratio = (u.done as f64 / t as f64).clamp(0.0, 1.0);
            let width = cols.saturating_sub(fixed + 2).min(30);
            if width >= 10 {
                let (filled, empty) = sym.progress_bar(width, ratio);
                line.push_str(&format!(
                    " {}{}",
                    theme.paint(&filled, Role::Accent),
                    theme.paint(&empty, Role::Muted)
                ));
            }
            line.push_str(&format!(" {:>3}%", (ratio * 100.0) as u64));
        }
        // Never let the line wrap: `\r` could not clear it again.
        if fixed < cols {
            line.push_str(&format!("  {amount}"));
        }
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r\x1b[2K{line}");
        let _ = err.flush();
    }
}

impl Drop for CliProgress<'_> {
    fn drop(&mut self) {
        if self.last.get().is_some() {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}

/// Whether there is a person to ask.
pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

pub fn ask(prompt: &str) -> io::Result<String> {
    let mut err = io::stderr().lock();
    write!(err, "{prompt}")?;
    err.flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// Read a line without echoing it.
pub fn prompt_hidden(prompt: &str) -> io::Result<Zeroizing<String>> {
    {
        let mut err = io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
    }
    crossterm::terminal::enable_raw_mode()?;
    let result = read_hidden_line();
    let _ = crossterm::terminal::disable_raw_mode();
    eline("");
    result
}

fn read_hidden_line() -> io::Result<Zeroizing<String>> {
    // Reserved up front so that growing does not leave copies behind.
    let mut value = Zeroizing::new(String::with_capacity(1024));
    let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "cancelled");
    loop {
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Enter => return Ok(value),
            KeyCode::Char('j' | 'm') if ctrl => return Ok(value),
            KeyCode::Esc => return Err(cancelled()),
            KeyCode::Char('c' | 'd') if ctrl => return Err(cancelled()),
            KeyCode::Char('u') if ctrl => value.clear(),
            KeyCode::Char(c) if !ctrl => value.push(c),
            KeyCode::Backspace => {
                value.pop();
            }
            _ => {}
        }
    }
}
