//! The full-screen interface: terminal setup and restore, the event loop, and worker threads.

pub mod app;
mod clipboard;
pub mod keys;
pub mod symbols;
pub mod theme;
mod views;
mod worker;

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crossterm::event::{self, Event as TermEvent};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

use crate::output::{Fail, EXIT_OK};
use crate::repo::{self, Credential, KistaConfig};
use app::{Action, AppState, Effect};
use symbols::Symbols;
use theme::Theme;

pub(crate) struct Launch {
    pub spec: String,
    pub credential: Credential,
    pub cfg: Option<KistaConfig>,
    pub source: Option<PathBuf>,
    pub theme: Theme,
    pub sym: Symbols,
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
}

/// Restores the terminal on every way out of `run`, including `?`.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let guard = Self;
        execute!(io::stdout(), EnterAlternateScreen, crossterm::cursor::Hide)?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

pub(crate) fn run(launch: Launch) -> Result<u8, Fail> {
    repo::parse_repo_uri(&launch.spec).map_err(Fail::usage)?;
    let source = launch
        .source
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut state = AppState::new(launch.spec.clone(), source.clone());

    // In raw mode Ctrl+C arrives as a key; these cover `kill` and a closed terminal.
    let signalled = Arc::new(AtomicBool::new(false));
    for signal in [SIGTERM, SIGHUP, SIGINT, SIGQUIT] {
        signal_hook::flag::register(signal, Arc::clone(&signalled))
            .map_err(|e| Fail::fatal(format!("cannot install signal handler: {e}")))?;
    }

    let failed = |e: io::Error| Fail::fatal(format!("terminal error: {e}"));
    let guard = TerminalGuard::enter().map_err(failed)?;
    let main_thread = std::thread::current().id();
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // A panicking worker is reported on screen; only a UI panic leaves the screen.
        if std::thread::current().id() == main_thread {
            restore_terminal();
            previous_hook(info);
        }
    }));
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout())).map_err(failed)?;

    let (tx, rx) = mpsc::channel();
    let ctx = Arc::new(worker::WorkerCtx {
        spec: launch.spec,
        cfg: launch.cfg,
        credential: launch.credential,
        cancel: Arc::clone(&state.cancel),
        tx,
    });
    worker::watch_lock(ctx.spec.clone(), ctx.cfg.clone(), ctx.tx.clone());

    let mut job: Option<JoinHandle<()>> = None;
    let perform = |effect: Effect, job: &mut Option<JoinHandle<()>>| match effect {
        Effect::None => {}
        Effect::Run(action) => {
            let is_job = action.is_job();
            let handle = worker::spawn(Arc::clone(&ctx), action);
            if is_job {
                *job = Some(handle);
            }
        }
        Effect::Copy(text) => clipboard::copy(text, ctx.tx.clone()),
    };
    perform(Effect::Run(Action::Load), &mut job);
    let symbols = launch.sym;
    let theme = launch.theme;

    while !state.should_quit && !signalled.load(Ordering::SeqCst) {
        while let Ok(message) = rx.try_recv() {
            let effect = state.on_event(message);
            perform(effect, &mut job);
        }
        if state
            .notice
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() > Duration::from_secs(5))
        {
            state.notice = None;
        }
        terminal
            .draw(|frame| views::render(frame, &state, &theme, &symbols))
            .map_err(failed)?;

        let wait = Duration::from_millis(if state.is_busy() { 80 } else { 250 });
        if event::poll(wait).map_err(failed)? {
            if let TermEvent::Key(key) = event::read().map_err(failed)? {
                if let Some(key) = keys::map(key) {
                    let effect = state.on_key(key);
                    perform(effect, &mut job);
                }
            }
        }
        if state.is_busy() {
            state.tick = state.tick.wrapping_add(1);
        }
    }

    // Let the running job reach its next cancellation point before the process ends.
    state.cancel.store(true, Ordering::SeqCst);
    drop(terminal);
    drop(guard);
    if let Some(handle) = job {
        if !handle.is_finished() {
            crate::output::eline("Stopping the running job...");
        }
        let _ = handle.join();
    }
    Ok(if signalled.load(Ordering::SeqCst) {
        crate::output::EXIT_FATAL
    } else if state.exit_code != 0 {
        state.exit_code
    } else {
        EXIT_OK
    })
}
