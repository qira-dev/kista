//! Frames drawn into a `TestBackend`: layout rules from the design guide.

use std::time::{Duration, Instant};

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use super::render;
use crate::ui::app::{
    Action, AppState, ErrorInfo, Event, Key, Overview, Progress, PrunePlan, SnapshotRow,
};
use crate::ui::symbols::Symbols;
use crate::ui::theme::{ColorEnv, Theme, ThemeName};

fn draw_with(state: &AppState, width: u16, height: u16, sym: &Symbols) -> Vec<String> {
    let env = ColorEnv {
        term: Some("xterm".to_string()),
        ..ColorEnv::default()
    };
    let theme = Theme::resolve(ThemeName::Ansi, None, None, &env, true);
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    terminal
        .draw(|frame| render(frame, state, &theme, sym))
        .expect("draw");
    let buffer = terminal.backend().buffer().clone();
    (0..height)
        .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
        .collect()
}

fn draw(state: &AppState, width: u16, height: u16) -> String {
    draw_with(state, width, height, &Symbols::unicode()).join("\n")
}

fn loaded(rows: usize) -> AppState {
    let mut state = AppState::new("/srv/prod-host1".into(), "/data".into());
    let rows = (0..rows)
        .map(|i| SnapshotRow {
            id: format!("{i:08x}aaaaaaaa"),
            created_at_ns: i as i64 + 1,
            host: "prod-host1".into(),
            source_root: "/srv/data".into(),
            files: 18_402,
            logical_bytes: 553_750_000,
            chunks: 24_310,
            warnings: u64::from(i == 0),
            stats: None,
        })
        .collect();
    state.on_event(Event::Loaded(Overview {
        rows,
        stored_bytes: Some(268_435_456),
    }));
    state
}

fn locked_error() -> Event {
    Event::Failed(ErrorInfo {
        action: Action::Verify,
        message: "The repository is locked by another process".into(),
        hint: None,
        code: 4,
        holder: None,
    })
}

#[test]
fn home_has_header_rules_table_and_hints_at_80x24() {
    let state = loaded(2);
    let lines = draw_with(&state, 80, 24, &Symbols::unicode());
    assert!(lines[0].starts_with(" kista  /srv/prod-host1"));
    assert!(
        lines[1].contains("1 Snapshots")
            && lines[1].contains("3 Restore")
            && lines[1].contains("6 Doctor")
    );
    assert!(lines[2].chars().all(|c| c == '─'));
    assert!(lines[22].chars().all(|c| c == '─'));
    assert!(lines[23].contains("q quit"));
    let all = lines.join("\n");
    assert!(all.contains("2 snapshots · 256.0 MiB stored"));
    assert!(all.contains("❯ 00000001"));
    assert!(all.contains("⚠ 1 warn"));
}

#[test]
fn wide_screens_move_the_detail_to_a_side_pane() {
    let screen = draw(&loaded(3), 120, 30);
    assert!(screen.contains('│'));
    assert!(screen.contains("paths"));
    assert!(screen.contains("--snapshot 00000002 --target DIR"));
}

#[test]
fn a_long_list_keeps_the_selection_visible() {
    let mut state = loaded(40);
    state.on_key(Key::End);
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("❯ 00000000"));
    assert!(screen.contains("of 40"));
}

#[test]
fn small_terminal_and_empty_repository_say_what_to_do() {
    assert!(draw(&loaded(1), 60, 20).contains("Terminal too small: need 80×24"));
    assert!(draw(&loaded(0), 80, 24).contains("No snapshots yet. Press b to create the first one."));
}

#[test]
fn startup_appears_only_after_a_slow_load() {
    let mut state = AppState::new("/r".into(), "/d".into());
    assert!(!draw(&state, 80, 24).contains("Ctrl+C cancel"));
    state.opened_at = Instant::now() - Duration::from_secs(1);
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("Ctrl+C cancel"));
    assert!(screen.contains("Opening the repository"));
}

#[test]
fn locked_repository_shows_next_step_and_exit_code() {
    let mut state = loaded(2);
    state.on_event(locked_error());
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("Verify did not start: the repository is locked"));
    assert!(screen.contains("kista unlock --stale --repo /srv/prod-host1"));
    assert!(screen.contains("exit code 4 · EXIT_LOCK_BUSY"));
}

#[test]
fn backup_shows_a_percentage_only_when_the_total_is_known() {
    let mut state = loaded(2);
    state.on_key(Key::Char('2'));
    state.on_key(Key::Enter);
    assert!(!draw(&state, 80, 24).contains('%'));
    state.on_event(Event::Scanned {
        files: 10,
        bytes: 1000,
    });
    state.on_event(Event::Phase(1));
    state.on_event(Event::Progress(
        Progress {
            done: 500,
            files: 5,
            ..Progress::default()
        },
        "uploads/report.pdf".into(),
    ));
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("50%"));
    assert!(screen.contains("5 of 10 files"));
    assert!(screen.contains("No snapshot is saved until the last step finishes."));
    state.on_event(Event::Cancelled);
    assert!(draw(&state, 80, 24).contains("Backup cancelled. No snapshot was saved."));
}

#[test]
fn prune_defaults_to_no_and_reports_the_result() {
    let mut state = loaded(2);
    state.on_key(Key::Char('5'));
    state.on_event(Event::Plan(PrunePlan {
        grace_hours: 48,
        unreferenced: 3,
        ..PrunePlan::default()
    }));
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("❯  No, keep everything"));
    assert!(screen.contains("This cannot be undone."));
    state.on_event(Event::PruneDone {
        packs: 3,
        bytes: 2048,
    });
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("Deleted 3 packs · reclaimed 2.0 KiB"));
    assert!(!screen.contains("Computing"));
}

#[test]
fn an_unchecked_lock_is_never_reported_as_free() {
    let mut state = loaded(1);
    state.on_key(Key::Char('6'));
    state.on_event(Event::Doctor(Default::default()));
    let screen = draw(&state, 80, 24);
    assert!(screen.contains("not checked (remote repository)"));
    assert!(!screen.contains("no locks"));
}

#[test]
fn ascii_locale_draws_only_ascii() {
    let sym = Symbols::ascii();
    let mut state = loaded(2);
    let mut frames = vec![draw_with(&state, 80, 24, &sym)];
    state.on_key(Key::Char('?'));
    frames.push(draw_with(&state, 80, 24, &sym));
    state.on_key(Key::Back);
    state.on_event(locked_error());
    frames.push(draw_with(&state, 80, 24, &sym));
    for line in frames.concat() {
        assert!(line.is_ascii(), "{line}");
    }
}

#[test]
fn every_tab_survives_resizing() {
    let mut state = loaded(30);
    for key in ['1', '2', '3', '4', '5', '6', '?'] {
        state.on_key(Key::Char(key));
        for (width, height) in [(80, 24), (81, 25), (119, 24), (120, 30), (300, 90), (1, 1)] {
            draw(&state, width, height);
        }
    }
}
