//! `view(&State, &Theme)`: rows 0 repository, 1 tabs, 2 rule, body, rule, key hints.

mod doctor;
mod error;
mod jobs;
mod prune;
mod snapshots;
mod startup;

#[cfg(test)]
mod tests;

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use crate::repo::repo_name;
use crate::ui::app::{AppState, Mode, Tab};
use crate::ui::symbols::{clean, display_width, truncate_middle, Symbols};
use crate::ui::theme::Theme;

pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 24;

/// What every view needs to draw.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub state: &'a AppState,
    pub theme: &'a Theme,
    pub sym: &'a Symbols,
}

impl View<'_> {
    pub fn spinner(&self) -> Span<'static> {
        Span::styled(self.sym.spinner_frame(self.state.tick), self.theme.accent())
    }

    pub fn muted(&self, text: impl Into<String>) -> Span<'static> {
        Span::styled(text.into(), self.theme.muted())
    }

    pub fn bold(&self, text: impl Into<String>) -> Span<'static> {
        Span::styled(text.into(), self.theme.bold())
    }

    pub fn ok(&self) -> Span<'static> {
        Span::styled(self.sym.ok, self.theme.success())
    }

    pub fn warn(&self) -> Span<'static> {
        Span::styled(self.sym.warn, self.theme.warning())
    }

    pub fn err(&self) -> Span<'static> {
        Span::styled(self.sym.err, self.theme.danger())
    }

    /// `   label       value`
    pub fn field(&self, label: &str, value: impl Into<String>) -> Line<'static> {
        Line::from(vec![
            self.muted(format!("   {label:<12}")),
            Span::raw(value.into()),
        ])
    }

    /// ` text ▏` with the terminal cursor after it.
    pub fn input(&self, frame: &mut Frame, area: Rect, row: u16, label: &str) {
        let room = (area.width as usize).saturating_sub(display_width(label) + 6);
        let mut shown = self.state.input.clone();
        while display_width(&shown) > room {
            shown.remove(0);
        }
        let line = Line::from(vec![
            self.muted(format!("   {label} ")),
            Span::raw(shown.clone()),
        ]);
        let y = area.y + row;
        if y < area.bottom() {
            frame.render_widget(Paragraph::new(line), Rect::new(area.x, y, area.width, 1));
            let x = area.x + (display_width(label) + 4 + display_width(&shown)) as u16;
            frame.set_cursor_position((x.min(area.right().saturating_sub(1)), y));
        }
    }

    /// Two choices; the safe one comes first and is the default.
    pub fn choices(&self, no: &str, yes: &str) -> Vec<Line<'static>> {
        [(no, !self.state.confirm_yes), (yes, self.state.confirm_yes)]
            .into_iter()
            .map(|(label, on)| {
                let (marker, style) = if on {
                    (self.sym.cursor, self.theme.selected())
                } else {
                    (" ", self.theme.text())
                };
                Line::from(vec![
                    Span::raw(" "),
                    Span::styled(marker.to_string(), self.theme.accent()),
                    Span::raw(" "),
                    Span::styled(format!(" {label} "), style),
                ])
            })
            .collect()
    }
}

pub fn paragraph(frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>) {
    frame.render_widget(Paragraph::new(lines), area);
}

pub fn render(frame: &mut Frame, state: &AppState, theme: &Theme, sym: &Symbols) {
    let area = frame.area();
    let view = View { state, theme, sym };
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let text = format!(
            "Terminal too small: need {MIN_WIDTH}{x}{MIN_HEIGHT}, have {}{x}{}. q to quit.",
            area.width,
            area.height,
            x = sym.times,
        );
        frame.render_widget(
            Paragraph::new(text).wrap(ratatui::widgets::Wrap { trim: true }),
            area,
        );
        return;
    }
    if state.mode == Mode::Startup {
        startup::render(&view, frame, area);
        return;
    }

    header(&view, frame, area);
    let body = Rect::new(0, 3, area.width, area.height - 5);
    match state.mode {
        Mode::Help => help(&view, frame, body),
        Mode::QuitConfirm => quit_confirm(&view, frame, body),
        Mode::UnlockConfirm => unlock_confirm(&view, frame, body),
        _ if state.error.is_some() => error::render(&view, frame, body),
        _ => match state.tab {
            Tab::Snapshots => snapshots::render(&view, frame, body),
            Tab::Backup => jobs::backup(&view, frame, body),
            Tab::Restore => jobs::restore(&view, frame, body),
            Tab::Verify => jobs::verify(&view, frame, body),
            Tab::Prune => prune::render(&view, frame, body),
            Tab::Doctor => doctor::render(&view, frame, body),
        },
    }
    if let Some((notice, _)) = &state.notice {
        let y = area.height - 3;
        let text = truncate_middle(&clean(notice), area.width as usize - 2, sym);
        let line = Line::from(format!(" {text}"));
        frame.render_widget(ratatui::widgets::Clear, Rect::new(0, y, area.width, 1));
        frame.render_widget(Paragraph::new(line), Rect::new(0, y, area.width, 1));
    }
    footer(&view, frame, area);
}

fn header(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let width = area.width as usize;
    let status: Vec<Span> = if let Some(job) = &v.state.job {
        let doing = match job.action.name() {
            "Backup" => "backing up",
            "Verify" => "verifying",
            "Restore" => "restoring",
            "Prune" => "pruning",
            _ => "working",
        };
        vec![v.spinner(), Span::raw(format!(" {doing}"))]
    } else {
        match &v.state.lock {
            Some(Some(h)) if h.exclusive => vec![v.warn(), Span::raw(" locked")],
            Some(Some(_)) => vec![v.warn(), Span::raw(" in use")],
            Some(None) => vec![v.ok(), Span::raw(" no locks")],
            None => Vec::new(),
        }
    };
    let status_w: usize = status.iter().map(Span::width).sum();
    let repo = truncate_middle(
        &clean(&v.state.repo_spec),
        width.saturating_sub(status_w + 11),
        v.sym,
    );
    let used = 7 + display_width(&repo);
    let mut top = vec![
        Span::raw(" "),
        v.bold("kista"),
        Span::raw("  "),
        Span::raw(repo),
        Span::raw(" ".repeat(width.saturating_sub(used + status_w + 1))),
    ];
    top.extend(status);

    let mut tabs = vec![Span::raw(" ")];
    for tab in Tab::ALL {
        let style = if tab == v.state.tab {
            v.theme.selected()
        } else {
            v.theme.text()
        };
        tabs.push(Span::styled(format!(" {} ", tab.label()), style));
        tabs.push(Span::raw(" "));
    }
    let rule = Line::from(v.muted(v.sym.rule_line(width)));
    paragraph(
        frame,
        Rect::new(0, 0, area.width, 3),
        vec![Line::from(top), Line::from(tabs), rule],
    );
}

/// Only keys that work right now.
fn hints(v: &View<'_>) -> Vec<(&'static str, &'static str)> {
    let s = v.state;
    let sym = v.sym;
    let choose = vec![
        (sym.arrows, "choose"),
        (sym.enter, "confirm"),
        ("Esc", "back"),
    ];
    match s.mode {
        Mode::Help => return vec![("Esc", "close")],
        Mode::Filter => return vec![(sym.enter, "apply"), ("Esc", "clear")],
        Mode::RestoreTarget | Mode::PruneType | Mode::SourceInput => {
            return vec![(sym.enter, "continue"), ("Esc", "cancel")]
        }
        Mode::RestoreConfirm | Mode::UnlockConfirm | Mode::QuitConfirm => return choose,
        Mode::Detail if s.error.is_none() => {
            return vec![
                (sym.arrows, "scroll"),
                ("r", "restore"),
                ("y", "copy command"),
                ("Esc", "back"),
                ("q", "quit"),
            ]
        }
        _ => {}
    }
    if s.error.is_some() {
        return vec![("r", "retry"), ("Esc", "back"), ("q", "quit")];
    }
    let running = s.job.as_ref().is_some_and(|j| j.action.tab() == s.tab);
    if running {
        return vec![
            ("Esc", "hide (keeps running)"),
            ("Ctrl+C", "cancel"),
            ("?", "help"),
        ];
    }
    let start = |label| {
        vec![
            (sym.enter, label),
            ("Esc", "back"),
            ("?", "help"),
            ("q", "quit"),
        ]
    };
    match s.tab {
        Tab::Snapshots if s.rows.is_empty() => {
            vec![("b", "backup"), ("?", "help"), ("q", "quit")]
        }
        Tab::Snapshots => vec![
            (sym.arrows, "move"),
            (sym.enter, "open"),
            ("r", "restore"),
            ("/", "filter"),
            ("y", "copy command"),
            ("?", "help"),
            ("q", "quit"),
        ],
        Tab::Backup => vec![
            (sym.enter, "start backup"),
            ("e", "change folder"),
            ("Esc", "back"),
            ("?", "help"),
            ("q", "quit"),
        ],
        Tab::Restore => vec![
            (sym.arrows, "snapshot"),
            (sym.enter, "restore"),
            ("y", "copy command"),
            ("Esc", "back"),
            ("?", "help"),
            ("q", "quit"),
        ],
        Tab::Verify => start("start verify"),
        Tab::Prune if s.can_prune() => choose,
        Tab::Prune => start_none(),
        Tab::Doctor => vec![
            (sym.enter, "check again"),
            ("u", "unlock"),
            ("Esc", "back"),
            ("q", "quit"),
        ],
    }
}

fn start_none() -> Vec<(&'static str, &'static str)> {
    vec![("Esc", "back"), ("?", "help"), ("q", "quit")]
}

fn footer(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let mut line = vec![Span::raw(" ")];
    for (i, (key, label)) in hints(v).into_iter().enumerate() {
        if i > 0 {
            line.push(Span::raw("  "));
        }
        line.push(Span::styled(key, v.theme.accent()));
        line.push(v.muted(format!(" {label}")));
    }
    paragraph(
        frame,
        Rect::new(0, area.height - 2, area.width, 2),
        vec![
            Line::from(v.muted(v.sym.rule_line(area.width as usize))),
            Line::from(line),
        ],
    );
}

fn help(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let tabs = format!("{} Tab", v.sym.side_arrows);
    let moves = format!("{} j k", v.sym.arrows);
    let keys: [(&str, &str); 15] = [
        ("1-6", "switch tab"),
        (&tabs, "next or previous tab"),
        (&moves, "move"),
        (v.sym.enter, "open, or start what the tab does"),
        ("b v p", "go to backup, verify, prune"),
        (
            "r",
            "restore the selected snapshot, or retry after an error",
        ),
        ("/", "filter snapshots"),
        ("y", "copy the restore command"),
        ("e", "change the folder to back up"),
        ("u", "remove a stale lock"),
        ("Esc", "back"),
        ("?", "this help"),
        ("q", "quit"),
        ("Ctrl+C", "cancel a running job"),
        ("Ctrl+U", "clear the text you typed"),
    ];
    let mut lines = vec![
        Line::from(vec![Span::raw(" "), v.bold("Keys")]),
        Line::default(),
    ];
    lines.extend(keys.iter().map(|(key, what)| {
        Line::from(vec![
            Span::raw("   "),
            Span::styled(format!("{key:<14}"), v.theme.accent()),
            Span::raw(what.to_string()),
        ])
    }));
    paragraph(frame, area, lines);
}

fn quit_confirm(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let name = v.state.job.as_ref().map_or("A job", |j| j.action.name());
    let mut lines = vec![
        Line::default(),
        Line::from(vec![
            Span::raw(" "),
            v.warn(),
            Span::raw(format!(" {name} is still running.")),
        ]),
        Line::default(),
    ];
    lines.extend(v.choices("Keep running", "Cancel it and quit"));
    paragraph(frame, area, lines);
}

fn unlock_confirm(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let mut lines = vec![
        Line::default(),
        Line::from(format!(
            " Remove the stale lock file of {}?",
            clean(repo_name(&v.state.repo_spec))
        )),
        Line::from(v.muted(" A lock held by a running process is never removed.")),
        Line::default(),
    ];
    lines.extend(v.choices("No, keep it", "Yes, unlock"));
    paragraph(frame, area, lines);
}
