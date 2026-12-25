//! Shown only while the repository is still being opened.

use std::time::Duration;

use ratatui::layout::{Alignment, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::View;

const LOGO: [&str; 2] = ["█▄▀ █ █▀▀ ▀█▀ ▄▀█", "█ █ █ ▄▄█  █  █▀█"];
const STEPS: [&str; 4] = [
    "Repository opened",
    "Key unlocked",
    "Snapshots loaded",
    "Locks checked",
];
const PENDING: [&str; 4] = [
    "Opening the repository",
    "Unlocking the key",
    "Loading snapshots",
    "Checking locks",
];

pub fn render(v: &View<'_>, frame: &mut Frame, area: Rect) {
    // A fast load goes straight to the snapshots instead of flashing this screen.
    if v.state.opened_at.elapsed() < Duration::from_millis(150) {
        return;
    }
    let center = |frame: &mut Frame, y: u16, line: Line<'_>| {
        frame.render_widget(
            Paragraph::new(line).alignment(Alignment::Center),
            Rect::new(0, y, area.width, 1),
        );
    };
    if v.sym.unicode {
        for (i, row) in LOGO.iter().enumerate() {
            center(frame, 5 + i as u16, Line::from(v.bold(*row)));
        }
    } else {
        center(frame, 6, Line::from(v.bold("kista")));
    }
    center(
        frame,
        8,
        Line::from(v.muted("encrypted, deduplicated backups")),
    );

    let left = area.width.saturating_sub(34) / 2;
    for (i, (done, pending)) in STEPS.iter().zip(PENDING).enumerate() {
        let line = if i < v.state.startup_step {
            Line::from(vec![v.ok(), Span::raw(format!(" {done}"))])
        } else if i == v.state.startup_step {
            Line::from(vec![v.spinner(), Span::raw(format!(" {pending}"))])
        } else {
            Line::from(v.muted(format!("{} {pending}", v.sym.dot)))
        };
        frame.render_widget(
            Paragraph::new(line),
            Rect::new(left, 11 + i as u16, area.width - left, 1),
        );
    }

    let version = format!(" v{}", env!("CARGO_PKG_VERSION"));
    let cancel = "Ctrl+C cancel ";
    let gap = (area.width as usize).saturating_sub(version.len() + cancel.len());
    let footer_y = area.height.saturating_sub(2);
    let footer_h = area.height.min(2);
    super::paragraph(
        frame,
        Rect::new(0, footer_y, area.width, footer_h),
        vec![
            Line::from(v.muted(v.sym.rule_line(area.width as usize))),
            Line::from(v.muted(format!("{version}{}{cancel}", " ".repeat(gap)))),
        ],
    );
}
