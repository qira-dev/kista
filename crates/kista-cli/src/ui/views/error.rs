//! An error says what failed, why, what to do next and the exit code.

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

use super::View;
use crate::output::{exit_name, EXIT_LOCK_BUSY};
use crate::ui::app::Action;
use crate::ui::symbols::{clean, current_utc_year, format_utc_ns, shell_quote};

/// `18:04 UTC, 40 s ago`
fn since(ns: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ago = (now - ns / 1_000_000_000).max(0);
    let ago = match ago {
        0..=59 => format!("{ago} s"),
        60..=3599 => format!("{} min", ago / 60),
        _ => format!("{} h", ago / 3600),
    };
    format!("{} UTC, {ago} ago", format_utc_ns(ns, current_utc_year()))
}

pub fn render(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let Some(error) = &v.state.error else {
        return;
    };
    let locked = error.code == EXIT_LOCK_BUSY;
    let headline = if error.action == Action::Load {
        " The repository could not be opened".to_string()
    } else if locked {
        format!(
            " {} did not start: the repository is locked",
            error.action.name()
        )
    } else {
        format!(" {} failed", error.action.name())
    };
    let mut lines = vec![
        Line::default(),
        Line::from(vec![Span::raw(" "), v.err(), Span::raw(headline)]),
        Line::default(),
    ];
    match &error.holder {
        Some(holder) => {
            lines.push(v.field(
                "held by",
                format!("{} (pid {})", clean(&holder.command), holder.pid),
            ));
            lines.push(v.field("host", clean(&holder.host)));
            if let Some(ns) = holder.since_ns {
                lines.push(v.field("since", since(ns)));
            }
        }
        None => lines.push(Line::from(format!("   {}", error.message))),
    }
    lines.push(Line::default());
    lines.push(Line::from(vec![Span::raw(" "), v.bold("What to do")]));

    let retry = "Press r to retry.";
    if locked && error.holder.is_some() {
        lines.push(Line::from(
            "   Wait for it to finish, then press r to retry.",
        ));
    } else if locked {
        lines.push(Line::from(format!("   {retry}")));
        lines.push(Line::from("   If no kista process is using it, run:"));
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Span::raw("     "),
            v.bold(format!(
                "kista unlock --stale --repo {}",
                shell_quote(&v.state.repo_spec)
            )),
        ]));
    } else {
        if let Some(hint) = &error.hint {
            lines.push(Line::from(format!("   {hint}")));
        }
        lines.push(Line::from(format!("   {retry}")));
    }
    lines.push(Line::default());
    lines.push(Line::from(v.muted(format!(
        " exit code {} {} {}",
        error.code,
        v.sym.dot,
        exit_name(error.code)
    ))));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}
