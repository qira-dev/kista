//! Doctor: only what was actually looked at. A remote lock or folder mode is "not checked".

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::Frame;

use super::{paragraph, View};
use crate::ui::symbols::{clean, format_count};

pub fn render(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let state = v.state;
    let mut lines = vec![
        Line::default(),
        Line::from(vec![Span::raw(" "), v.bold("Doctor")]),
        Line::default(),
    ];

    let Some(info) = &state.doctor else {
        lines.push(if state.loading {
            Line::from(vec![
                Span::raw(" "),
                v.spinner(),
                Span::raw(" Looking at the repository"),
            ])
        } else if let Some(job) = &state.job {
            Line::from(format!(
                "   {} is running. Wait for it, then press 6.",
                job.action.name()
            ))
        } else {
            Line::from(format!("   Press {} to check.", v.sym.enter))
        });
        return paragraph(frame, area, lines);
    };

    let check = |mark: Option<Span<'static>>, label: &str, value: String| {
        Line::from(vec![
            Span::raw(" "),
            mark.unwrap_or_else(|| v.muted(v.sym.dot)),
            v.muted(format!(" {label:<12}")),
            Span::raw(value),
        ])
    };

    lines.push(match info.private {
        Some(true) => check(Some(v.ok()), "folder", "private to you".to_string()),
        Some(false) => check(
            Some(v.warn()),
            "folder",
            "other users can open it (chmod 700 fixes this)".to_string(),
        ),
        None => check(
            None,
            "folder",
            "not checked (remote repository)".to_string(),
        ),
    });
    lines.push(match &state.lock {
        Some(Some(holder)) => check(
            Some(v.warn()),
            "lock",
            format!(
                "held by {} (pid {}) on {}",
                clean(&holder.command),
                holder.pid,
                clean(&holder.host)
            ),
        ),
        Some(None) => check(Some(v.ok()), "lock", "not held".to_string()),
        None => check(None, "lock", "not checked yet".to_string()),
    });
    let unindexed = info.packs > 0 && info.indexes == 0;
    lines.push(if unindexed {
        check(
            Some(v.err()),
            "index",
            "missing, but packs exist".to_string(),
        )
    } else {
        check(Some(v.ok()), "index", format_count(info.indexes as u64))
    });
    lines.push(check(None, "packs", format_count(info.packs as u64)));
    lines.push(check(
        None,
        "snapshots",
        format_count(info.snapshots as u64),
    ));
    lines.push(Line::default());
    lines.push(Line::from(
        v.muted("   Doctor does not read the data. Use Verify for that."),
    ));
    paragraph(frame, area, lines);
}
