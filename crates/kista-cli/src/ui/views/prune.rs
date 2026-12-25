//! Prune: preview first, `No` by default, then the repository name must be typed.

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::Frame;

use super::{paragraph, View};
use crate::repo::repo_name;
use crate::ui::app::Mode;
use crate::ui::symbols::{clean, format_bytes_iec, format_count, plural};

pub fn render(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let state = v.state;
    if state
        .job
        .as_ref()
        .is_some_and(|j| j.action.tab() == state.tab)
    {
        return super::jobs::running(v, frame, area);
    }
    let heading = |note: &str| {
        Line::from(vec![
            Span::raw(" "),
            v.bold("Prune preview"),
            v.muted(format!("  {note}")),
        ])
    };
    let mut lines = vec![Line::default()];

    if let Some((packs, bytes)) = state.pruned {
        lines.push(Line::from(vec![
            Span::raw(" "),
            v.ok(),
            Span::raw(format!(
                " Deleted {} {} reclaimed {}",
                plural(packs as u64, "pack"),
                v.sym.dot,
                format_bytes_iec(bytes)
            )),
        ]));
        return paragraph(frame, area, lines);
    }

    let Some(plan) = &state.plan else {
        lines.push(heading(""));
        lines.push(Line::default());
        lines.push(if state.loading {
            Line::from(vec![
                Span::raw(" "),
                v.spinner(),
                Span::raw(" Computing the preview. Nothing is deleted."),
            ])
        } else if let Some(job) = &state.job {
            Line::from(format!(
                "   {} is running. Wait for it, then press 5.",
                job.action.name()
            ))
        } else {
            Line::from("   Press 5 to compute the preview.")
        });
        return paragraph(frame, area, lines);
    };

    if plan.unreferenced == 0 {
        lines.push(heading(""));
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Span::raw(" "),
            v.ok(),
            Span::raw(" Nothing to delete"),
        ]));
        lines.push(Line::default());
        lines.push(Line::from(v.muted(format!(
            "   Unused packs younger than {}h are always kept.",
            plan.grace_hours
        ))));
        return paragraph(frame, area, lines);
    }

    let count = plural(plan.unreferenced as u64, "pack");
    if state.mode == Mode::PruneType {
        lines.push(Line::from(vec![
            Span::raw(" "),
            v.warn(),
            Span::raw(" "),
            Span::styled("Delete", v.theme.danger_word()),
            Span::raw(format!(" {count}. This cannot be undone.")),
        ]));
        lines.push(Line::default());
        lines.push(Line::from(format!(
            "   Type the repository name: {}",
            clean(repo_name(&state.repo_spec))
        )));
        paragraph(frame, area, lines);
        return v.input(frame, area, 5, "name");
    }

    lines.push(heading("nothing has been deleted"));
    lines.push(Line::default());
    let row = |label: &str, value: String| {
        Line::from(vec![v.muted(format!("   {label:<22}")), Span::raw(value)])
    };
    lines.push(row(
        "snapshots kept",
        format_count(plan.snapshots_kept as u64),
    ));
    lines.push(row(
        "packs scanned",
        format_count(plan.packs_scanned as u64),
    ));
    lines.push(row(
        "will be deleted",
        format!("{count} unused for over {}h", plan.grace_hours),
    ));
    lines.push(row(
        "space to reclaim",
        format_bytes_iec(plan.reclaim_bytes),
    ));
    lines.push(Line::default());
    lines.push(Line::from(vec![
        Span::raw(" "),
        v.warn(),
        Span::raw(" This cannot be undone."),
    ]));
    lines.push(Line::default());
    lines.push(Line::from(vec![
        Span::raw(" "),
        Span::styled("Delete", v.theme.danger_word()),
        Span::raw(format!(" {count} from this repository?")),
    ]));
    lines.push(Line::default());
    let yes = format!("Yes, delete {count}");
    lines.extend(v.choices("No, keep everything", &yes));
    lines.push(Line::default());
    lines.push(Line::from(
        v.muted(" Choosing Yes asks you to type the repository name."),
    ));
    paragraph(frame, area, lines);
}
