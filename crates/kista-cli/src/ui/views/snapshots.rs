//! Home: repository totals, the snapshot table, the selected snapshot, and its file list.

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::{paragraph, View};
use crate::ui::app::{Mode, SnapshotRow};
use crate::ui::symbols::{
    current_utc_year, display_width, format_bytes_iec, format_count, format_utc_ns, pad, plural,
    truncate_middle,
};

const WIDE: u16 = 120;
const PANE: u16 = 44;
/// Rule plus paths, previous, chunks, duration, restore.
const DETAIL_ROWS: u16 = 6;

pub fn render(v: &View<'_>, frame: &mut Frame, area: Rect) {
    match v.state.mode {
        Mode::Detail => files(v, frame, area),
        Mode::RestoreTarget | Mode::RestoreConfirm => restore_form(v, frame, area),
        _ if v
            .state
            .job
            .as_ref()
            .is_some_and(|j| j.action.tab() == v.state.tab) =>
        {
            super::jobs::running(v, frame, area)
        }
        _ => list(v, frame, area),
    }
}

fn list(v: &View<'_>, frame: &mut Frame, area: Rect) {
    if v.state.rows.is_empty() {
        paragraph(
            frame,
            area,
            vec![
                Line::default(),
                Line::from(" No snapshots yet. Press b to create the first one."),
            ],
        );
        return;
    }
    totals(v, frame, Rect::new(area.x, area.y, area.width, 1));

    let wide = area.width >= WIDE;
    let width = if wide { area.width - PANE } else { area.width };
    let rows = v.state.filtered();
    let filtering = v.state.mode == Mode::Filter || !v.state.filter.is_empty();
    if filtering {
        v.input_filter(frame, Rect::new(area.x, area.y + 1, width, 1));
    }
    if rows.is_empty() {
        paragraph(
            frame,
            Rect::new(area.x, area.y + 3, width, 1),
            vec![Line::from(format!(
                " Nothing matches \"{}\". Esc clears the filter.",
                v.state.filter
            ))],
        );
        return;
    }

    // Header at row 2, then the rows, the counter and (narrow screens) the detail.
    let detail_rows = if wide { 0 } else { DETAIL_ROWS };
    let room = area.height.saturating_sub(4 + detail_rows).max(1) as usize;
    let shown = room.min(rows.len());
    let offset = (v.state.selected + 1).saturating_sub(shown);
    let year = current_utc_year();

    // The time column grows only when a year is shown; the host column then gives way.
    let time_w = rows
        .iter()
        .map(|r| format_utc_ns(r.created_at_ns, year).len())
        .max()
        .unwrap_or(0)
        .max(11);
    let host_w = if time_w > 11 { 8 } else { 12 };
    let mut lines = vec![Line::from(v.bold(format!(
        "  {}  {}  {} {:>7}  {:>9}  {:>9}  STATUS",
        pad("ID", 8),
        pad("TIME (UTC)", time_w),
        pad("HOST", host_w),
        "FILES",
        "LOGICAL",
        "ADDED",
    )))];
    for (i, row) in rows.iter().enumerate().skip(offset).take(shown) {
        let selected = i == v.state.selected;
        let id = row.id.get(..8).unwrap_or(&row.id).to_string();
        let mut spans = vec![
            Span::styled(if selected { v.sym.cursor } else { " " }, v.theme.accent()),
            Span::raw(" "),
            Span::styled(
                id,
                if selected {
                    v.theme.selected()
                } else {
                    v.theme.text()
                },
            ),
            Span::raw(format!(
                "  {}  {} {:>7}  {:>9}  {:>9}  ",
                pad(&format_utc_ns(row.created_at_ns, year), time_w),
                pad(&truncate_middle(&row.host, host_w, v.sym), host_w),
                format_count(row.files),
                format_bytes_iec(row.logical_bytes),
                row.stats
                    .map_or_else(|| "-".to_string(), |s| format_bytes_iec(s.added_bytes)),
            )),
        ];
        if row.warnings > 0 {
            spans.push(v.warn());
            spans.push(Span::raw(format!(" {} warn", row.warnings)));
        } else {
            spans.push(v.ok());
            spans.push(Span::raw(" ok"));
        }
        lines.push(Line::from(spans));
    }
    let count = if offset > 0 {
        format!("  {}-{} of {}", offset + 1, offset + shown, rows.len())
    } else {
        format!("  {shown} of {}", rows.len())
    };
    lines.push(Line::from(v.muted(count)));
    let used = lines.len() as u16;
    paragraph(
        frame,
        Rect::new(area.x, area.y + 2, width, area.height.saturating_sub(2)),
        lines,
    );

    let Some(row) = v.state.selected_row() else {
        return;
    };
    if wide {
        let x = area.x + width;
        let separator = vec![Line::from(v.muted(v.sym.vrule)); area.height as usize];
        paragraph(frame, Rect::new(x, area.y, 1, area.height), separator);
        detail(
            v,
            frame,
            Rect::new(x + 1, area.y, PANE - 1, area.height),
            row,
        );
    } else {
        let y = area.y + 2 + used;
        let height = area.bottom().saturating_sub(y);
        detail(v, frame, Rect::new(area.x, y, area.width, height), row);
    }
}

fn totals(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let rows = &v.state.rows;
    let dot = v.sym.dot;
    let mut left = format!(" {}", plural(rows.len() as u64, "snapshot"));
    if let Some(stored) = v.state.stored_bytes {
        left.push_str(&format!(" {dot} {} stored", format_bytes_iec(stored)));
        if stored > 0 {
            let logical: u64 = rows.iter().map(|r| r.logical_bytes).sum();
            left.push_str(&format!(
                " {dot} {:.2}{} dedup",
                logical as f64 / stored as f64,
                v.sym.times
            ));
        }
    }
    paragraph(frame, area, vec![Line::from(left)]);

    // Only a verification done in this session is known.
    if let Some((result, at)) = &v.state.verify {
        let minutes = at.elapsed().as_secs() / 60;
        let ago = match minutes {
            0 => "just now".to_string(),
            1..=59 => format!("{minutes}m ago"),
            _ => format!("{}h ago", minutes / 60),
        };
        let (mark, text) = if result.ok {
            (v.ok(), format!(" verified (all) {ago} "))
        } else {
            (v.err(), format!(" verify failed {ago} "))
        };
        let width = (1 + display_width(&text)) as u16;
        if area.width > width {
            paragraph(
                frame,
                Rect::new(area.right() - width, area.y, width, 1),
                vec![Line::from(vec![mark, Span::raw(text)])],
            );
        }
    }
}

fn detail(v: &View<'_>, frame: &mut Frame, area: Rect, row: &SnapshotRow) {
    let width = area.width as usize;
    let id = row.id.get(..8).unwrap_or(&row.id).to_string();
    let lead = v.sym.rule.repeat(2);
    let tail = width.saturating_sub(display_width(&lead) + id.len() + 2);
    let value_w = width.saturating_sub(13);
    let cut = |s: &str| truncate_middle(s, value_w, v.sym);
    let dot = v.sym.dot;
    let mut chunks = match row.stats {
        Some(s) => format!(
            "{} total {dot} {} new {dot} {} reused",
            format_count(s.new_chunks + s.reused_chunks),
            format_count(s.new_chunks),
            format_count(s.reused_chunks)
        ),
        None => format!("{} total", format_count(row.chunks)),
    };
    // The newest older snapshot of the same folder on the same host.
    let previous = v
        .state
        .rows
        .iter()
        .filter(|r| {
            r.created_at_ns < row.created_at_ns
                && r.host == row.host
                && r.source_root == row.source_root
        })
        .max_by_key(|r| r.created_at_ns)
        .map_or_else(
            || "none".to_string(),
            |r| r.id.get(..8).unwrap_or(&r.id).to_string(),
        );
    let duration = row.stats.map_or_else(
        || "not recorded".to_string(),
        |s| format!("{:.2} s", s.duration_ms as f64 / 1000.0),
    );
    if row.warnings > 0 {
        chunks.push_str(&format!(
            "  {}  {} not read",
            v.sym.dot,
            plural(row.warnings, "item")
        ));
    }
    let command = format!(
        "kista restore --snapshot {} --target DIR",
        row.id.get(..8).unwrap_or(&row.id)
    );
    let field = |label: &str, value: String| {
        Line::from(vec![v.muted(format!("  {label:<10}")), Span::raw(value)])
    };
    let mut lines = vec![
        Line::from(vec![
            v.muted(format!("{lead} ")),
            v.bold(id),
            v.muted(format!(" {}", v.sym.rule.repeat(tail))),
        ]),
        field("paths", cut(&row.source_root)),
        field("previous", previous),
    ];
    if display_width(&chunks) <= value_w {
        lines.push(field("chunks", chunks));
    } else if let Some((head, rest)) = chunks.split_once(&format!(" {dot} ")) {
        lines.push(field("chunks", head.to_string()));
        lines.push(Line::from(vec![
            Span::raw("            "),
            v.muted(rest.to_string()),
        ]));
    } else {
        lines.push(field("chunks", cut(&chunks)));
    }
    lines.push(field("duration", duration));
    if display_width(&command) <= value_w {
        lines.push(field("restore", command));
    } else {
        // A command is never cut: it continues on the next line, as a shell accepts it.
        lines.push(field("restore", "kista restore \\".to_string()));
        lines.push(Line::from(format!(
            "    {}",
            command.trim_start_matches("kista restore ")
        )));
    }
    paragraph(frame, area, lines);
}

fn files(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let Some(row) = v.state.selected_row() else {
        return;
    };
    let id = row.id.get(..8).unwrap_or(&row.id);
    let title = |extra: String| {
        Line::from(vec![
            Span::raw(" "),
            v.bold(format!("Files in {id}")),
            v.muted(format!("  {extra}")),
        ])
    };
    let Some((_, files)) = v.state.files.as_ref().filter(|(of, _)| *of == row.id) else {
        paragraph(
            frame,
            area,
            vec![
                title(String::new()),
                Line::default(),
                Line::from(vec![
                    Span::raw(" "),
                    v.spinner(),
                    Span::raw(" Reading the snapshot"),
                ]),
            ],
        );
        return;
    };
    let room = area.height.saturating_sub(3).max(1) as usize;
    let offset = v.state.scroll.min(files.len().saturating_sub(room));
    let mut lines = vec![
        title(plural(files.len() as u64, "entry").replace("entrys", "entries")),
        Line::default(),
    ];
    let path_w = (area.width as usize).saturating_sub(15);
    lines.extend(files.iter().skip(offset).take(room).map(|f| {
        let size = f.size.map_or_else(|| "-".to_string(), format_bytes_iec);
        Line::from(format!(
            "  {size:>10}  {}",
            truncate_middle(&f.path, path_w, v.sym)
        ))
    }));
    if files.len() > room {
        lines.push(Line::from(v.muted(format!(
            "  {}-{} of {}",
            offset + 1,
            (offset + room).min(files.len()),
            files.len()
        ))));
    }
    paragraph(frame, area, lines);
}

pub(super) fn restore_form(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let Some(row) = v.state.restore_row() else {
        return;
    };
    let id = row.id.get(..8).unwrap_or(&row.id);
    let mut lines = vec![
        Line::default(),
        Line::from(vec![Span::raw(" "), v.bold(format!("Restore {id}"))]),
        Line::default(),
        v.field("files", format_count(row.files)),
        v.field("size", format_bytes_iec(row.logical_bytes)),
        v.field(
            "from",
            truncate_middle(&row.source_root, area.width as usize - 17, v.sym),
        ),
        Line::default(),
    ];
    if v.state.mode == Mode::RestoreConfirm {
        lines.push(v.field(
            "into",
            truncate_middle(v.state.input.trim(), area.width as usize - 17, v.sym),
        ));
        lines.push(Line::default());
        lines.extend(v.choices("No, go back", "Yes, restore"));
        paragraph(frame, area, lines);
    } else {
        lines.push(Line::default());
        lines.push(Line::from(
            v.muted("   An empty or new folder. Nothing is ever overwritten."),
        ));
        paragraph(frame, area, lines);
        v.input(frame, area, 7, "into");
    }
}

impl View<'_> {
    fn input_filter(&self, frame: &mut Frame, area: Rect) {
        let line = Line::from(vec![
            self.muted(" filter "),
            Span::raw(self.state.filter.clone()),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        if self.state.mode == Mode::Filter {
            let x = area.x + 8 + display_width(&self.state.filter) as u16;
            frame.set_cursor_position((x.min(area.right().saturating_sub(1)), area.y));
        }
    }
}
