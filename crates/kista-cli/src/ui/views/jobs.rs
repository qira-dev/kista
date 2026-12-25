//! Backup and Verify tabs, and the progress screen every job shares.

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::Frame;

use super::{paragraph, View};
use crate::ui::app::{Action, Job, Mode};
use crate::ui::symbols::{
    clean, display_width, format_bytes_iec, format_count, plural, truncate_middle,
};

/// Widest progress bar, as in the design frame.
const BAR_MAX: usize = 62;

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// `(done, total, label)` when the engine really knows both numbers.
fn measure(job: &Job) -> Option<(u64, u64, String)> {
    let p = &job.progress;
    let of = |unit: &str, total: u64| {
        format!("{} of {} {unit}", format_count(p.done), format_count(total))
    };
    let found = match (&job.action, job.phase) {
        (Action::Backup(_), 1) => job
            .scanned
            .map(|(_, bytes)| (p.done, bytes, format_bytes_iec(p.done))),
        (Action::Restore { .. }, _) => p.total.map(|t| (p.done, t, format_bytes_iec(p.done))),
        (Action::Verify, 0) => p.total.map(|t| (p.done, t, of("packs", t))),
        (Action::Verify, _) => p.total.map(|t| (p.done, t, of("chunks", t))),
        _ => None,
    };
    found.filter(|(_, total, _)| *total > 0)
}

/// An estimate from the average speed so far; `None` until there is enough to go on.
fn time_left(done: u64, total: u64, elapsed_secs: f64) -> Option<String> {
    if elapsed_secs < 3.0 || done == 0 || done >= total || (done as f64 / total as f64) < 0.02 {
        return None;
    }
    let left = (elapsed_secs * (total - done) as f64 / done as f64).ceil() as u64;
    Some(match left {
        0..=59 => format!("{left} s"),
        60..=3599 => format!("{} min", left.div_ceil(60)),
        _ => format!("{} h {:02} min", left / 3600, left % 3600 / 60),
    })
}

fn phase_note(job: &Job, name: &str, done: bool) -> String {
    if done {
        return match (name, job.scanned) {
            ("Scan", Some((files, bytes))) => {
                format!("{}, {}", plural(files, "file"), format_bytes_iec(bytes))
            }
            _ => String::new(),
        };
    }
    match name {
        "Scan" => "reading file sizes",
        "Pack" => "compressing and encrypting",
        "Save" => "writing the index and snapshot",
        "Packs" => "checking pack IDs",
        "Chunks" => "decrypting and hashing",
        "Restore" => "writing files",
        "Recheck" => "computing the plan again",
        "Delete" => "removing packs",
        _ => "",
    }
    .to_string()
}

pub fn running(v: &View<'_>, frame: &mut Frame, area: Rect) {
    let Some(job) = &v.state.job else {
        return;
    };
    let width = area.width as usize;
    let title = match &job.action {
        Action::Backup(source) => {
            format!("Backing up {}", clean(&source.display().to_string()))
        }
        Action::Verify => "Verifying every pack and chunk".to_string(),
        Action::Restore { id, target } => {
            format!("Restoring {} into {}", short(id), clean(target))
        }
        Action::Apply(plan) => format!("Deleting {}", plural(plan.unreferenced as u64, "pack")),
        other => format!("{} is running", other.name()),
    };
    let title = truncate_middle(&title, width.saturating_sub(2), v.sym);
    // `Backing up` is a heading; the folder that follows it is not.
    let heading = match title.strip_prefix("Backing up") {
        Some(rest) => Line::from(vec![
            Span::raw(" "),
            v.bold("Backing up"),
            Span::raw(rest.to_string()),
        ]),
        None => Line::from(format!(" {title}")),
    };
    let mut lines = vec![Line::default(), heading, Line::default()];

    for (i, name) in job.action.phases().iter().enumerate() {
        let done = i < job.phase;
        let active = i == job.phase;
        let mark = if done {
            v.ok()
        } else if active {
            v.spinner()
        } else {
            v.muted(v.sym.dot)
        };
        // ASCII marks are wider than one column; keep the names aligned.
        let gap = 5usize.saturating_sub(display_width(&mark.content));
        let gap = if v.sym.unicode { 1 } else { gap.max(1) };
        let mut spans = vec![Span::raw("   "), mark, Span::raw(" ".repeat(gap))];
        if done || active {
            spans.push(Span::raw(format!("{name:<12}")));
            spans.push(v.muted(phase_note(job, name, done)));
        } else {
            spans.push(v.muted(name.to_string()));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::default());

    // No total, no bar: a percentage is never invented.
    if let Some((done, total, label)) = measure(job) {
        let ratio = (done as f64 / total as f64).clamp(0.0, 1.0);
        let pct = format!("{:>3}%", (ratio * 100.0).floor() as u64);
        let detail = format!("  {label}");
        let bar = width
            .saturating_sub(2 + display_width(&pct) + display_width(&detail) + 2)
            .min(BAR_MAX);
        let (filled, empty) = v.sym.progress_bar(bar, ratio);
        lines.push(Line::from(vec![
            Span::raw(" "),
            Span::styled(filled, v.theme.accent()),
            v.muted(empty),
            Span::raw("  "),
            v.bold(pct),
            v.muted(detail),
        ]));
        lines.push(Line::default());
    }

    let p = &job.progress;
    let packing = matches!(job.action, Action::Backup(_)) && job.phase >= 1;
    if packing {
        if let Some((files, _)) = job.scanned {
            lines.push(v.field(
                "processed",
                format!("{} of {}", format_count(p.files), plural(files, "file")),
            ));
        }
        lines.push(v.field("new data", format_bytes_iec(p.new_bytes)));
        lines.push(v.field("reused", plural(p.reused_chunks, "chunk")));
    } else if matches!(job.action, Action::Restore { .. }) {
        lines.push(v.field("restored", plural(p.files, "file")));
    }
    let elapsed = job.started.elapsed().as_secs_f64();
    let mut timing = format!("{elapsed:.1} s");
    let byte_phase = packing || matches!(job.action, Action::Restore { .. });
    if byte_phase && elapsed >= 1.0 && p.done > 0 {
        let rate = (p.done as f64 / elapsed).round() as u64;
        timing.push_str(&format!(" {} {}/s", v.sym.dot, format_bytes_iec(rate)));
    }
    if let Some(left) = measure(job).and_then(|(done, total, _)| time_left(done, total, elapsed)) {
        timing.push_str(&format!(" {} about {left} left", v.sym.dot));
    }
    lines.push(v.field("elapsed", timing));
    if !job.current.is_empty() {
        lines.push(v.field(
            "file",
            truncate_middle(&job.current, width.saturating_sub(17), v.sym),
        ));
    }

    let note = match job.action {
        Action::Backup(_) => "No snapshot is saved until the last step finishes.",
        Action::Restore { .. } => "Cancelling leaves only part of the files in the target.",
        Action::Verify => "Verify only reads. Nothing is changed.",
        _ => "",
    };
    lines.push(Line::default());
    lines.push(Line::from(v.muted(format!(" {note}"))));
    paragraph(frame, area, lines);
}

/// The tab shows another job's name instead of offering to start a second one.
fn busy(v: &View<'_>, frame: &mut Frame, area: Rect, heading: &str) -> bool {
    let Some(job) = &v.state.job else {
        return false;
    };
    paragraph(
        frame,
        area,
        vec![
            Line::default(),
            Line::from(vec![Span::raw(" "), v.bold(heading.to_string())]),
            Line::default(),
            Line::from(format!(
                "   {} is running. Wait for it to finish.",
                job.action.name()
            )),
        ],
    );
    true
}

pub fn backup(v: &View<'_>, frame: &mut Frame, area: Rect) {
    if v.state
        .job
        .as_ref()
        .is_some_and(|j| matches!(j.action, Action::Backup(_)))
    {
        return running(v, frame, area);
    }
    if busy(v, frame, area, "Backup") {
        return;
    }
    let mut lines = vec![Line::default()];
    if let Some(done) = &v.state.backup {
        lines.push(Line::from(vec![
            Span::raw(" "),
            v.ok(),
            Span::raw(" "),
            v.bold(format!("Snapshot {} saved", short(&done.snapshot_id))),
        ]));
        lines.push(Line::default());
        lines.push(v.field("files", format_count(done.files)));
        lines.push(v.field("size", format_bytes_iec(done.logical_bytes)));
        lines.push(v.field("added", format_bytes_iec(done.added_bytes)));
        lines.push(v.field("elapsed", format!("{:.2} s", done.elapsed.as_secs_f64())));
        if done.warnings > 0 {
            lines.push(Line::default());
            lines.push(Line::from(vec![
                Span::raw(" "),
                v.warn(),
                Span::raw(format!(
                    " {} could not be read",
                    plural(done.warnings, "item")
                )),
            ]));
        }
        lines.push(Line::default());
        lines.push(Line::from(v.muted(format!(
            " Press {} to back up again, or e to change the folder.",
            v.sym.enter
        ))));
    } else {
        let width = (area.width as usize).saturating_sub(17);
        let typing = v.state.mode == Mode::SourceInput;
        let source = clean(&v.state.source.display().to_string());
        lines.push(Line::from(vec![Span::raw(" "), v.bold("Backup")]));
        lines.push(Line::default());
        lines.push(v.field("source", truncate_middle(&source, width, v.sym)));
        if let Some(local) = crate::repo::parse_repo_uri(&v.state.repo_spec)
            .ok()
            .and_then(|p| match p {
                crate::repo::ParsedRepoUri::Local(path) => Some(path),
                _ => None,
            })
        {
            if let Some(sc) = crate::repo::check_local_free_space(&local, 0, None) {
                let status = if sc.sufficient { "ok" } else { "LOW" };
                lines.push(v.field(
                    "free space",
                    format!(
                        "{} free {} {} buffer ({status})",
                        format_bytes_iec(sc.available_bytes),
                        v.sym.dot,
                        format_bytes_iec(sc.buffer_bytes),
                    ),
                ));
            }
        }
        lines.push(Line::default());
        if typing {
            lines.push(Line::from(
                v.muted("   Type the folder to back up, then press Enter."),
            ));
        } else {
            lines.push(Line::from(format!(
                "   Press {} to start. Files in the source are only read.",
                v.sym.enter
            )));
            lines.push(Line::default());
            lines.push(Line::from(v.muted(
                "   e changes the folder. kista.toml excludes & presets apply automatically.",
            )));
        }
    }
    paragraph(frame, area, lines);
    if v.state.mode == Mode::SourceInput {
        v.input(frame, area, 7, "folder");
    }
}

pub fn restore(v: &View<'_>, frame: &mut Frame, area: Rect) {
    if v.state
        .job
        .as_ref()
        .is_some_and(|j| matches!(j.action, Action::Restore { .. }))
    {
        return running(v, frame, area);
    }
    if busy(v, frame, area, "Restore") {
        return;
    }
    if matches!(v.state.mode, Mode::RestoreTarget | Mode::RestoreConfirm) {
        return super::snapshots::restore_form(v, frame, area);
    }
    let width = (area.width as usize).saturating_sub(17);
    let mut lines = vec![Line::default()];
    if let Some(done) = &v.state.restored {
        lines.push(Line::from(vec![
            Span::raw(" "),
            v.ok(),
            Span::raw(" "),
            v.bold(format!("Restored {} entries", format_count(done.entries))),
        ]));
        lines.push(Line::default());
        lines.push(v.field("into", truncate_middle(&done.target, width, v.sym)));
        lines.push(v.field("elapsed", format!("{:.2} s", done.elapsed.as_secs_f64())));
        lines.push(Line::default());
        lines.push(Line::from(v.muted(format!(
            " Press {} to restore another snapshot.",
            v.sym.enter
        ))));
        return paragraph(frame, area, lines);
    }
    lines.push(Line::from(vec![Span::raw(" "), v.bold("Restore")]));
    lines.push(Line::default());
    let Some(row) = v.state.selected_row() else {
        lines.push(Line::from(
            "   No snapshots yet. Open 2 Backup to save the first one.",
        ));
        return paragraph(frame, area, lines);
    };
    let id = short(&row.id);
    lines.push(v.field("snapshot", id.to_string()));
    lines.push(v.field("files", format_count(row.files)));
    lines.push(v.field("size", format_bytes_iec(row.logical_bytes)));
    lines.push(v.field("from", truncate_middle(&row.source_root, width, v.sym)));
    lines.push(Line::default());
    lines.push(Line::from(format!(
        "   Press {} to choose an empty folder and restore.",
        v.sym.enter
    )));
    lines.push(Line::default());
    lines.push(Line::from(v.muted(format!(
        "   {} chooses another snapshot. Nothing is ever overwritten.",
        v.sym.arrows
    ))));
    paragraph(frame, area, lines);
}

pub fn verify(v: &View<'_>, frame: &mut Frame, area: Rect) {
    if v.state
        .job
        .as_ref()
        .is_some_and(|j| j.action == Action::Verify)
    {
        return running(v, frame, area);
    }
    if busy(v, frame, area, "Verify") {
        return;
    }
    let mut lines = vec![Line::default()];
    let Some((result, _)) = &v.state.verify else {
        lines.push(Line::from(vec![Span::raw(" "), v.bold("Verify")]));
        lines.push(Line::default());
        lines.push(Line::from(
            "   Checks every pack ID and decrypts every chunk.",
        ));
        lines.push(Line::from(format!("   Press {} to start.", v.sym.enter)));
        lines.push(Line::default());
        lines.push(Line::from(
            v.muted("   For a quicker sample: kista verify --sample 10"),
        ));
        return paragraph(frame, area, lines);
    };
    let (mark, headline) = if result.ok {
        (v.ok(), " Verification passed".to_string())
    } else {
        (
            v.err(),
            format!(
                " Verification failed: {}",
                plural(result.errors.len() as u64, "problem")
            ),
        )
    };
    lines.push(Line::from(vec![Span::raw(" "), mark, Span::raw(headline)]));
    lines.push(Line::default());
    lines.push(v.field("packs", format_count(result.packs_checked as u64)));
    lines.push(v.field(
        "chunks",
        format!(
            "{} of {}",
            format_count(result.chunks_checked as u64),
            format_count(result.chunks_total as u64)
        ),
    ));
    lines.push(v.field("snapshots", format_count(result.snapshots_checked as u64)));
    lines.push(v.field("elapsed", format!("{:.2} s", result.elapsed.as_secs_f64())));
    if !result.errors.is_empty() {
        lines.push(Line::default());
        let room = (area.height as usize).saturating_sub(lines.len() + 2);
        let width = (area.width as usize).saturating_sub(10);
        for error in result.errors.iter().take(room) {
            lines.push(Line::from(vec![
                Span::raw("   "),
                v.err(),
                Span::raw(format!(" {}", truncate_middle(error, width, v.sym))),
            ]));
        }
        if result.errors.len() > room {
            lines.push(Line::from(v.muted(format!(
                "   {} more. Run kista verify to see all.",
                result.errors.len() - room
            ))));
        }
    }
    paragraph(frame, area, lines);
}
