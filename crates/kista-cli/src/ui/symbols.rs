//! Unicode and ASCII symbols, display-width truncation, and number/time formatting.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Debug, Clone, Copy)]
pub struct Symbols {
    pub unicode: bool,
    pub cursor: &'static str,
    pub ok: &'static str,
    pub warn: &'static str,
    pub err: &'static str,
    pub dot: &'static str,
    pub rule: &'static str,
    pub vrule: &'static str,
    pub ellipsis: &'static str,
    pub arrows: &'static str,
    pub side_arrows: &'static str,
    pub enter: &'static str,
    pub times: &'static str,
    pub bar_fill: &'static str,
    pub bar_empty: &'static str,
    pub spinner: &'static [&'static str],
}

impl Symbols {
    pub fn unicode() -> Self {
        Self {
            unicode: true,
            cursor: "❯",
            ok: "✓",
            warn: "⚠",
            err: "✗",
            dot: "·",
            rule: "─",
            vrule: "│",
            ellipsis: "…",
            arrows: "↑↓",
            side_arrows: "←→",
            enter: "⏎",
            times: "×",
            bar_fill: "█",
            bar_empty: "░",
            spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
        }
    }

    pub fn ascii() -> Self {
        Self {
            unicode: false,
            cursor: ">",
            ok: "[OK]",
            warn: "[WARN]",
            err: "[ERR]",
            dot: "-",
            rule: "-",
            vrule: "|",
            ellipsis: "...",
            arrows: "up/down",
            side_arrows: "left/right",
            enter: "Enter",
            times: "x",
            bar_fill: "=",
            bar_empty: "-",
            spinner: &["|", "/", "-", "\\"],
        }
    }

    pub fn detect() -> Self {
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()));
        if locale_is_utf8(locale.as_deref()) {
            Self::unicode()
        } else {
            Self::ascii()
        }
    }

    pub fn spinner_frame(&self, tick: usize) -> &'static str {
        self.spinner[tick % self.spinner.len()]
    }

    pub fn rule_line(&self, width: usize) -> String {
        self.rule.repeat(width)
    }

    /// `(filled, empty)` halves of a progress bar `width` cells wide.
    pub fn progress_bar(&self, width: usize, ratio: f64) -> (String, String) {
        let filled = ((ratio.clamp(0.0, 1.0) * width as f64).floor() as usize).min(width);
        (
            self.bar_fill.repeat(filled),
            self.bar_empty.repeat(width - filled),
        )
    }
}

/// The first non-empty locale variable decides; with none set, assume UTF-8.
fn locale_is_utf8(locale: Option<&str>) -> bool {
    locale.is_none_or(|l| {
        let up = l.to_ascii_uppercase();
        up.contains("UTF-8") || up.contains("UTF8")
    })
}

/// Terminal display width in columns, not bytes.
pub fn display_width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Replace control characters so a file name or host name cannot inject terminal escapes.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Cut in the middle with `…` (or `...`), measured in display columns.
pub fn truncate_middle(s: &str, max_cols: usize, sym: &Symbols) -> String {
    if display_width(s) <= max_cols {
        return s.to_string();
    }
    let ell_w = display_width(sym.ellipsis);
    if max_cols <= ell_w + 2 {
        return sym.ellipsis.chars().take(max_cols).collect();
    }
    let keep = max_cols - ell_w;
    let mut head = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > keep / 2 {
            break;
        }
        head.push(ch);
        used += w;
    }
    let mut tail = Vec::new();
    let mut tail_w = 0usize;
    for ch in s.chars().rev() {
        let w = ch.width().unwrap_or(0);
        if used + tail_w + w > keep {
            break;
        }
        tail.push(ch);
        tail_w += w;
    }
    let tail: String = tail.into_iter().rev().collect();
    format!("{head}{}{tail}", sym.ellipsis)
}

/// Pad to `width` display columns (format width counts chars, not columns).
pub fn pad(s: &str, width: usize) -> String {
    format!("{s}{}", " ".repeat(width.saturating_sub(display_width(s))))
}

/// `18,402`
pub fn format_count(n: u64) -> String {
    let raw = n.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (i, ch) in raw.chars().enumerate() {
        if i > 0 && (raw.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// `1 file`, `2 files`
pub fn plural(n: u64, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{} {noun}{s}", format_count(n))
}

/// IEC units: `15.6 KiB`, `528.1 MiB`.
pub fn format_bytes_iec(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {unit}")
    }
}

/// UTC `MM-DD HH:MM`, with the year when it differs from the current one.
pub fn format_utc_ns(ns: i64, current_year: i32) -> String {
    if ns <= 0 {
        return "-".to_string();
    }
    let secs = ns.div_euclid(1_000_000_000);
    let sod = secs.rem_euclid(86_400);
    let (hour, min) = (sod / 3_600, (sod % 3_600) / 60);
    let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
    if year != current_year {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}")
    } else {
        format!("{month:02}-{day:02} {hour:02}:{min:02}")
    }
}

pub fn current_utc_year() -> i32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    civil_from_days(secs.div_euclid(86_400)).0
}

/// Howard Hinnant's civil-from-days algorithm (UTC).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// POSIX shell quoting, applied only when needed, for commands the user may paste.
pub fn shell_quote(s: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "-_./:@=+,".contains(c);
    if !s.is_empty() && s.chars().all(safe) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_bar_matches_design_glyphs_and_width() {
        for sym in [Symbols::unicode(), Symbols::ascii()] {
            for ratio in [0.0, 0.37, 0.999, 1.0] {
                let (f, e) = sym.progress_bar(40, ratio);
                assert_eq!(display_width(&f) + display_width(&e), 40);
            }
        }
        assert_eq!(Symbols::unicode().progress_bar(4, 0.5).0, "██");
        assert_eq!(
            Symbols::ascii().progress_bar(4, 0.5),
            ("==".into(), "--".into())
        );
    }

    #[test]
    fn truncation_counts_columns() {
        let u = Symbols::unicode();
        let s = "/srv/data/uploads/2026/archive/report-final.pdf";
        assert_eq!(display_width(&truncate_middle(s, 28, &u)), 28);
        assert!(display_width(&truncate_middle("বাংলা ফোল্ডার/নথি.txt", 8, &u)) <= 8);
    }

    #[test]
    fn formatting() {
        assert_eq!(format_count(18_402), "18,402");
        assert_eq!(format_count(100), "100");
        assert_eq!(plural(1, "file"), "1 file");
        assert_eq!(format_bytes_iec(0), "0 B");
        assert_eq!(format_bytes_iec(16_000), "15.6 KiB");
        let ns = 1_798_135_440_000_000_000i64;
        assert_eq!(format_utc_ns(ns, 2026), "12-24 18:04");
        assert_eq!(format_utc_ns(ns, 2027), "2026-12-24 18:04");
    }

    #[test]
    fn untrusted_text_cannot_carry_escapes_or_break_a_shell() {
        assert_eq!(clean("a\x1b[2Jb\n"), "a?[2Jb?");
        assert_eq!(shell_quote("/srv/repo"), "/srv/repo");
        assert_eq!(shell_quote("/a b/it's"), "'/a b/it'\\''s'");
        assert!(!locale_is_utf8(Some("C")));
        assert!(!locale_is_utf8(Some("en_US.ISO-8859-1")));
        assert!(locale_is_utf8(Some("bn_BD.UTF-8")));
    }
}
