//! CLI color system v1.0 (`cli-color-system.md`): six roles, three themes, one on/off rule.
//!
//! Components name a role, never a color. The default theme `ansi` leaves the actual colors to
//! the terminal palette; `muted` is SGR 2 (dim), never bright black, and no background is set.

use ratatui::style::{Color, Modifier, Style};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ThemeName {
    #[default]
    Ansi,
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    Off,
    Ansi16,
    Indexed,
    Rgb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Text,
    Muted,
    Accent,
    Success,
    Warning,
    Danger,
}

/// The environment variables that decide color, captured so the rule can be tested.
#[derive(Debug, Clone, Default)]
pub struct ColorEnv {
    pub no_color: Option<String>,
    pub force_color: Option<String>,
    pub term: Option<String>,
    pub colorterm: Option<String>,
}

impl ColorEnv {
    pub fn current() -> Self {
        let var = |k: &str| std::env::var(k).ok();
        Self {
            no_color: var("NO_COLOR"),
            force_color: var("FORCE_COLOR"),
            term: var("TERM"),
            colorterm: var("COLORTERM"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub name: ThemeName,
    pub depth: Depth,
    /// Bold, dim and reverse are allowed (a terminal, even under `NO_COLOR`).
    pub attrs: bool,
}

impl Theme {
    /// First match wins: flag, config, `NO_COLOR`, `FORCE_COLOR`, terminal check.
    pub fn resolve(
        name: ThemeName,
        flag: Option<ColorChoice>,
        config: Option<ColorChoice>,
        env: &ColorEnv,
        is_tty: bool,
    ) -> Self {
        let terminal = is_tty && env.term.as_deref() != Some("dumb");
        let explicit = [flag, config]
            .into_iter()
            .flatten()
            .find(|c| *c != ColorChoice::Auto);
        let force = env.force_color.as_deref().filter(|v| !v.is_empty());
        let color = match explicit {
            Some(c) => c == ColorChoice::Always,
            None if env.no_color.as_deref().is_some_and(|v| !v.is_empty()) => false,
            None => match force {
                Some("0") => false,
                Some(_) => true,
                None => terminal,
            },
        };
        let depth = if !color {
            Depth::Off
        } else if matches!(env.colorterm.as_deref(), Some("truecolor" | "24bit")) {
            Depth::Rgb
        } else if env.term.as_deref().is_some_and(|t| t.contains("256color")) {
            Depth::Indexed
        } else {
            Depth::Ansi16
        };
        Self {
            name,
            depth,
            attrs: terminal || color,
        }
    }

    fn color(&self, role: Role) -> Option<Color> {
        if self.depth == Depth::Off || role == Role::Text {
            return None;
        }
        // Hex themes need at least 256 colors; otherwise fall back to the `ansi` codes.
        let hex = match (self.name, self.depth) {
            (ThemeName::Ansi, _) | (_, Depth::Ansi16 | Depth::Off) => None,
            (ThemeName::Dark, _) => Some(match role {
                Role::Muted => ((0x94, 0x94, 0x94), 246),
                Role::Accent => ((0x52, 0xB7, 0x88), 72),
                Role::Success => ((0x5F, 0xD7, 0xAF), 79),
                Role::Warning => ((0xFF, 0xD7, 0x5F), 221),
                Role::Danger | Role::Text => ((0xFF, 0x5F, 0x5F), 203),
            }),
            (ThemeName::Light, _) => Some(match role {
                Role::Muted => ((0x5F, 0x5F, 0x5F), 59),
                Role::Accent => ((0x1B, 0x6E, 0x4A), 23),
                Role::Success => ((0x00, 0x5F, 0x5F), 23),
                Role::Warning => ((0x87, 0x5F, 0x00), 94),
                Role::Danger | Role::Text => ((0x87, 0x00, 0x00), 88),
            }),
        };
        match hex {
            Some(((r, g, b), _)) if self.depth == Depth::Rgb => Some(Color::Rgb(r, g, b)),
            Some((_, index)) => Some(Color::Indexed(index)),
            None => match role {
                Role::Accent | Role::Success => Some(Color::Green),
                Role::Warning => Some(Color::Yellow),
                Role::Danger => Some(Color::Red),
                Role::Muted | Role::Text => None,
            },
        }
    }

    pub fn style(&self, role: Role) -> Style {
        match self.color(role) {
            Some(c) => Style::default().fg(c),
            None if role == Role::Muted && self.attrs => {
                Style::default().add_modifier(Modifier::DIM)
            }
            None => Style::default(),
        }
    }

    pub fn text(&self) -> Style {
        Style::default()
    }
    pub fn muted(&self) -> Style {
        self.style(Role::Muted)
    }
    pub fn accent(&self) -> Style {
        self.style(Role::Accent)
    }
    pub fn success(&self) -> Style {
        self.style(Role::Success)
    }
    pub fn warning(&self) -> Style {
        self.style(Role::Warning)
    }
    pub fn danger(&self) -> Style {
        self.style(Role::Danger)
    }
    /// Headings, table headers and command names.
    pub fn bold(&self) -> Style {
        if self.attrs {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    }
    /// The word `Delete` in a question about deleting (never used with success or warning).
    pub fn danger_word(&self) -> Style {
        self.danger().patch(self.bold())
    }
    /// Selection and active tab: reverse video, never a background color.
    pub fn selected(&self) -> Style {
        Style::default().add_modifier(Modifier::REVERSED)
    }

    /// Wrap `text` in escape codes for plain CLI output.
    pub fn paint(&self, text: &str, role: Role) -> String {
        self.escape(text, self.style(role))
    }

    pub fn paint_danger_word(&self, text: &str) -> String {
        self.escape(text, self.danger_word())
    }

    pub fn paint_bold(&self, text: &str, role: Role) -> String {
        self.escape(text, self.style(role).patch(self.bold()))
    }

    fn escape(&self, text: &str, style: Style) -> String {
        let mut codes: Vec<String> = Vec::new();
        if style.add_modifier.contains(Modifier::BOLD) {
            codes.push("1".to_string());
        }
        if style.add_modifier.contains(Modifier::DIM) {
            codes.push("2".to_string());
        }
        match style.fg {
            Some(Color::Blue) => codes.push("34".to_string()),
            Some(Color::Green) => codes.push("32".to_string()),
            Some(Color::Yellow) => codes.push("33".to_string()),
            Some(Color::Red) => codes.push("31".to_string()),
            Some(Color::Indexed(i)) => codes.push(format!("38;5;{i}")),
            Some(Color::Rgb(r, g, b)) => codes.push(format!("38;2;{r};{g};{b}")),
            _ => {}
        }
        if codes.is_empty() {
            text.to_string()
        } else {
            format!("\x1b[{}m{text}\x1b[0m", codes.join(";"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> ColorEnv {
        ColorEnv {
            term: Some("xterm".to_string()),
            ..ColorEnv::default()
        }
    }

    fn resolve(flag: Option<ColorChoice>, env: &ColorEnv, tty: bool) -> Theme {
        Theme::resolve(ThemeName::Ansi, flag, None, env, tty)
    }

    #[test]
    fn color_rule_is_first_match_wins() {
        let mut e = env();
        assert_eq!(resolve(None, &e, true).depth, Depth::Ansi16);
        assert_eq!(resolve(None, &e, false).depth, Depth::Off);

        e.force_color = Some("1".to_string());
        assert_eq!(resolve(None, &e, false).depth, Depth::Ansi16);

        e.no_color = Some("1".to_string());
        assert_eq!(resolve(None, &e, true).depth, Depth::Off);
        assert!(resolve(None, &e, true).attrs, "dim/bold stay on a terminal");
        assert_eq!(
            resolve(Some(ColorChoice::Always), &e, false).depth,
            Depth::Ansi16
        );
        assert_eq!(
            resolve(Some(ColorChoice::Never), &env(), true).depth,
            Depth::Off
        );

        let mut e = env();
        e.force_color = Some("0".to_string());
        assert_eq!(resolve(None, &e, true).depth, Depth::Off);
        let mut e = env();
        e.term = Some("dumb".to_string());
        let t = resolve(None, &e, true);
        assert_eq!(t.depth, Depth::Off);
        assert!(!t.attrs);
    }

    #[test]
    fn ansi_theme_uses_the_specified_sgr_codes() {
        let t = resolve(None, &env(), true);
        assert_eq!(t.paint("x", Role::Muted), "\x1b[2mx\x1b[0m");
        assert_eq!(t.paint("x", Role::Accent), "\x1b[32mx\x1b[0m");
        assert_eq!(t.paint("x", Role::Success), "\x1b[32mx\x1b[0m");
        assert_eq!(t.paint("x", Role::Warning), "\x1b[33mx\x1b[0m");
        assert_eq!(t.paint("x", Role::Danger), "\x1b[31mx\x1b[0m");
        assert_eq!(t.paint("x", Role::Text), "x");
        assert_eq!(resolve(None, &env(), false).paint("x", Role::Danger), "x");
    }

    #[test]
    fn hex_themes_fall_back_by_color_depth() {
        let mut e = env();
        let dark = |e: &ColorEnv| {
            Theme::resolve(ThemeName::Dark, None, None, e, true).paint("x", Role::Accent)
        };
        assert_eq!(dark(&e), "\x1b[32mx\x1b[0m");
        e.term = Some("xterm-256color".to_string());
        assert_eq!(dark(&e), "\x1b[38;5;72mx\x1b[0m");
        e.colorterm = Some("truecolor".to_string());
        assert_eq!(dark(&e), "\x1b[38;2;82;183;136mx\x1b[0m");
    }

    #[test]
    fn no_style_ever_sets_a_background() {
        for name in [ThemeName::Ansi, ThemeName::Dark, ThemeName::Light] {
            let mut e = env();
            e.colorterm = Some("truecolor".to_string());
            let t = Theme::resolve(name, None, None, &e, true);
            for style in [
                t.text(),
                t.muted(),
                t.accent(),
                t.success(),
                t.warning(),
                t.danger(),
                t.selected(),
            ] {
                assert_eq!(style.bg, None);
            }
        }
    }
}
