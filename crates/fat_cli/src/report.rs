//! Small terminal reports shared by identification and inspection commands.
//! Presentation only: widths and colors never change which evidence is shown.
use fat_core::finding::FindingSeverity;

use crate::style::Palette;
use crate::terminal_table;
use crate::terminal_text::{display_width, key_value, prefixed};

const DEFAULT_WIDTH: usize = 100;
const MAX_WIDTH: usize = 120;

/// One structured finding rendered through [`Report::finding`].
pub struct FindingEntry {
    pub severity: FindingSeverity,
    /// Primary location or identifier (for example `init/wifi.sh:10` or `TAINT-001`).
    pub location: String,
    /// Rule family, category, or status badge rendered beside the location.
    pub badge: Option<String>,
    /// Short title or matched expression.
    pub summary: String,
    /// Ordered key/value detail rows indented beneath the finding header.
    pub details: Vec<(String, String)>,
    /// Optional code or decompilation blocks indented beneath details.
    pub blocks: Vec<(String, String)>,
}

pub struct Report {
    palette: Palette,
    width: usize,
    lines: Vec<String>,
    at_section_start: bool,
}

impl Report {
    pub fn new(title: &str) -> Self {
        Self::with_palette(title, Palette::stdout())
    }

    pub fn with_palette(title: &str, palette: Palette) -> Self {
        Self::with_layout(title, palette, terminal_width())
    }

    pub(crate) fn with_layout(title: &str, palette: Palette, width: usize) -> Self {
        let mut report = Self {
            palette,
            width: width.clamp(1, MAX_WIDTH),
            lines: Vec::new(),
            at_section_start: false,
        };
        report.text(palette.heading(title));
        report.lines.push(palette.muted("─".repeat(report.width)));
        report.at_section_start = true;
        report
    }

    pub fn palette(&self) -> Palette {
        self.palette
    }

    pub fn section(&mut self, title: &str) {
        self.blank();
        let title_width = display_width(title);
        if title_width + 3 <= self.width {
            self.lines.push(format!(
                "{} {}",
                self.palette.heading(title),
                self.palette.muted("─".repeat(self.width - title_width - 1))
            ));
        } else {
            self.text(self.palette.heading(title));
        }
        self.at_section_start = true;
    }

    pub fn kv(&mut self, key: &str, value: impl AsRef<str>) {
        self.lines
            .extend(key_value(key, value.as_ref(), self.width, self.palette));
        self.at_section_start = false;
    }

    pub fn text(&mut self, text: impl AsRef<str>) {
        self.lines
            .extend(prefixed("", "", text.as_ref(), self.width, self.palette));
        self.at_section_start = false;
    }

    pub fn table(&mut self, headers: &[&str], rows: &[Vec<String>]) {
        self.lines.extend(terminal_table::render(
            headers,
            rows,
            self.width,
            self.palette,
        ));
        self.at_section_start = false;
    }

    /// Append one pre-formatted line verbatim. Callers that already wrapped
    /// their text (or that must keep a word sequence intact) bypass `text`.
    pub fn raw_line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
        self.at_section_start = false;
    }

    /// Format a severity label (`CRIT`/`HIGH`/`MED`/`LOW`/`INFO`) using the
    /// report's palette so every command styles severities identically.
    pub fn severity(&self, severity: FindingSeverity) -> String {
        let label = match severity {
            FindingSeverity::Critical => "CRIT",
            FindingSeverity::High => "HIGH",
            FindingSeverity::Medium => "MED",
            FindingSeverity::Low => "LOW",
            FindingSeverity::Info => "INFO",
        };
        match severity {
            FindingSeverity::Critical | FindingSeverity::High => self.palette.bad(label),
            FindingSeverity::Medium => self.palette.warn(label),
            FindingSeverity::Low | FindingSeverity::Info => self.palette.info(label),
        }
    }

    /// Render a single structured finding with a styled severity badge,
    /// location/id, optional category tag, summary, and indented details.
    pub fn finding(&mut self, entry: &FindingEntry) {
        if !self.at_section_start {
            self.blank();
        }
        self.at_section_start = false;
        let sev = self.severity(entry.severity);
        let loc = self.palette.info(&entry.location);
        let mut head = format!("{sev}  {loc}");
        if let Some(badge) = entry.badge.as_deref().filter(|value| !value.is_empty()) {
            head.push(' ');
            head.push_str(&self.palette.code(format!("[{badge}]")));
        }
        if !entry.summary.is_empty() {
            head.push(' ');
            head.push_str(&entry.summary);
        }
        self.lines
            .extend(prefixed("", "  ", &head, self.width, self.palette));

        for (label, value) in &entry.details {
            let first = format!("  {}: ", self.palette.key(label));
            self.lines
                .extend(prefixed(&first, "    ", value, self.width, self.palette));
        }

        for (label, body) in &entry.blocks {
            self.lines.extend(prefixed(
                "  ",
                "  ",
                &self.palette.key(format!("{label}:")),
                self.width,
                self.palette,
            ));
            let rule_width = self.width.saturating_sub(2).clamp(1, 60);
            self.lines
                .push(format!("  {}", self.palette.muted("─".repeat(rule_width))));
            for line in body.lines() {
                self.lines
                    .extend(prefixed("    ", "    ", line, self.width, self.palette));
            }
            self.lines
                .push(format!("  {}", self.palette.muted("─".repeat(rule_width))));
        }
    }

    /// Render a muted empty-state message when a sweep found nothing.
    pub fn empty(&mut self, message: impl AsRef<str>) {
        self.blank();
        self.text(self.palette.muted(message.as_ref()));
    }

    pub fn finish(self) -> String {
        self.lines.join("\n")
    }

    fn blank(&mut self) {
        if self.lines.last().is_some_and(|line| !line.is_empty()) {
            self.lines.push(String::new());
        }
    }
}

pub(super) fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|width| *width > 0)
        .or_else(stdout_width)
        .unwrap_or(DEFAULT_WIDTH)
        .min(MAX_WIDTH)
}

#[cfg(unix)]
fn stdout_width() -> Option<usize> {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: ioctl receives a valid pointer to the fixed-size winsize buffer.
    // It writes no more than that buffer; the initialized value is read only on success.
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
        // SAFETY: the buffer was zero-initialized and ioctl succeeded.
        let width = usize::from(unsafe { size.assume_init() }.ws_col);
        (width > 0).then_some(width)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn stdout_width() -> Option<usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn palette(styled: bool) -> Palette {
        Palette::stdout_with_color(Some(if styled { "always" } else { "never" }))
    }
    fn plain(text: &str) -> String {
        crate::terminal_text::wrap(text, usize::MAX, false).join("\n")
    }

    #[test]
    fn widths_40_80_120_retain_long_cells_without_overflow() {
        for width in [40, 80, 120] {
            for styled in [false, true] {
                let mut report =
                    Report::with_layout("Firmware identification", palette(styled), width);
                report.section("Evidence");
                report.kv("Image", "/very/long/path/".repeat(12));
                report.kv("Mapping", "candidate");
                let rows = vec![
                    vec!["ASCII".into(), "0x00003298".into(), "Ω".repeat(200)],
                    vec![
                        "UTF-16LE".into(),
                        "0x00003364".into(),
                        "NXP LPC13XX IFLASH".into(),
                    ],
                ];
                report.table(&["Encoding", "Offset", "Identity string"], &rows);
                let output = report.finish();
                for line in output.lines() {
                    assert!(display_width(line) <= width, "width={width}: {line:?}");
                }
                let visible = plain(&output);
                assert_eq!(visible.matches("Ω").count(), 200, "{visible}");
                assert!(visible.contains("UTF-16LE"));
                assert!(visible.contains("0x00003364"));
                assert_eq!(output.contains('\u{1b}'), styled);
                if width >= 64 {
                    let lines = visible.lines().collect::<Vec<_>>();
                    let top = lines
                        .iter()
                        .position(|line| line.starts_with('┌'))
                        .expect("table has a top border");
                    let table_width = display_width(lines[top]);
                    assert!(lines[top..]
                        .iter()
                        .all(|line| display_width(line) == table_width));
                    assert!(lines.last().unwrap().starts_with('└'));
                    assert_eq!(
                        lines[top..]
                            .iter()
                            .filter(|line| { line.starts_with('├') })
                            .count(),
                        2,
                        "separate headers and logical rows, keeping wrapped cells together"
                    );
                }
            }
        }
    }

    #[test]
    fn narrow_and_ragged_tables_keep_every_header_and_value() {
        let mut report = Report::with_layout("Table", palette(false), 40);
        report.table(
            &["First", "Second"],
            &[
                vec!["alpha".into(), "beta".into(), "extra-value".into()],
                vec!["last-row".into()],
            ],
        );
        let output = report.finish();
        for expected in [
            "First",
            "Second",
            "Column 3",
            "alpha",
            "beta",
            "extra-value",
            "last-row",
        ] {
            assert!(output.contains(expected), "{output}");
        }
        assert!(output.lines().all(|line| display_width(line) <= 40));
    }

    #[test]
    fn finding_entries_respect_width_and_keep_color_invariant_layout() {
        for width in [40, 80, 120] {
            let render = |styled| {
                let mut report = Report::with_layout("Audit", palette(styled), width);
                report.section("Findings");
                report.finding(&FindingEntry {
                    severity: FindingSeverity::High,
                    location: "init/wifi.sh:10".into(),
                    badge: Some("sed-var-injection".into()),
                    summary: "sed -i \"s/$key=.*/$key=$newvalue/g\" $file".into(),
                    details: vec![(
                        "Provenance".into(),
                        "$2 → $key → sed -i \"s/$key=.*/$key=$newvalue/g\" $file".into(),
                    )],
                    blocks: vec![],
                });
                report.empty("No additional hits.");
                report.finish()
            };
            let plain_out = render(false);
            let styled_out = render(true);
            assert!(!plain_out.contains('\u{1b}'));
            assert!(styled_out.contains('\u{1b}'));
            assert_eq!(plain(&styled_out), plain_out);
            for line in plain_out.lines() {
                assert!(display_width(line) <= width, "width={width}: {line:?}");
            }
            assert!(plain_out.contains("HIGH"));
            assert!(plain_out.contains("init/wifi.sh:10"));
            assert!(plain_out.contains("[sed-var-injection]"));
            assert!(plain_out.contains("Provenance:"));
        }
    }

    #[test]
    fn styled_long_headings_unicode_and_multiline_values_are_not_clipped() {
        let mut report = Report::with_layout(&"heading ".repeat(25), palette(true), 40);
        report.section(&"section ".repeat(20));
        report.kv("Description", "first line\nsecond line");
        report.text(format!("{} {}", "漢字".repeat(20), "e\u{301}".repeat(20)));
        let output = report.finish();
        assert!(output.lines().all(|line| display_width(line) <= 40));
        let visible = plain(&output);
        assert_eq!(visible.matches("heading").count(), 25);
        assert_eq!(visible.matches("section").count(), 20);
        assert!(visible.contains("first line"));
        assert!(visible.contains("second line"));
        assert_eq!(visible.matches('漢').count(), 20);
    }
}
