//! Live TTY progress for long-running crypto analysis commands.
//!
//! Everything here writes strictly to stderr and stays completely inert when
//! stderr is not a terminal or when JSON output is requested. The layout is
//! deliberately compact: one header line, one live spinner row, and one
//! breadcrumb per completed or skipped stage so the final stdout report starts
//! cleanly beneath the progress session.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

use crate::style::Palette;
use crate::terminal_text::{display_width, file_label};

const DEFAULT_WIDTH: usize = 96;
const MIN_WIDTH: usize = 24;
const MAX_WIDTH: usize = 120;
const STAGE_NAME_COLUMN: usize = 22;
/// One column for the spinner glyph and one for the separating space.
const SPINNER_PREFIX_WIDTH: usize = 2;
const BAR_WIDTH: usize = 10;
const ITEM_CAP_WITH_NOTE: usize = 26;
const ITEM_MIN_WITH_NOTE: usize = 14;
const THROTTLE_INTERVAL: Duration = Duration::from_millis(65);
const ETA_MIN_CURRENT: usize = 3;
const ETA_MIN_ELAPSED: Duration = Duration::from_millis(500);
const SPINNER_TICK: Duration = Duration::from_millis(120);
const SPINNER_FRAMES: &str = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";

/// Live progress renderer for `fat crypto` / `fat crypto-extract`.
///
/// Constructing it with `silent = true` or a non-TTY stderr yields an inert
/// handle that never allocates a progress bar and never writes a byte.
pub(crate) struct CryptoProgress {
    enabled: bool,
    pb: Option<ProgressBar>,
    palette: Palette,
    width: usize,
    stage_index: usize,
    stage_total: usize,
    stage_name: String,
    stage_started: Option<Instant>,
    started: Instant,
    last_draw: Option<Instant>,
}

impl CryptoProgress {
    /// Create a live TTY progress renderer on stderr.
    pub(crate) fn new(command_label: &str, target_file: &Path, silent: bool) -> Self {
        if silent || !std::io::stderr().is_terminal() {
            return Self::inert();
        }

        let palette = Palette::stderr();
        let width = stderr_width();

        let target_lossy = target_file.to_string_lossy();
        let target_label = file_label(&target_lossy);
        let target_name = if target_label.is_empty() {
            "unknown"
        } else {
            target_label
        };
        let size_bytes = std::fs::metadata(target_file)
            .ok()
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len());
        let header = format_header_line(&palette, width, command_label, target_name, size_bytes);
        {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{header}");
        }

        Self {
            enabled: true,
            pb: None,
            palette,
            width,
            stage_index: 0,
            stage_total: 0,
            stage_name: String::new(),
            stage_started: None,
            started: Instant::now(),
            last_draw: None,
        }
    }

    fn inert() -> Self {
        Self {
            enabled: false,
            pb: None,
            palette: Palette::stdout_with_color(Some("never")),
            width: MIN_WIDTH,
            stage_index: 0,
            stage_total: 0,
            stage_name: String::new(),
            stage_started: None,
            started: Instant::now(),
            last_draw: None,
        }
    }

    /// Enter a named stage with an indeterminate spinner line.
    pub(crate) fn start_stage(
        &mut self,
        stage_index: usize,
        stage_total: usize,
        name: &str,
        detail: &str,
    ) {
        if !self.enabled {
            return;
        }
        self.clear_active_bar();
        self.stage_index = stage_index;
        self.stage_total = stage_total;
        self.stage_name.clear();
        self.stage_name.push_str(name.trim());
        self.stage_started = Some(Instant::now());
        self.last_draw = None;
        let tag = stage_tag(self.stage_index, self.stage_total);
        let message =
            format_indeterminate_message(&self.palette, self.width, &tag, &self.stage_name, detail);
        let pb = ProgressBar::with_draw_target(Some(0), ProgressDrawTarget::stderr());
        pb.set_style(
            ProgressStyle::with_template("{spinner} {msg}")
                .expect("crypto progress template is static")
                .tick_chars(SPINNER_FRAMES),
        );
        // Seed the message before the steady tick starts so the first frame is
        // never painted blank and no previous stage can flash through.
        pb.set_message(message);
        pb.enable_steady_tick(SPINNER_TICK);
        self.pb = Some(pb);
    }

    /// Update detail text on the active stage.
    pub(crate) fn update_detail(&mut self, detail: &str) {
        if self.pb.is_none() {
            return;
        }
        let tag = stage_tag(self.stage_index, self.stage_total);
        let message =
            format_indeterminate_message(&self.palette, self.width, &tag, &self.stage_name, detail);
        self.show_message(message);
    }

    /// Update determinate item progress within the active stage.
    pub(crate) fn update_counter(
        &mut self,
        current: usize,
        total: usize,
        item: &str,
        note: Option<&str>,
    ) {
        if self.pb.is_none() {
            return;
        }
        let now = Instant::now();
        let force = current == 1 || current >= total;
        let throttled = self
            .last_draw
            .is_some_and(|last| now.duration_since(last) < THROTTLE_INTERVAL);
        if !force && throttled {
            return;
        }
        let elapsed = self
            .stage_started
            .map(|started| now.duration_since(started))
            .unwrap_or_default();
        let eta = compute_eta(current, total, elapsed);
        let tag = stage_tag(self.stage_index, self.stage_total);
        let message = format_counter_message(
            &self.palette,
            self.width,
            &CounterLine {
                stage_tag: &tag,
                stage_name: &self.stage_name,
                current,
                total,
                elapsed,
                eta,
                note,
                item,
            },
        );
        if let Some(pb) = &self.pb {
            pb.set_message(message);
        }
        self.last_draw = Some(now);
    }

    /// Complete the active stage and persist a compact breadcrumb.
    pub(crate) fn finish_stage(&mut self, summary: &str) {
        if !self.enabled {
            return;
        }
        self.clear_active_bar();
        let elapsed = self
            .stage_started
            .take()
            .map(|started| started.elapsed())
            .unwrap_or_default();
        let line = format_stage_done_line(
            &self.palette,
            self.width,
            &self.stage_name,
            summary,
            elapsed,
        );
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
        self.stage_index = 0;
        self.stage_total = 0;
        self.stage_name.clear();
        self.last_draw = None;
    }

    /// Record a stage that did not run without cluttering the report with a
    /// spinner during a no-op.
    pub(crate) fn skip_stage(&mut self, name: &str, reason: &str) {
        if !self.enabled {
            return;
        }
        self.clear_active_bar();
        self.stage_index = 0;
        self.stage_total = 0;
        self.stage_name.clear();
        self.stage_started = None;
        self.last_draw = None;
        let line = format_stage_skip_line(&self.palette, self.width, name, reason);
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }

    /// Finish the progress session, clearing the spinner and leaving one muted
    /// footer line followed by a blank line before the stdout report.
    pub(crate) fn finish(mut self) {
        if !self.enabled {
            return;
        }
        self.clear_active_bar();
        self.stage_started = None;
        let footer = self.palette.muted(format!(
            "Done in {}",
            format_duration(self.started.elapsed())
        ));
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{footer}");
        let _ = writeln!(stderr);
    }

    fn clear_active_bar(&mut self) {
        if let Some(pb) = self.pb.take() {
            pb.finish_and_clear();
        }
    }

    fn show_message(&mut self, message: String) {
        if let Some(pb) = &self.pb {
            pb.set_message(message);
            self.last_draw = Some(Instant::now());
        }
    }
}

impl Drop for CryptoProgress {
    fn drop(&mut self) {
        self.clear_active_bar();
    }
}

struct CounterLine<'a> {
    stage_tag: &'a str,
    stage_name: &'a str,
    current: usize,
    total: usize,
    elapsed: Duration,
    eta: Option<Duration>,
    note: Option<&'a str>,
    item: &'a str,
}

fn stage_tag(stage_index: usize, stage_total: usize) -> String {
    if stage_index == 0 || stage_total == 0 {
        String::new()
    } else {
        format!("[{stage_index}/{stage_total}]")
    }
}

/// Maximum visible width of the message portion of `{spinner} {msg}` so the
/// full live line stays strictly shorter than the terminal width and never
/// wraps onto a second row (which would corrupt spinner redraws).
fn max_message_width(width: usize) -> usize {
    width.saturating_sub(SPINNER_PREFIX_WIDTH + 1)
}

fn stderr_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|width| *width > 0)
        .or_else(stderr_ioctl_width)
        .unwrap_or(DEFAULT_WIDTH)
        .clamp(MIN_WIDTH, MAX_WIDTH)
}

#[cfg(unix)]
fn stderr_ioctl_width() -> Option<usize> {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: ioctl receives a valid pointer to the fixed-size winsize buffer.
    // It writes no more than that buffer; the initialized value is read only on success.
    if unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
        // SAFETY: the buffer was zero-initialized and ioctl succeeded.
        let width = usize::from(unsafe { size.assume_init() }.ws_col);
        (width > 0).then_some(width)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn stderr_ioctl_width() -> Option<usize> {
    None
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = "KB";
    // Step up a unit when one-decimal rounding would print "1024.0".
    while value >= 1023.95 {
        match unit {
            "KB" => {
                value /= 1024.0;
                unit = "MB";
            }
            "MB" => {
                value /= 1024.0;
                unit = "GB";
            }
            "GB" => {
                value /= 1024.0;
                unit = "TB";
            }
            _ => break,
        }
    }
    format!("{value:.1} {unit}")
}

fn format_duration(duration: Duration) -> String {
    let total_secs = duration.as_secs();
    if total_secs < 60 {
        format!("{:.1}s", duration.as_secs_f64())
    } else {
        let minutes = total_secs / 60;
        let seconds = total_secs % 60;
        format!("{minutes}m {seconds}s")
    }
}

/// Compact duration used inside the live counter row: no space in minute
/// forms and no verbose suffix, keeping room for the filename.
fn format_compact_duration(duration: Duration) -> String {
    let total_secs = duration.as_secs();
    if total_secs < 60 {
        format!("{:.1}s", duration.as_secs_f64())
    } else {
        format!("{}m{}s", total_secs / 60, total_secs % 60)
    }
}

fn format_eta(remaining: Duration) -> String {
    let secs = remaining.as_secs_f64().round().max(1.0) as u64;
    if secs < 60 {
        format!("~{secs}s")
    } else {
        format!("~{}m{}s", secs / 60, secs % 60)
    }
}

fn compute_eta(current: usize, total: usize, elapsed: Duration) -> Option<Duration> {
    if current < ETA_MIN_CURRENT || total <= current || elapsed < ETA_MIN_ELAPSED {
        return None;
    }
    let elapsed_secs = elapsed.as_secs_f64();
    let remaining_items = (total - current) as f64;
    let remaining_secs = elapsed_secs / current as f64 * remaining_items;
    if remaining_secs.is_finite() && remaining_secs > 0.0 {
        Some(Duration::from_secs_f64(remaining_secs))
    } else {
        None
    }
}

/// Truncate plain `text` to at most `max_width` visible terminal columns,
/// appending an ellipsis only when shortening is required.
fn truncate_to_width(text: &str, max_width: usize) -> String {
    if display_width(text) <= max_width {
        return text.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    let budget = max_width.saturating_sub(1);
    let mut out = String::new();
    let mut visible = 0usize;
    for character in text.chars() {
        let mut buffer = [0u8; 4];
        let cell_width = display_width(character.encode_utf8(&mut buffer));
        if visible + cell_width > budget {
            break;
        }
        out.push(character);
        visible += cell_width;
    }
    out.push('…');
    out
}

fn format_header_line(
    palette: &Palette,
    width: usize,
    command_label: &str,
    target_name: &str,
    bytes: Option<u64>,
) -> String {
    let max_line = width.saturating_sub(1);
    if max_line < 4 {
        return truncate_to_width(target_name, max_line);
    }
    let label = command_label.trim();
    let label = if label.is_empty() { "fat" } else { label };
    let size_suffix = bytes
        .map(|len| format!(" ({})", format_bytes(len)))
        .unwrap_or_default();
    let (label, size_suffix) = if display_width(label) + 3 + display_width(&size_suffix) >= max_line
    {
        let label_budget = max_line.saturating_sub(3);
        (truncate_to_width(label, label_budget), String::new())
    } else {
        (label.to_string(), size_suffix)
    };
    let fixed = display_width(&label) + 3 + display_width(&size_suffix);
    let target_budget = max_line.saturating_sub(fixed);
    let target_text = truncate_to_width(target_name, target_budget);
    let suffix = if size_suffix.is_empty() {
        String::new()
    } else {
        palette.muted(size_suffix)
    };
    format!(
        "{} · {}{suffix}",
        palette.muted(label),
        palette.key(&target_text)
    )
}

/// Format `{tag} {name}` within `budget` visible columns, truncating the name
/// (or, on extremely narrow layouts, the tag) so the result never overflows.
fn format_head(palette: &Palette, tag: &str, name: &str, budget: usize) -> (String, usize) {
    if budget == 0 {
        return (String::new(), 0);
    }
    let name = name.trim();
    if tag.is_empty() {
        let truncated = truncate_to_width(name, budget);
        let width = display_width(&truncated);
        return (palette.key(&truncated), width);
    }
    let tag_width = display_width(tag);
    if tag_width + 1 >= budget {
        let truncated = truncate_to_width(tag, budget);
        let width = display_width(&truncated);
        return (palette.muted(&truncated), width);
    }
    let name_budget = budget - tag_width - 1;
    let name_truncated = truncate_to_width(name, name_budget);
    let name_width = display_width(&name_truncated);
    if name_width == 0 {
        return (palette.muted(tag), tag_width);
    }
    let text = format!("{} {}", palette.muted(tag), palette.key(&name_truncated));
    (text, tag_width + 1 + name_width)
}

fn format_indeterminate_message(
    palette: &Palette,
    width: usize,
    stage_tag: &str,
    stage_name: &str,
    detail: &str,
) -> String {
    let max_msg = max_message_width(width);
    if max_msg == 0 {
        return String::new();
    }
    let tag = stage_tag.trim();
    let detail = detail.trim();
    if detail.is_empty() {
        return format_head(palette, tag, stage_name, max_msg).0;
    }
    let detail_width = display_width(detail);
    let reserved_detail = detail_width.min(16);
    let head_budget = max_msg.saturating_sub(3 + reserved_detail);
    let (head, head_width) = format_head(palette, tag, stage_name, head_budget);
    let available = max_msg.saturating_sub(head_width + 3);
    if available == 0 {
        return head;
    }
    let detail_truncated = truncate_to_width(detail, available);
    if detail_truncated.is_empty() {
        return head;
    }
    let mut out = head;
    out.push_str(" · ");
    out.push_str(&palette.muted(&detail_truncated));
    debug_assert!(display_width(&out) <= max_msg);
    out
}

fn format_counter_message(palette: &Palette, width: usize, line: &CounterLine<'_>) -> String {
    let max_msg = max_message_width(width);
    if max_msg == 0 {
        return String::new();
    }

    let fraction = if line.total == 0 {
        0.0
    } else {
        (line.current as f32 / line.total as f32).clamp(0.0, 1.0)
    };
    let count_plain = format!("{}/{}", line.current, line.total);
    let count_width = display_width(&count_plain);

    let elapsed_plain = format_compact_duration(line.elapsed);
    let elapsed_width = display_width(&elapsed_plain);
    let eta_plain = line.eta.map(format_eta);
    let timing_full = match &eta_plain {
        Some(eta) => format!("{elapsed_plain} ({eta})"),
        None => elapsed_plain.clone(),
    };
    let timing_full_width = display_width(&timing_full);

    let tag = line.stage_tag.trim();
    let tag_width = display_width(tag);
    let name = line.stage_name.trim();
    let name_width = display_width(name);
    let min_head_width = if tag.is_empty() {
        name_width.min(8)
    } else if name_width == 0 {
        tag_width
    } else {
        tag_width + 1 + name_width.min(8)
    };

    let pct_width = format!(" {:.0}%", fraction * 100.0).len();
    let reserve_full = 2 + timing_full_width;
    let reserve_elapsed = 2 + elapsed_width;

    // Step the bar down on narrow terminals while keeping a usable head and
    // the current/total counter on one row.
    let mut selection = None;
    for bar_width in [BAR_WIDTH, 6, 4, 0] {
        let core_suffix = 2 + bar_width + pct_width + 2 + count_width;
        if min_head_width + core_suffix > max_msg {
            continue;
        }
        let head_budget = if max_msg.saturating_sub(core_suffix + reserve_full) >= min_head_width {
            max_msg - core_suffix - reserve_full
        } else if max_msg.saturating_sub(core_suffix + reserve_elapsed) >= min_head_width {
            max_msg - core_suffix - reserve_elapsed
        } else {
            max_msg - core_suffix
        };
        selection = Some((Some(bar_width), head_budget));
        break;
    }
    let (bar_width, head_budget) = match selection {
        Some(selected) => selected,
        None => {
            // Drop the bar/pct entirely and shorten the head so the count
            // still fits without wrapping.
            let core_suffix = 2 + count_width;
            let head_budget = max_msg.saturating_sub(core_suffix);
            if head_budget == 0 {
                return truncate_to_width(&count_plain, max_msg);
            }
            (None, head_budget)
        }
    };

    let (head, mut used) = format_head(palette, tag, line.stage_name, head_budget);
    let mut out = head;

    if let Some(bar_width) = bar_width {
        let bar = palette.bar(fraction, bar_width);
        let bar_visible_width = display_width(&bar);
        if used + 2 + bar_visible_width + 2 + count_width <= max_msg {
            out.push_str("  ");
            out.push_str(&bar);
            out.push_str("  ");
            out.push_str(&count_plain);
            used += 2 + bar_visible_width + 2 + count_width;
        } else if used + 2 + count_width <= max_msg {
            out.push_str("  ");
            out.push_str(&count_plain);
            used += 2 + count_width;
        }
    } else if used + 2 + count_width <= max_msg {
        out.push_str("  ");
        out.push_str(&count_plain);
        used += 2 + count_width;
    }

    if used + 2 + elapsed_width <= max_msg {
        let timing = if eta_plain.is_some() && used + 2 + timing_full_width <= max_msg {
            timing_full.as_str()
        } else {
            elapsed_plain.as_str()
        };
        let timing_width = display_width(timing);
        out.push_str("  ");
        out.push_str(&palette.muted(timing));
        used += 2 + timing_width;
    }

    let item_raw = line.item.trim();
    let item_base = if item_raw.is_empty() {
        ""
    } else {
        file_label(item_raw)
    };
    let note = line.note.map(str::trim).filter(|note| !note.is_empty());

    if item_base.is_empty() {
        if let Some(note) = note {
            let note_width = display_width(note);
            if used + 3 + note_width <= max_msg {
                out.push_str(" · ");
                out.push_str(&palette.muted(note));
                used += 3 + note_width;
            }
        }
    } else {
        // Reserve room for the filename before spending space on the note.
        let remaining = max_msg.saturating_sub(used);
        if remaining >= 8 {
            let item_full_width = display_width(item_base);
            let mut show_note = false;
            let item_budget = if let Some(note) = note {
                let note_suffix_width = 3 + display_width(note);
                let available_for_item = remaining.saturating_sub(2 + note_suffix_width);
                let full_fits_with_note = item_full_width <= available_for_item;
                let truncated_fits_with_note = available_for_item >= ITEM_MIN_WITH_NOTE;
                if available_for_item >= 6 && (full_fits_with_note || truncated_fits_with_note) {
                    show_note = true;
                    item_full_width
                        .min(ITEM_CAP_WITH_NOTE)
                        .min(available_for_item)
                } else {
                    remaining - 2
                }
            } else {
                remaining - 2
            };
            let item_text = truncate_to_width(item_base, item_budget);
            let item_width = display_width(&item_text);
            if item_width > 0 {
                out.push_str("  ");
                out.push_str(&palette.muted(&item_text));
                used += 2 + item_width;
                if show_note {
                    if let Some(note) = note {
                        let note_width = display_width(note);
                        if used + 3 + note_width <= max_msg {
                            out.push_str(" · ");
                            out.push_str(&palette.muted(note));
                            used += 3 + note_width;
                        }
                    }
                }
            }
        }
    }

    debug_assert!(used <= max_msg);
    debug_assert!(display_width(&out) <= max_msg);
    out
}

fn format_stage_done_line(
    palette: &Palette,
    width: usize,
    name: &str,
    summary: &str,
    elapsed: Duration,
) -> String {
    let max_line = width.saturating_sub(1);
    let duration_plain = format_duration(elapsed);
    let duration_width = display_width(&duration_plain);
    let name_column = STAGE_NAME_COLUMN.min(max_line.saturating_sub(2 + 1 + 3 + duration_width));
    let name = truncate_to_width(name.trim(), name_column);
    let name_width = display_width(&name);
    let padding = " ".repeat(name_column.saturating_sub(name_width));
    let fixed = 2 + name_column + 1 + 3 + duration_width;
    let summary_budget = max_line.saturating_sub(fixed);
    let summary_plain = summary.trim();
    let summary_text = if summary_plain.is_empty() {
        truncate_to_width("done", summary_budget)
    } else {
        truncate_to_width(summary_plain, summary_budget)
    };
    format!(
        "{} {}{padding} {}   {}",
        palette.check_glyph(true),
        palette.key(&name),
        summary_text,
        palette.muted(&duration_plain)
    )
}

fn format_skip_reason(reason: &str) -> String {
    let reason = reason.trim();
    if reason.is_empty() {
        "skipped".to_string()
    } else if reason
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("skipped"))
    {
        reason.to_string()
    } else {
        format!("skipped ({reason})")
    }
}

fn format_stage_skip_line(palette: &Palette, width: usize, name: &str, reason: &str) -> String {
    let max_line = width.saturating_sub(1);
    let name_column = STAGE_NAME_COLUMN.min(max_line.saturating_sub(2 + 1));
    let name = truncate_to_width(name.trim(), name_column);
    let name_width = display_width(&name);
    let padding = " ".repeat(name_column.saturating_sub(name_width));
    let padded_name = format!("{name}{padding}");
    let fixed = 2 + name_column + 1;
    let reason_budget = max_line.saturating_sub(fixed);
    let reason_text = format_skip_reason(reason);
    let reason_text = truncate_to_width(&reason_text, reason_budget);
    format!(
        "{} {} {}",
        palette.muted("·"),
        palette.muted(&padded_name),
        palette.muted(&reason_text)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_palette() -> Palette {
        Palette::stdout_with_color(Some("never"))
    }

    fn styled_palette() -> Palette {
        Palette::stdout_with_color(Some("always"))
    }

    #[test]
    fn format_bytes_uses_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(18_842), "18.4 KB");
        assert_eq!(format_bytes(1_048_575), "1.0 MB");
        assert_eq!(format_bytes(2_200_000), "2.1 MB");
    }

    #[test]
    fn format_duration_scales_to_minutes() {
        assert_eq!(format_duration(Duration::from_millis(40)), "0.0s");
        assert_eq!(format_duration(Duration::from_millis(200)), "0.2s");
        assert_eq!(format_duration(Duration::from_millis(12_300)), "12.3s");
        assert_eq!(format_duration(Duration::from_millis(45_100)), "45.1s");
        assert_eq!(format_duration(Duration::from_millis(75_200)), "1m 15s");
        assert_eq!(
            format_compact_duration(Duration::from_millis(75_200)),
            "1m15s"
        );
    }

    #[test]
    fn format_eta_rounds_seconds_and_minutes() {
        assert_eq!(format_eta(Duration::from_millis(200)), "~1s");
        assert_eq!(format_eta(Duration::from_secs(25)), "~25s");
        assert_eq!(format_eta(Duration::from_secs(75)), "~1m15s");
    }

    #[test]
    fn compute_eta_waits_for_stable_sample() {
        assert_eq!(compute_eta(1, 10, Duration::from_secs(2)), None);
        assert_eq!(compute_eta(3, 10, Duration::from_millis(200)), None);
        assert_eq!(compute_eta(10, 10, Duration::from_secs(5)), None);
        assert_eq!(compute_eta(3, 3, Duration::from_secs(5)), None);
        assert_eq!(compute_eta(0, 0, Duration::from_secs(5)), None);
        assert_eq!(compute_eta(5, 3, Duration::from_secs(5)), None);
        let eta = compute_eta(3, 10, Duration::from_secs(3)).expect("stable sample yields eta");
        assert!((eta.as_secs_f64() - 7.0).abs() < 1e-6);
    }

    #[test]
    fn truncate_to_width_only_shortens_when_needed() {
        assert_eq!(truncate_to_width("hello", 10), "hello");
        assert_eq!(truncate_to_width("hello", 5), "hello");
        assert_eq!(truncate_to_width("hello", 4), "hel…");
        assert_eq!(display_width(&truncate_to_width("hello", 4)), 4);
        assert_eq!(truncate_to_width("hello", 1), "…");
        assert_eq!(truncate_to_width("hello", 0), "");
        assert_eq!(truncate_to_width("", 5), "");
        let wide = truncate_to_width("中文字符", 5);
        assert_eq!(wide, "中文…");
        assert_eq!(display_width(&wide), 5);
    }

    #[test]
    fn header_line_includes_size_and_fits_width() {
        let palette = plain_palette();
        let header = format_header_line(
            &palette,
            100,
            "fat crypto-extract",
            "libcompcpld.so.13.15.0",
            Some(18_842),
        );
        assert_eq!(
            header,
            "fat crypto-extract · libcompcpld.so.13.15.0 (18.4 KB)"
        );
        let narrow = format_header_line(
            &palette,
            60,
            "fat crypto-extract",
            "an_extremely_long_binary_name_that_goes_on_and_on.so.13.15.0",
            Some(18_842),
        );
        assert!(display_width(&narrow) < 60);
        assert!(narrow.contains('…'));
        let no_size = format_header_line(&palette, 100, "fat crypto", "libfoo.so", None);
        assert_eq!(no_size, "fat crypto · libfoo.so");
        let very_narrow = format_header_line(
            &palette,
            24,
            "fat crypto-extract",
            "libcompcpld.so.13.15.0",
            Some(18_842),
        );
        assert!(display_width(&very_narrow) < 24);
    }

    #[test]
    fn stage_message_respects_width_and_truncates_detail() {
        let palette = plain_palette();
        let short = format_indeterminate_message(
            &palette,
            80,
            "[2/4]",
            "Target binary",
            "rabin2 imports/exports/libs",
        );
        assert_eq!(short, "[2/4] Target binary · rabin2 imports/exports/libs");

        let long_detail = format_indeterminate_message(
            &palette,
            60,
            "[2/4]",
            "Static decompile",
            &"r2 analysis of a very long list of targets that keeps going ".repeat(4),
        );
        assert!(display_width(&long_detail) + 2 < 60);
        assert!(long_detail.contains('…'));

        let long_name = format_indeterminate_message(
            &styled_palette(),
            60,
            "[10/12]",
            "An exceptionally long stage name that cannot possibly fit in sixty columns",
            "detail",
        );
        assert!(display_width(&long_name) + 2 < 60);
    }

    #[test]
    fn counter_message_never_wraps_and_degrades_gracefully() {
        for width in [24, 30, 40, 60, 80, 100, 120] {
            for palette in [plain_palette(), styled_palette()] {
                let message = format_counter_message(
                    &palette,
                    width,
                    &CounterLine {
                        stage_tag: "[10/12]",
                        stage_name: "An unusually long stage name that must truncate",
                        current: 131,
                        total: 313,
                        elapsed: Duration::from_millis(18_200),
                        eta: Some(Duration::from_secs(25)),
                        note: Some("4 updaters · 12 crypto binaries · extra verbose note"),
                        item: "/usr/local/lib/a_very_long_shared_object_filename_that_keeps_going_and_going.so.13.15.0",
                    },
                );
                assert!(
                    display_width(&message) + 2 < width,
                    "width {width}: {:?} has width {}",
                    message,
                    display_width(&message)
                );
            }
        }
    }

    #[test]
    fn counter_message_includes_live_fields_when_spacious() {
        let message = format_counter_message(
            &plain_palette(),
            120,
            &CounterLine {
                stage_tag: "[3/4]",
                stage_name: "Rootfs trust map",
                current: 131,
                total: 313,
                elapsed: Duration::from_millis(18_200),
                eta: Some(Duration::from_secs(25)),
                note: Some("4 updaters"),
                item: "/lib/libipmistack.so.13",
            },
        );
        for expected in [
            "[3/4]",
            "Rootfs trust map",
            "▮",
            "▯",
            "42%",
            "131/313",
            "18.2s (~25s)",
            "4 updaters",
            "libipmistack.so.13",
        ] {
            assert!(
                message.contains(expected),
                "missing {expected:?} in {message:?}"
            );
        }
    }

    #[test]
    fn counter_message_preserves_filename_at_100_columns() {
        let message = format_counter_message(
            &plain_palette(),
            100,
            &CounterLine {
                stage_tag: "[4/5]",
                stage_name: "Rootfs trust map",
                current: 150,
                total: 313,
                elapsed: Duration::from_secs(83),
                eta: compute_eta(150, 313, Duration::from_secs(83)),
                note: Some("8 updaters · 17 crypto"),
                item: "/lib/libipmistack.so.13",
            },
        );
        assert!(message.contains("150/313"), "{message:?}");
        assert!(message.contains("1m23s"), "{message:?}");
        assert!(message.contains("libipmistack.so.13"), "{message:?}");
        assert!(display_width(&message) + 2 < 100, "{message:?}");
    }

    #[test]
    fn counter_message_handles_zero_and_out_of_range_counts() {
        let palette = plain_palette();
        let zero = format_counter_message(
            &palette,
            80,
            &CounterLine {
                stage_tag: "[1/1]",
                stage_name: "Rootfs trust map",
                current: 0,
                total: 0,
                elapsed: Duration::from_secs(1),
                eta: None,
                note: None,
                item: "",
            },
        );
        assert!(zero.contains("0/0"));
        assert!(zero.contains("0%"));
        assert!(!zero.contains("NaN"));
        assert!(display_width(&zero) + 2 < 80);

        let overflow = format_counter_message(
            &palette,
            80,
            &CounterLine {
                stage_tag: "[1/1]",
                stage_name: "Rootfs trust map",
                current: 5,
                total: 3,
                elapsed: Duration::from_secs(1),
                eta: None,
                note: None,
                item: "",
            },
        );
        assert!(overflow.contains("5/3"));
        assert!(overflow.contains("100%"));
        assert!(display_width(&overflow) + 2 < 80);

        let single = format_counter_message(
            &palette,
            80,
            &CounterLine {
                stage_tag: "[1/1]",
                stage_name: "Rootfs trust map",
                current: 1,
                total: 1,
                elapsed: Duration::from_millis(100),
                eta: None,
                note: None,
                item: "/lib/libfoo.so",
            },
        );
        assert!(single.contains("1/1"));
        assert!(single.contains("100%"));
        assert!(single.contains("libfoo.so"));
    }

    #[test]
    fn completed_stage_breadcrumb_aligns_and_truncates() {
        let palette = plain_palette();
        let line = format_stage_done_line(
            &palette,
            100,
            "Target binary",
            "0 crypto symbols · no external crypto lib",
            Duration::from_millis(200),
        );
        assert_eq!(
            line,
            "✓ Target binary          0 crypto symbols · no external crypto lib   0.2s"
        );

        let rootfs = format_stage_done_line(
            &palette,
            100,
            "Rootfs trust map",
            "313 ELFs · 4 updaters · 12 crypto binaries",
            Duration::from_millis(45_100),
        );
        assert_eq!(
            rootfs,
            "✓ Rootfs trust map       313 ELFs · 4 updaters · 12 crypto binaries   45.1s"
        );
        assert_eq!(line.find("0 crypto"), rootfs.find("313"));

        let narrow = format_stage_done_line(
            &palette,
            60,
            "An unusually long stage name",
            "a very long summary that must be clipped to keep the breadcrumb on one row",
            Duration::from_millis(75_200),
        );
        assert!(display_width(&narrow) < 60);
        assert!(narrow.contains('…'));
        assert!(narrow.contains("1m 15s"));

        let very_narrow = format_stage_done_line(
            &palette,
            24,
            "Rootfs trust map",
            "313 ELFs",
            Duration::from_millis(200),
        );
        assert!(display_width(&very_narrow) < 24, "{very_narrow:?}");
    }

    #[test]
    fn skipped_stage_breadcrumb_matches_completed_layout() {
        let palette = plain_palette();
        let line = format_stage_skip_line(&palette, 100, "Key reuse scan", "no embedded keys");
        assert_eq!(line, "· Key reuse scan         skipped (no embedded keys)");
        let preformatted = format_stage_skip_line(
            &palette,
            100,
            "Key reuse scan",
            "skipped (no embedded keys)",
        );
        assert_eq!(line, preformatted);

        let done = format_stage_done_line(
            &palette,
            100,
            "Target binary",
            "0 crypto symbols",
            Duration::from_millis(200),
        );
        let column = |text: &str, needle: &str| {
            let offset = text.find(needle).expect("needle present");
            display_width(&text[..offset])
        };
        assert_eq!(column(&line, "skipped"), column(&done, "0 crypto"));

        let narrow = format_stage_skip_line(
            &palette,
            60,
            "Key reuse scan",
            &"a very long reason ".repeat(10),
        );
        assert!(display_width(&narrow) < 60);

        let very_narrow =
            format_stage_skip_line(&palette, 24, "Key reuse scan", "no embedded keys");
        assert!(display_width(&very_narrow) < 24, "{very_narrow:?}");
    }

    #[test]
    fn silent_constructor_creates_inert_handle() {
        let mut progress = CryptoProgress::new(
            "fat crypto-extract",
            Path::new("/nonexistent/libcompcpld.so.13.15.0"),
            true,
        );
        assert!(!progress.enabled);
        assert!(progress.pb.is_none());
        progress.start_stage(1, 4, "Target binary", "rabin2 imports/exports/libs");
        assert!(progress.pb.is_none());
        progress.update_detail("r2 aaa · 3 targets");
        progress.update_counter(1, 313, "/lib/libfoo.so", Some("4 updaters"));
        progress.update_counter(313, 313, "/lib/libbar.so", None);
        progress.finish_stage("313 ELFs");
        progress.skip_stage("Key reuse scan", "no embedded keys");
        progress.finish();
    }
}
