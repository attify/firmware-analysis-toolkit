//! Presentation formats for `fat inspect symbols`.
//!
//! Every format is derived from the same `SelectedSymbols` snapshot; nothing
//! here mutates the analysis model. Color is opt-in and never changes data,
//! CSV, or JSONL output. Borders and rule lines are drawn regardless of color.

use crate::style::Palette;
use crate::symbol_model::{
    group_digits, human_size, percent, SelectedSymbols, SymbolRow, SCHEMA_VERSION,
};
use serde_json::json;

const HEADERS: [&str; 7] = [
    "Address", "Size", "Bytes", "Share", "Type", "Section", "Name",
];
const PREVIEW_HEADER: &str = "Preview";
const RIGHT_ALIGN: [bool; 8] = [true, true, true, true, false, false, false, false];
const SECTION_INDEX: usize = 5;
const NAME_INDEX: usize = 6;
const PREVIEW_INDEX: usize = 7;
const MIN_CELL: usize = 4;
const MAX_TERMS: usize = 8;
const LEGEND: [(&str, &str); 8] = [
    ("B", "writable .bss"),
    ("D", "writable .data"),
    ("r", "read-only"),
    ("T", "code"),
    ("U", "undefined"),
    ("A", "absolute"),
    ("C", "common"),
    ("?", "unknown"),
];
const SECTION_HEADERS: [&str; 4] = ["Section", "Symbols", "Bytes", "Share"];
const SECTION_ALIGN: [bool; 4] = [false, true, true, true];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Table,
    Markdown,
    Csv,
    Jsonl,
}

pub fn parse_format(raw: &str) -> Result<OutputFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "table" => Ok(OutputFormat::Table),
        "markdown" | "md" => Ok(OutputFormat::Markdown),
        "csv" => Ok(OutputFormat::Csv),
        "jsonl" => Ok(OutputFormat::Jsonl),
        other => Err(format!("unknown output format: {other}")),
    }
}

pub fn render(
    selected: &SelectedSymbols,
    format: OutputFormat,
    color: bool,
    width: usize,
) -> String {
    let mode = if color { "always" } else { "never" };
    let palette = Palette::stdout_with_color(Some(mode));
    match format {
        OutputFormat::Table => render_table(selected, &palette, width, false),
        OutputFormat::Markdown => render_table(selected, &palette, width, true),
        OutputFormat::Csv => render_csv(selected),
        OutputFormat::Jsonl => render_jsonl(selected),
    }
}

fn render_table(
    selected: &SelectedSymbols,
    palette: &Palette,
    width: usize,
    markdown: bool,
) -> String {
    let mut lines: Vec<String> = Vec::new();

    for name in &selected.missing_names {
        lines.push(format!(
            "{} Requested symbol not found: {}",
            palette.warn("!"),
            name
        ));
    }
    if !selected.missing_names.is_empty() {
        lines.push(String::new());
    }

    if selected.symbols.is_empty() {
        lines.push("No matching symbols.".to_string());
        push_warnings(&mut lines, selected, palette);
        push_hidden(&mut lines, selected, palette);
        return finish(lines);
    }

    // A truncated listing hides most of the selection, so lead with where
    // the bytes are before showing the largest individual symbols.
    if selected.omitted_count > 0 {
        if selected.sections.len() > 1 {
            lines.push(palette.heading("Bytes by section"));
            lines.extend(section_table(selected, width, markdown));
            lines.push(String::new());
        }
        lines.push(palette.heading(listing_heading(selected)));
    }

    let show_preview = selected.symbols.iter().any(|row| row.preview.is_some());
    let mut rows: Vec<Vec<String>> = selected
        .symbols
        .iter()
        .map(|row| cells_for(row, show_preview))
        .collect();
    let widths = fit_widths(&rows, width, show_preview);
    for row in &mut rows {
        row[SECTION_INDEX] = truncate_cell(&row[SECTION_INDEX], widths[SECTION_INDEX]);
        row[NAME_INDEX] = truncate_cell(&row[NAME_INDEX], widths[NAME_INDEX]);
        if show_preview {
            row[PREVIEW_INDEX] = truncate_cell(&row[PREVIEW_INDEX], widths[PREVIEW_INDEX]);
        }
    }

    let mut headers = header_cells(show_preview);
    for (index, header) in headers.iter_mut().enumerate() {
        *header = truncate_cell(header, widths[index]);
    }
    lines.extend(grid(&headers, &rows, &widths, &RIGHT_ALIGN, markdown));

    lines.push(String::new());
    if selected.omitted_count > 0 {
        lines.push(palette.muted(format!(
            "… {} more not shown; --limit N shows more, --limit 0 or --all shows every row",
            group_digits(selected.omitted_count as u64)
        )));
    }
    push_warnings(&mut lines, selected, palette);
    push_hidden(&mut lines, selected, palette);
    lines.push(legend(selected));
    if let Some(arithmetic) = arithmetic_footer(selected) {
        lines.push(arithmetic);
    }
    let total = group_digits(selected.total_size);
    let mut total_line = format!(
        "Total matched bytes: {} ({}) in {} symbol{}",
        palette.good(total.as_str()),
        selected.total_size_hex,
        group_digits(selected.symbol_count as u64),
        if selected.symbol_count == 1 { "" } else { "s" }
    );
    if selected.overlap_size > 0 {
        total_line.push_str(&format!(
            "; {} B of aliased ranges counted once",
            group_digits(selected.overlap_size)
        ));
    }
    lines.push(total_line);
    finish(lines)
}

fn listing_heading(selected: &SelectedSymbols) -> String {
    let shown = group_digits(selected.symbols.len() as u64);
    let count = group_digits(selected.symbol_count as u64);
    let selection = &selected.selection;
    if selection.requested_order {
        return format!("First {shown} of {count} symbols in requested order");
    }
    match (selection.sort.as_str(), selection.reverse) {
        ("size", false) => format!("Largest {shown} of {count} symbols"),
        ("size", true) => format!("Smallest {shown} of {count} symbols"),
        (key, false) => format!("First {shown} of {count} symbols by {key}"),
        (key, true) => format!("Last {shown} of {count} symbols by {key}"),
    }
}

fn section_table(selected: &SelectedSymbols, width: usize, markdown: bool) -> Vec<String> {
    let mut rows: Vec<Vec<String>> = selected
        .sections
        .iter()
        .map(|section| {
            let name = if section.section.is_empty() {
                format!("({})", section.region)
            } else {
                section.section.clone()
            };
            vec![
                name,
                group_digits(section.symbol_count as u64),
                human_size(section.size),
                format!("{:.1}%", percent(section.size, selected.total_size)),
            ]
        })
        .collect();
    let headers: Vec<String> = SECTION_HEADERS.iter().map(|h| (*h).to_string()).collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    let natural = 3 * widths.len() + 1 + widths.iter().sum::<usize>();
    widths[0] = widths[0]
        .saturating_sub(natural.saturating_sub(width))
        .max(MIN_CELL);
    for row in &mut rows {
        row[0] = truncate_cell(&row[0], widths[0]);
    }
    grid(&headers, &rows, &widths, &SECTION_ALIGN, markdown)
}

fn grid(
    headers: &[String],
    rows: &[Vec<String>],
    widths: &[usize],
    align: &[bool],
    markdown: bool,
) -> Vec<String> {
    let mut lines = Vec::with_capacity(rows.len() + 4);
    if markdown {
        lines.push(table_row(headers, widths, align, '|'));
        lines.push(markdown_separator(widths, align));
    } else {
        lines.push(box_border(widths, "┌", "┬", "┐"));
        lines.push(table_row(headers, widths, align, '│'));
        lines.push(box_border(widths, "├", "┼", "┤"));
    }
    for row in rows {
        lines.push(table_row(
            row,
            widths,
            align,
            if markdown { '|' } else { '│' },
        ));
    }
    if !markdown {
        lines.push(box_border(widths, "└", "┴", "┘"));
    }
    lines
}

fn push_hidden(lines: &mut Vec<String>, selected: &SelectedSymbols, palette: &Palette) {
    let hidden = selected.hidden;
    if hidden.total() == 0 {
        return;
    }
    let parts: Vec<String> = [
        (hidden.zero_size, "zero-size"),
        (hidden.absolute, "absolute"),
        (hidden.undefined, "undefined"),
    ]
    .iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, label)| format!("{} {label}", group_digits(*count as u64)))
    .collect();
    lines.push(palette.muted(format!(
        "Hidden: {} symbol{} that occupy no bytes in this image; --all includes them",
        parts.join(", "),
        if hidden.total() == 1 { "" } else { "s" }
    )));
}

/// Legend for the type letters that appear in the shown rows.
fn legend(selected: &SelectedSymbols) -> String {
    let entries: Vec<String> = LEGEND
        .iter()
        .filter(|(kind, _)| selected.symbols.iter().any(|row| row.kind == *kind))
        .map(|(kind, meaning)| format!("{kind} = {meaning}"))
        .collect();
    entries.join(", ")
}

fn full_legend() -> String {
    LEGEND
        .iter()
        .map(|(kind, meaning)| format!("{kind} = {meaning}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn push_warnings(lines: &mut Vec<String>, selected: &SelectedSymbols, palette: &Palette) {
    for warning in &selected.warnings {
        lines.push(format!("{} {}", palette.warn("!"), warning));
    }
}

fn finish(lines: Vec<String>) -> String {
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn header_cells(show_preview: bool) -> Vec<String> {
    let mut headers: Vec<String> = HEADERS.iter().map(|header| (*header).to_string()).collect();
    if show_preview {
        headers.push(PREVIEW_HEADER.to_string());
    }
    headers
}

fn cells_for(row: &SymbolRow, show_preview: bool) -> Vec<String> {
    let mut cells = vec![
        format!("0x{:x}", row.address),
        row.size_hex.clone(),
        row.size_human.clone(),
        format!("{:.1}%", row.share_percent),
        row.kind.clone(),
        row.section.clone(),
        row.name.clone(),
    ];
    if show_preview {
        cells.push(row.preview.clone().unwrap_or_default());
    }
    cells
}

fn fit_widths(rows: &[Vec<String>], width: usize, show_preview: bool) -> Vec<usize> {
    let headers = header_cells(show_preview);
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }

    // Both the box table and the Markdown table spend one pipe per column
    // plus one leading pipe and two spaces per cell: 3 * columns + 1.
    let overhead = 3 * headers.len() + 1;
    let natural = overhead.saturating_add(widths.iter().sum());
    let mut excess = natural.saturating_sub(width);
    while excess > 0 {
        let name = widths[NAME_INDEX];
        let section = widths[SECTION_INDEX];
        let preview = if show_preview {
            widths[PREVIEW_INDEX]
        } else {
            0
        };
        let largest = name.max(section).max(preview);
        if largest <= MIN_CELL {
            break;
        }
        if name == largest {
            widths[NAME_INDEX] -= 1;
        } else if section == largest {
            widths[SECTION_INDEX] -= 1;
        } else {
            widths[PREVIEW_INDEX] -= 1;
        }
        excess -= 1;
    }
    widths
}

fn truncate_cell(cell: &str, max: usize) -> String {
    let len = cell.chars().count();
    if len <= max {
        return cell.to_string();
    }
    match max {
        0 => String::new(),
        1 => "…".to_string(),
        _ => {
            let head: String = cell.chars().take(max - 1).collect();
            format!("{head}…")
        }
    }
}

fn pad(cell: &str, width: usize, right: bool) -> String {
    if right {
        format!("{cell:>width$}")
    } else {
        format!("{cell:<width$}")
    }
}

fn table_row(cells: &[String], widths: &[usize], align: &[bool], pipe: char) -> String {
    let mut line = String::new();
    line.push(pipe);
    for (index, cell) in cells.iter().enumerate() {
        line.push(' ');
        line.push_str(&pad(cell, widths[index], align[index]));
        line.push(' ');
        line.push(pipe);
    }
    line
}

fn box_border(widths: &[usize], left: &str, joint: &str, right: &str) -> String {
    let mut line = String::from(left);
    for (index, cell_width) in widths.iter().enumerate() {
        if index > 0 {
            line.push_str(joint);
        }
        line.push_str(&"─".repeat(cell_width + 2));
    }
    line.push_str(right);
    line
}

fn markdown_separator(widths: &[usize], align: &[bool]) -> String {
    let mut line = String::from("|");
    for (index, cell_width) in widths.iter().enumerate() {
        let dashes = (*cell_width).max(3);
        line.push(' ');
        if align[index] {
            line.push_str(&"-".repeat(dashes - 1));
            line.push(':');
        } else {
            line.push(':');
            line.push_str(&"-".repeat(dashes - 1));
        }
        line.push(' ');
        line.push('|');
    }
    line
}

/// Spell out the sum for small, complete selections. Large, truncated or
/// alias-overlapping selections rely on the total line alone, since a long
/// or partial sum would not match it.
fn arithmetic_footer(selected: &SelectedSymbols) -> Option<String> {
    if selected.symbols.len() < 2
        || selected.symbols.len() > MAX_TERMS
        || selected.total_size == 0
        || selected.omitted_count > 0
        || selected.overlap_size > 0
    {
        return None;
    }
    const MAX_TERM_NAME: usize = 24;
    let terms: Vec<String> = selected
        .symbols
        .iter()
        .filter(|row| row.covered_size() > 0)
        .map(|row| format!("{} ({})", row.size, truncate_cell(&row.name, MAX_TERM_NAME)))
        .collect();
    if terms.len() < 2 {
        return None;
    }
    Some(format!("{} = {}", terms.join(" + "), selected.total_size))
}

fn render_csv(selected: &SelectedSymbols) -> String {
    let show_preview = selected.symbols.iter().any(|row| row.preview.is_some());
    let mut header = HEADERS.to_vec();
    if show_preview {
        header.push(PREVIEW_HEADER);
    }
    let mut lines = vec![header.join(",")];
    for row in &selected.symbols {
        let cells = cells_for(row, show_preview);
        let record: Vec<String> = cells.iter().map(|cell| csv_field(cell)).collect();
        lines.push(record.join(","));
    }
    finish(lines)
}

fn csv_field(value: &str) -> String {
    let needs_quote = value
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'));
    if needs_quote {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn render_jsonl(selected: &SelectedSymbols) -> String {
    let mut lines: Vec<String> = selected
        .symbols
        .iter()
        .map(|row| serde_json::to_string(row).expect("symbol row is serializable"))
        .collect();
    let summary = json!({
        "type": "summary",
        "schema_version": SCHEMA_VERSION,
        "file": selected.file.as_str(),
        "symbol_count": selected.symbol_count,
        "total_size": selected.total_size,
        "total_size_hex": selected.total_size_hex.as_str(),
        "overlap_size": selected.overlap_size,
        "sections": &selected.sections,
        "hidden": selected.hidden,
        "omitted_count": selected.omitted_count,
        "missing_names": &selected.missing_names,
        "warnings": &selected.warnings,
        "legend": full_legend(),
        "arithmetic": arithmetic_footer(selected),
    });
    lines.push(summary.to_string());
    finish(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symbol_model::{HiddenCounts, SectionTotal, SelectionInfo};

    fn row(name: &str, size: u64, section: &str) -> SymbolRow {
        SymbolRow {
            address: 0x1000,
            size,
            size_hex: format!("0x{size:x}"),
            kind: "D".to_string(),
            name: name.to_string(),
            section: section.to_string(),
            region: "writable".to_string(),
            range: "[0x1000, 0x1010)".to_string(),
            size_human: format!("{size} B"),
            share_percent: 0.0,
            symbol_type: "object".to_string(),
            preview: None,
            section_index: Some(1),
            raw_name: String::new(),
        }
    }

    fn selection(rows: Vec<SymbolRow>) -> SelectedSymbols {
        let total_size: u64 = rows.iter().map(|row| row.size).sum();
        let symbol_count = rows.len();
        SelectedSymbols {
            schema_version: SCHEMA_VERSION,
            file: "firmware.elf".to_string(),
            selection: SelectionInfo::default(),
            symbols: rows,
            symbol_count,
            total_size,
            total_size_hex: format!("0x{total_size:x}"),
            overlap_size: 0,
            sections: Vec::new(),
            hidden: HiddenCounts::default(),
            omitted_count: 0,
            missing_names: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn table_width_truncates_name_and_section() {
        let long_name = "a".repeat(60);
        let long_section = format!(".section{}", "b".repeat(40));
        let selected = selection(vec![row(&long_name, 100, &long_section)]);
        let out = render(&selected, OutputFormat::Table, false, 60);
        assert!(out.contains('…'), "expected truncation: {out}");
        assert!(!out.contains(&long_name), "name not truncated: {out}");
        assert!(out.contains("Total matched bytes: 100 (0x64)"), "{out}");
        let data_line = out.lines().find(|line| line.contains("0x1000")).unwrap();
        assert!(
            data_line.chars().count() <= 60,
            "row wrapped past width: {data_line}"
        );
    }

    #[test]
    fn markdown_has_valid_header_separator() {
        let selected = selection(vec![row("alpha", 16, ".data")]);
        let out = render(&selected, OutputFormat::Markdown, false, 200);
        let lines: Vec<&str> = out.lines().collect();
        let header = lines[0];
        let separator = lines[1];
        assert!(header.starts_with('|') && header.ends_with('|'), "{header}");
        assert!(
            header.contains("Address") && header.contains("Name"),
            "{header}"
        );
        assert!(
            separator.starts_with('|') && separator.ends_with('|'),
            "{separator}"
        );
        assert_eq!(separator.matches('|').count(), 8, "{separator}");
        assert!(separator.contains("---"), "{separator}");
        assert!(separator.contains(':'), "{separator}");
    }

    #[test]
    fn csv_quotes_name_containing_comma() {
        let selected = selection(vec![row("weird,name", 4, ".data")]);
        let out = render(&selected, OutputFormat::Csv, false, 80);
        assert!(
            out.lines()
                .next()
                .unwrap()
                .starts_with("Address,Size,Bytes,Share"),
            "{out}"
        );
        assert!(out.contains("\"weird,name\""), "{out}");
    }

    #[test]
    fn jsonl_has_one_summary_after_symbol_objects() {
        let selected = selection(vec![
            row("a", 1, ".data"),
            row("b", 2, ".bss"),
            row("c", 3, ".text"),
        ]);
        let out = render(&selected, OutputFormat::Jsonl, false, 80);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4, "{out}");
        assert!(
            lines.last().unwrap().contains("\"type\":\"summary\""),
            "{out}"
        );
        for line in &lines[..3] {
            assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        }
    }

    #[test]
    fn arithmetic_only_for_small_complete_selections() {
        let small = selection(vec![row("a", 1, ".data"), row("b", 2, ".data")]);
        let out = render(&small, OutputFormat::Table, false, 400);
        assert!(out.contains("1 (a) + 2 (b) = 3"), "{out}");

        let rows: Vec<SymbolRow> = (1..=9)
            .map(|index| row(&format!("n{index}"), index, ".data"))
            .collect();
        let large = selection(rows);
        let out = render(&large, OutputFormat::Table, false, 400);
        assert!(!out.contains(" + "), "{out}");
        assert!(!out.contains("sizes summed"), "{out}");
        assert!(
            out.contains("Total matched bytes: 45 (0x2d) in 9 symbols"),
            "{out}"
        );

        let mut aliased = selection(vec![row("a", 4, ".data"), row("b", 4, ".data")]);
        aliased.total_size = 4;
        aliased.total_size_hex = "0x4".into();
        aliased.overlap_size = 4;
        let out = render(&aliased, OutputFormat::Table, false, 400);
        assert!(!out.contains(" + "), "{out}");
        assert!(out.contains("4 B of aliased ranges counted once"), "{out}");
    }

    #[test]
    fn truncated_listing_leads_with_sections_and_says_what_is_hidden() {
        let mut selected = selection(vec![row("big", 64, ".bss"), row("mid", 32, ".text")]);
        selected.selection.sort = "size".into();
        selected.symbol_count = 40;
        selected.total_size = 200;
        selected.omitted_count = 38;
        selected.sections = vec![
            SectionTotal {
                section: ".text".into(),
                region: "executable".into(),
                symbol_count: 30,
                size: 150,
            },
            SectionTotal {
                section: ".bss".into(),
                region: "writable".into(),
                symbol_count: 10,
                size: 50,
            },
        ];
        selected.hidden = HiddenCounts {
            zero_size: 2_837,
            absolute: 99,
            undefined: 0,
        };
        let out = render(&selected, OutputFormat::Table, false, 100);

        let sections = out.find("Bytes by section").expect(&out);
        let heading = out.find("Largest 2 of 40 symbols").expect(&out);
        let symbol_table = out.find("Address").expect(&out);
        assert!(sections < heading && heading < symbol_table, "{out}");
        assert!(out.contains("75.0%"), "{out}");
        assert!(out.contains("… 38 more not shown"), "{out}");
        assert!(
            out.contains("Hidden: 2,837 zero-size, 99 absolute symbols that occupy no bytes"),
            "{out}"
        );
        // Only the type letters that appear in the table are explained.
        assert!(out.contains("D = writable .data"), "{out}");
        assert!(!out.contains("U = undefined"), "{out}");

        let mut complete = selected.clone();
        complete.omitted_count = 0;
        let out = render(&complete, OutputFormat::Table, false, 100);
        assert!(!out.contains("Bytes by section"), "{out}");
        assert!(!out.contains("more not shown"), "{out}");
    }

    #[test]
    fn empty_result_still_reports_hidden_symbols() {
        let mut selected = selection(Vec::new());
        selected.hidden.absolute = 3;
        let out = render(&selected, OutputFormat::Table, false, 80);
        assert!(out.contains("No matching symbols."), "{out}");
        assert!(out.contains("Hidden: 3 absolute symbols"), "{out}");
    }

    #[test]
    fn legend_omitted_when_no_rows() {
        let selected = selection(Vec::new());
        let out = render(&selected, OutputFormat::Table, false, 80);
        assert!(out.contains("No matching symbols."), "{out}");
        assert!(!out.contains("B = writable"), "{out}");
        assert!(!out.contains("Total matched bytes"), "{out}");
    }

    #[test]
    fn missing_before_table_and_warnings_after() {
        let mut selected = selection(vec![row("ok", 8, ".data")]);
        selected.missing_names.push("ghost".to_string());
        selected.warnings.push("alias overlap".to_string());
        let out = render(&selected, OutputFormat::Table, false, 200);
        let missing = out.find("Requested symbol not found: ghost").unwrap();
        let table = out.find("Address").unwrap();
        let warning = out.find("alias overlap").unwrap();
        assert!(missing < table && table < warning, "{out}");
    }

    #[test]
    fn color_false_emits_no_ansi() {
        let selected = selection(vec![row("alpha", 16, ".data")]);
        let out = render(&selected, OutputFormat::Table, false, 200);
        assert!(!out.contains('\u{1b}'), "unexpected ANSI: {out:?}");
    }
    #[test]
    fn narrow_width_truncates_headers() {
        let selected = selection(vec![row("alpha", 16, ".data")]);
        let out = render(&selected, OutputFormat::Table, false, 30);
        let header = out.lines().nth(1).unwrap();
        let border = out.lines().next().unwrap();
        assert_eq!(
            header.chars().count(),
            border.chars().count(),
            "{header}\n{border}"
        );
        assert!(!header.contains("Section"), "{header}");
        assert!(header.contains("Sec…"), "{header}");
    }
}
