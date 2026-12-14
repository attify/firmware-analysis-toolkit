//! Multi-file symbol diff for `fat inspect symbols`.
//!
//! Compares two [`FullSymbolReport`] values by exact symbol name and renders a
//! plain-text table. No hardcoded symbol names or addresses are used.

use std::collections::HashMap;

use crate::symbol_model::{DiffReport, DiffRow, FullSymbolReport, SymbolRow, DIFF_SCHEMA_VERSION};

/// Rank used to order diff rows by status before ordering by name.
fn status_rank(status: &str) -> u8 {
    match status {
        "changed" => 0,
        "added" => 1,
        "removed" => 2,
        "same" => 3,
        _ => 4,
    }
}

/// Signed size change, computed through `i128` so extreme `u64` values saturate
/// instead of overflowing or wrapping.
fn size_delta(size_a: Option<u64>, size_b: Option<u64>) -> i64 {
    let a = i128::from(size_a.unwrap_or(0));
    let b = i128::from(size_b.unwrap_or(0));
    (b - a).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Compare two full symbol reports, matching rows by exact symbol name.
///
/// Rows are ordered by status (`changed`, `added`, `removed`, `same`) and then
/// by name. Every matched symbol produces a row, including `same` rows; the
/// number of `same` rows is also reported in [`DiffReport::unchanged`] so a
/// caller can filter the rows without losing the count.
pub fn diff(a: &FullSymbolReport, b: &FullSymbolReport) -> DiffReport {
    let mut a_symbols: HashMap<&str, &SymbolRow> = HashMap::new();
    for row in &a.symbols {
        a_symbols.entry(row.name.as_str()).or_insert(row);
    }
    let mut b_symbols: HashMap<&str, &SymbolRow> = HashMap::new();
    for row in &b.symbols {
        b_symbols.entry(row.name.as_str()).or_insert(row);
    }

    let mut names: Vec<&str> = a_symbols.keys().copied().collect();
    for name in b_symbols.keys() {
        if !a_symbols.contains_key(name) {
            names.push(name);
        }
    }

    let mut rows = Vec::with_capacity(names.len());
    let mut unchanged = 0usize;

    for name in names {
        let left = a_symbols.get(name);
        let right = b_symbols.get(name);
        let (status, size_a, size_b, address_a, address_b) = match (left, right) {
            (Some(row), None) => ("removed", Some(row.size), None, Some(row.address), None),
            (None, Some(row)) => ("added", None, Some(row.size), None, Some(row.address)),
            (Some(x), Some(y)) => {
                let status = if x.size == y.size && x.address == y.address {
                    unchanged += 1;
                    "same"
                } else {
                    "changed"
                };
                (
                    status,
                    Some(x.size),
                    Some(y.size),
                    Some(x.address),
                    Some(y.address),
                )
            }
            (None, None) => continue,
        };

        rows.push(DiffRow {
            name: name.to_string(),
            status: status.to_string(),
            size_a,
            size_b,
            size_delta: size_delta(size_a, size_b),
            address_a,
            address_b,
        });
    }

    rows.sort_by(|x, y| {
        status_rank(&x.status)
            .cmp(&status_rank(&y.status))
            .then_with(|| x.name.cmp(&y.name))
    });

    DiffReport {
        schema_version: DIFF_SCHEMA_VERSION,
        file_a: a.file.clone(),
        file_b: b.file.clone(),
        rows,
        unchanged,
    }
}

fn opt_size(value: Option<u64>) -> String {
    match value {
        Some(size) => size.to_string(),
        None => "-".to_string(),
    }
}

fn opt_address(value: Option<u64>) -> String {
    match value {
        Some(address) => format!("0x{address:x}"),
        None => "-".to_string(),
    }
}

fn push_line(out: &mut String, cells: &[String; 7], widths: &[usize; 7]) {
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            out.push_str("  ");
        }
        let padding = widths[index] - cell.len();
        if index >= 2 {
            out.push_str(&" ".repeat(padding));
        }
        out.push_str(cell);
        if index < 2 {
            out.push_str(&" ".repeat(padding));
        }
    }
    out.push('\n');
}

/// Render a diff report as a plain-text table followed by a summary line.
///
/// When the report has no rows the table is omitted and only the summary line
/// is returned. Numbers are right-aligned; missing sizes and addresses are
/// shown as `-`.
pub fn render(report: &DiffReport) -> String {
    let (mut changed, mut added, mut removed) = (0usize, 0usize, 0usize);
    for row in &report.rows {
        match row.status.as_str() {
            "changed" => changed += 1,
            "added" => added += 1,
            "removed" => removed += 1,
            _ => {}
        }
    }
    let summary = format!(
        "{changed} changed, {added} added, {removed} removed, {} unchanged",
        report.unchanged
    );

    // Unchanged rows are counted in the summary and kept in JSON; listing
    // them would bury the differences.
    let differing: Vec<_> = report
        .rows
        .iter()
        .filter(|row| row.status != "same")
        .collect();
    if differing.is_empty() {
        return format!("{summary}\n");
    }

    let header: [String; 7] = [
        "Name".to_string(),
        "Status".to_string(),
        "Size A".to_string(),
        "Size B".to_string(),
        "Delta".to_string(),
        "Address A".to_string(),
        "Address B".to_string(),
    ];
    let body: Vec<[String; 7]> = differing
        .iter()
        .map(|row| {
            [
                row.name.clone(),
                row.status.clone(),
                opt_size(row.size_a),
                opt_size(row.size_b),
                row.size_delta.to_string(),
                opt_address(row.address_a),
                opt_address(row.address_b),
            ]
        })
        .collect();

    let mut widths = [0usize; 7];
    for index in 0..7 {
        widths[index] = header[index].len();
    }
    for cells in &body {
        for index in 0..7 {
            widths[index] = widths[index].max(cells[index].len());
        }
    }

    let mut out = String::new();
    push_line(&mut out, &header, &widths);
    for cells in &body {
        push_line(&mut out, cells, &widths);
    }
    out.push_str(&summary);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::{diff, render};
    use crate::symbol_model::{
        FullSymbolReport, SymbolRow, SymbolTableInfo, DIFF_SCHEMA_VERSION, SCHEMA_VERSION,
    };

    fn symbol(name: &str, address: u64, size: u64) -> SymbolRow {
        SymbolRow {
            address,
            size,
            size_hex: format!("{size:x}"),
            kind: "func".to_string(),
            name: name.to_string(),
            section: ".text".to_string(),
            region: "executable".to_string(),
            range: format!("[0x{address:x}, 0x{:x})", address.saturating_add(size)),
            size_human: format!("{size} B"),
            share_percent: 0.0,
            symbol_type: "func".to_string(),
            preview: None,
            section_index: Some(1),
            raw_name: String::new(),
        }
    }

    fn report(file: &str, symbols: Vec<SymbolRow>) -> FullSymbolReport {
        FullSymbolReport {
            schema_version: SCHEMA_VERSION,
            file: file.to_string(),
            is_arm: false,
            table: SymbolTableInfo {
                source: "symtab".to_string(),
                sections: 1,
                has_symtab: true,
                has_dynsym: false,
            },
            symbols,
        }
    }

    fn by_name<'a>(
        rows: &'a [crate::symbol_model::DiffRow],
        name: &str,
    ) -> &'a crate::symbol_model::DiffRow {
        rows.iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("missing row {name}"))
    }

    #[test]
    fn added_removed_changed_and_same() {
        let a = report(
            "a.elf",
            vec![
                symbol("keep", 0x100, 10),
                symbol("gone", 0x200, 20),
                symbol("shift", 0x300, 30),
                symbol("grow", 0x400, 40),
            ],
        );
        let b = report(
            "b.elf",
            vec![
                symbol("keep", 0x100, 10),
                symbol("new", 0x500, 50),
                symbol("shift", 0x301, 30),
                symbol("grow", 0x400, 45),
            ],
        );

        let result = diff(&a, &b);
        assert_eq!(result.schema_version, DIFF_SCHEMA_VERSION);
        assert_eq!(result.file_a, "a.elf");
        assert_eq!(result.file_b, "b.elf");
        assert_eq!(result.rows.len(), 5);
        assert_eq!(result.unchanged, 1);
        assert_eq!(by_name(&result.rows, "keep").status, "same");
        assert_eq!(by_name(&result.rows, "gone").status, "removed");
        assert_eq!(by_name(&result.rows, "new").status, "added");
        assert_eq!(by_name(&result.rows, "shift").status, "changed");
        assert_eq!(by_name(&result.rows, "grow").status, "changed");

        let gone = by_name(&result.rows, "gone");
        assert_eq!(gone.size_a, Some(20));
        assert_eq!(gone.size_b, None);
        assert_eq!(gone.address_a, Some(0x200));
        assert_eq!(gone.address_b, None);

        let new = by_name(&result.rows, "new");
        assert_eq!(new.size_a, None);
        assert_eq!(new.size_b, Some(50));
        assert_eq!(new.address_a, None);
        assert_eq!(new.address_b, Some(0x500));
    }

    #[test]
    fn delta_sign_and_saturation() {
        let a = report(
            "a.elf",
            vec![symbol("shrink", 0x10, 10), symbol("huge", 0x20, u64::MAX)],
        );
        let b = report(
            "b.elf",
            vec![symbol("shrink", 0x10, 3), symbol("huge", 0x20, 0)],
        );
        let result = diff(&a, &b);
        assert_eq!(by_name(&result.rows, "shrink").size_delta, -7);
        assert_eq!(by_name(&result.rows, "huge").size_delta, i64::MIN);

        let c = report("c.elf", Vec::new());
        let d = report("d.elf", vec![symbol("new_huge", 0x30, u64::MAX)]);
        let added = diff(&c, &d);
        assert_eq!(by_name(&added.rows, "new_huge").size_delta, i64::MAX);
    }

    #[test]
    fn rows_sorted_by_status_then_name() {
        let a = report(
            "a.elf",
            vec![
                symbol("m_same", 0x1, 1),
                symbol("b_removed", 0x2, 2),
                symbol("z_removed", 0x3, 3),
            ],
        );
        let b = report(
            "b.elf",
            vec![
                symbol("m_same", 0x1, 1),
                symbol("z_added", 0x4, 4),
                symbol("a_added", 0x5, 5),
                symbol("z_changed", 0x6, 6),
            ],
        );
        let result = diff(&a, &b);
        let order: Vec<&str> = result.rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "a_added",
                "z_added",
                "z_changed",
                "b_removed",
                "z_removed",
                "m_same",
            ]
        );
    }

    #[test]
    fn empty_diff_is_summary_only() {
        let a = report("a.elf", Vec::new());
        let b = report("b.elf", Vec::new());
        let result = diff(&a, &b);
        assert!(result.rows.is_empty());
        assert_eq!(result.unchanged, 0);
        assert_eq!(
            render(&result),
            "0 changed, 0 added, 0 removed, 0 unchanged\n"
        );
    }

    #[test]
    fn render_includes_columns_rows_and_summary() {
        let a = report(
            "a.elf",
            vec![symbol("gone", 0x20, 20), symbol("grow", 0x40, 40)],
        );
        let b = report(
            "b.elf",
            vec![symbol("grow", 0x40, 45), symbol("new", 0x50, 50)],
        );
        let text = render(&diff(&a, &b));
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(lines.len(), 5);
        assert_eq!(
            lines[0].split_whitespace().collect::<Vec<&str>>(),
            vec![
                "Name", "Status", "Size", "A", "Size", "B", "Delta", "Address", "A", "Address", "B"
            ]
        );
        assert_eq!(lines[4], "1 changed, 1 added, 1 removed, 0 unchanged");
        assert!(lines[1].contains("grow"));
        assert!(lines[1].contains("changed"));
        assert!(lines[1].contains("5"));
        assert!(lines[1].contains("0x40"));
        assert!(lines[2].contains("new"));
        assert!(lines[2].contains("added"));
        assert!(lines.iter().any(|line| line.contains("gone")));
    }

    #[test]
    fn render_lists_only_differences() {
        let a = report(
            "a.elf",
            vec![symbol("keep", 0x10, 10), symbol("grow", 0x40, 40)],
        );
        let b = report(
            "b.elf",
            vec![symbol("keep", 0x10, 10), symbol("grow", 0x40, 45)],
        );
        let result = diff(&a, &b);
        assert_eq!(result.rows.len(), 2, "JSON keeps unchanged rows");
        let text = render(&result);
        assert!(text.contains("grow"), "{text}");
        assert!(!text.contains("keep"), "{text}");
        assert!(
            text.ends_with("1 changed, 0 added, 0 removed, 1 unchanged\n"),
            "{text}"
        );

        let identical = render(&diff(&a, &a));
        assert_eq!(identical, "0 changed, 0 added, 0 removed, 2 unchanged\n");
    }

    #[test]
    fn same_requires_matching_size_and_address() {
        let a = report(
            "a.elf",
            vec![
                symbol("size_diff", 0x100, 10),
                symbol("addr_diff", 0x200, 10),
                symbol("identical", 0x300, 10),
            ],
        );
        let b = report(
            "b.elf",
            vec![
                symbol("size_diff", 0x100, 11),
                symbol("addr_diff", 0x201, 10),
                symbol("identical", 0x300, 10),
            ],
        );
        let result = diff(&a, &b);
        assert_eq!(by_name(&result.rows, "size_diff").status, "changed");
        assert_eq!(by_name(&result.rows, "addr_diff").status, "changed");
        assert_eq!(by_name(&result.rows, "identical").status, "same");
        assert_eq!(result.unchanged, 1);
    }

    #[test]
    fn duplicate_names_use_first_occurrence() {
        let a = report(
            "a.elf",
            vec![symbol("dup", 0x100, 10), symbol("dup", 0x999, 99)],
        );
        let b = report("b.elf", vec![symbol("dup", 0x100, 12)]);
        let result = diff(&a, &b);
        assert_eq!(result.rows.len(), 1);
        let row = &result.rows[0];
        assert_eq!(row.size_a, Some(10));
        assert_eq!(row.size_b, Some(12));
        assert_eq!(row.size_delta, 2);
        assert_eq!(row.address_a, Some(0x100));
    }
}
