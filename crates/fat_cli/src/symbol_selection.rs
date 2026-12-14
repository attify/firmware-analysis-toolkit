//! Selection, validation and ordering for `fat inspect symbols`.
//!
//! Analysis stays immutable: every row that leaves this module is a copy with
//! presentation fields refreshed against the selected total.

use std::collections::{BTreeMap, HashMap};

use regex::Regex;

use crate::symbol_model::{
    address_range, human_size, percent, FullSymbolReport, HiddenCounts, SectionTotal,
    SelectedSymbols, SelectionInfo, SymbolRow,
};

/// Parse a byte size: decimal, `0x` hex, or a `KiB`/`MiB`/`GiB` suffix.
pub fn parse_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("size cannot be empty".to_string());
    }

    let upper = trimmed.to_ascii_uppercase();
    let (number, multiplier) = if upper.ends_with("KIB") {
        (&trimmed[..trimmed.len() - 3], 1024_u64)
    } else if upper.ends_with("MIB") {
        (&trimmed[..trimmed.len() - 3], 1024_u64 * 1024)
    } else if upper.ends_with("GIB") {
        (&trimmed[..trimmed.len() - 3], 1024_u64 * 1024 * 1024)
    } else {
        (trimmed, 1_u64)
    };

    let number = number.trim();
    if number.is_empty() {
        return Err(format!("invalid size '{raw}': missing number"));
    }

    let parsed = if let Some(hex) = number
        .strip_prefix("0x")
        .or_else(|| number.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        number.parse::<u64>()
    }
    .map_err(|error| format!("invalid size '{raw}': {error}"))?;

    parsed
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size '{raw}' is too large"))
}

/// Parse the sort key. Empty input means the default, `size` (largest first).
pub fn parse_sort(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Ok("size".to_string());
    }
    match value.as_str() {
        "address" | "size" | "name" => Ok(value),
        _ => Err(format!(
            "invalid sort '{raw}': expected address, size, or name"
        )),
    }
}

/// Parse the symbol type filter. `any` disables the filter.
pub fn parse_symbol_type(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    match value.as_str() {
        "object" | "func" | "any" => Ok(value),
        _ => Err(format!(
            "invalid symbol type '{raw}': expected object, func, or any"
        )),
    }
}

/// Apply every active filter with AND semantics, then order and summarize.
pub fn select(full: &FullSymbolReport, selection: &SelectionInfo) -> SelectedSymbols {
    let mut warnings = Vec::new();

    // Requested names are unique so a duplicate request cannot duplicate a row.
    let mut requested: Vec<&str> = Vec::new();
    for name in &selection.names {
        let name = name.as_str();
        if !requested.contains(&name) {
            requested.push(name);
        }
    }

    let mut missing_names = Vec::new();
    if !selection.names.is_empty() {
        for name in &requested {
            if !full.symbols.iter().any(|row| row.match_name() == *name)
                && !missing_names.contains(&name.to_string())
            {
                missing_names.push((*name).to_string());
            }
        }
    }

    // A bad pattern should never erase the whole table: warn and skip the test.
    let compiled_regex = match selection.regex.as_deref() {
        Some(pattern) => match Regex::new(pattern) {
            Ok(regex) => Some(regex),
            Err(error) => {
                warnings.push(format!("invalid regex '{pattern}' ignored: {error}"));
                None
            }
        },
        None => None,
    };

    let mut matched: Vec<SymbolRow> = full
        .symbols
        .iter()
        .filter(|row| {
            if !requested.is_empty() && !requested.contains(&row.match_name()) {
                return false;
            }
            if let Some(needle) = selection.filter.as_deref()
                && !row.match_name().contains(needle)
            {
                return false;
            }
            if let Some(regex) = &compiled_regex
                && !regex.is_match(row.match_name())
            {
                return false;
            }
            if selection
                .exclude
                .iter()
                .any(|needle| !needle.is_empty() && row.match_name().contains(needle))
            {
                return false;
            }
            if selection.min_size.is_some_and(|min| row.size < min)
                || selection.max_size.is_some_and(|max| row.size > max)
            {
                return false;
            }
            if let Some(kind) = selection.symbol_type.as_deref()
                && kind != "any"
                && row.symbol_type != kind
            {
                return false;
            }
            if (selection.writable_only || selection.in_ram_only) && row.region != "writable" {
                return false;
            }
            if selection.in_flash_only && !matches!(row.region.as_str(), "read-only" | "executable")
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();

    // Exact names are an explicit request, so they bypass the default hiding.
    let mut hidden = HiddenCounts::default();
    if !selection.include_all && requested.is_empty() {
        matched.retain(|row| {
            let counter = if row.size == 0 {
                &mut hidden.zero_size
            } else if row.kind == "A" {
                &mut hidden.absolute
            } else if row.kind == "U" {
                &mut hidden.undefined
            } else {
                return true;
            };
            *counter += 1;
            false
        });
    }

    let mut symbols = if selection.requested_order && !requested.is_empty() {
        let mut ordered = Vec::with_capacity(matched.len());
        for name in &requested {
            let mut hits: Vec<SymbolRow> = matched
                .iter()
                .filter(|row| row.match_name() == *name)
                .cloned()
                .collect();
            ordered.append(&mut hits);
        }
        ordered
    } else {
        match selection.sort.as_str() {
            "size" => matched.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name))),
            "name" => matched.sort_by(|a, b| a.name.cmp(&b.name)),
            _ => {
                matched.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)))
            }
        }
        matched
    };

    if selection.reverse {
        symbols.reverse();
    }

    let summed = symbols
        .iter()
        .fold(0_u64, |sum, row| sum.saturating_add(row.covered_size()));
    let sections = section_totals(&symbols, full.is_arm);
    let total_size = sections
        .iter()
        .fold(0_u64, |sum, section| sum.saturating_add(section.size));
    let total_size_hex = format!("0x{total_size:x}");
    let overlap_size = summed.saturating_sub(total_size);
    let symbol_count = symbols.len();

    for row in &mut symbols {
        row.share_percent = percent(row.covered_size(), total_size);
        row.size_hex = format!("0x{:x}", row.size);
        row.range = address_range(row.byte_address(full.is_arm), row.size);
        row.size_human = human_size(row.size);
    }

    // Aliases are grouped per section so that relocatable objects, whose
    // addresses restart at zero in every section, do not collide.
    let mut alias_groups: Vec<Vec<&str>> = Vec::new();
    let mut group_at: HashMap<(Option<u32>, u64), usize> = HashMap::new();
    for row in &symbols {
        if row.covered_size() == 0 || row.kind == "C" {
            continue;
        }
        let index = *group_at
            .entry((row.section_index, row.byte_address(full.is_arm)))
            .or_insert_with(|| {
                alias_groups.push(Vec::new());
                alias_groups.len() - 1
            });
        if !alias_groups[index].contains(&row.name.as_str()) {
            alias_groups[index].push(row.name.as_str());
        }
    }
    alias_groups.retain(|group| group.len() >= 2);
    if !alias_groups.is_empty() {
        const EXAMPLES: usize = 3;
        const EXAMPLE_NAME: usize = 32;
        let short = |name: &&str| -> String {
            if name.chars().count() <= EXAMPLE_NAME {
                (*name).to_string()
            } else {
                let head: String = name.chars().take(EXAMPLE_NAME - 1).collect();
                format!("{head}…")
            }
        };
        let examples: Vec<String> = alias_groups
            .iter()
            .take(EXAMPLES)
            .map(|group| {
                const GROUP_NAMES: usize = 3;
                let names: Vec<String> = group.iter().take(GROUP_NAMES).map(short).collect();
                let joined = names.join(" = ");
                if group.len() > GROUP_NAMES {
                    format!("{joined} (+{} more)", group.len() - GROUP_NAMES)
                } else {
                    joined
                }
            })
            .collect();
        let more = if alias_groups.len() > EXAMPLES {
            ", …"
        } else {
            ""
        };
        let subject = if alias_groups.len() == 1 {
            "1 address is".to_string()
        } else {
            format!("{} addresses are", alias_groups.len())
        };
        warnings.push(format!(
            "{subject} shared by aliases ({}{more}); shared bytes are counted once in the total",
            examples.join("; ")
        ));
    }
    if symbols.iter().any(|row| row.size == 0) {
        warnings.push("some symbols have zero size and do not contribute to the total".to_string());
    }

    SelectedSymbols {
        schema_version: full.schema_version,
        file: full.file.clone(),
        selection: selection.clone(),
        symbols,
        symbol_count,
        total_size,
        total_size_hex,
        overlap_size,
        sections,
        hidden,
        omitted_count: 0,
        missing_names,
        warnings,
    }
}

/// Keep the first `limit` rows; 0 keeps every row. Totals still describe the
/// whole selection.
pub fn truncate(selected: &mut SelectedSymbols, limit: usize) {
    if limit > 0 && selected.symbols.len() > limit {
        selected.omitted_count += selected.symbols.len() - limit;
        selected.symbols.truncate(limit);
    }
}

/// Covered bytes per section: the union of symbol ranges, so overlapping
/// aliases count once. Common symbols carry an alignment rather than an
/// address in `st_value`, so their sizes are added without merging.
fn section_totals(rows: &[SymbolRow], is_arm: bool) -> Vec<SectionTotal> {
    struct Accumulator {
        section: String,
        region: String,
        symbol_count: usize,
        common: u64,
        ranges: Vec<(u64, u64)>,
    }

    // Symbols without a section can belong to different regions (ABS, UND, COMMON).
    let mut by_section: BTreeMap<_, Accumulator> = BTreeMap::new();
    for row in rows {
        let entry = by_section
            .entry((row.section_index, &row.section, &row.region))
            .or_insert_with(|| Accumulator {
                section: row.section.clone(),
                region: row.region.clone(),
                symbol_count: 0,
                common: 0,
                ranges: Vec::new(),
            });
        entry.symbol_count += 1;
        if row.kind == "C" {
            entry.common = entry.common.saturating_add(row.size);
        } else if row.covered_size() > 0 {
            let start = row.byte_address(is_arm);
            entry.ranges.push((start, start.saturating_add(row.size)));
        }
    }

    // Distinct section indices can share a name (several `.text` sections in
    // a relocatable object), so merge by name after the per-index unions.
    let mut totals: Vec<SectionTotal> = Vec::new();
    for mut entry in by_section.into_values() {
        entry.ranges.sort_unstable();
        let mut covered = entry.common;
        let mut current: Option<(u64, u64)> = None;
        for (start, end) in entry.ranges {
            current = match current {
                Some((open, close)) if start <= close => Some((open, close.max(end))),
                Some((open, close)) => {
                    covered = covered.saturating_add(close - open);
                    Some((start, end))
                }
                None => Some((start, end)),
            };
        }
        if let Some((open, close)) = current {
            covered = covered.saturating_add(close - open);
        }
        match totals
            .iter_mut()
            .find(|total| total.section == entry.section && total.region == entry.region)
        {
            Some(total) => {
                total.symbol_count += entry.symbol_count;
                total.size = total.size.saturating_add(covered);
            }
            None => totals.push(SectionTotal {
                section: entry.section,
                region: entry.region,
                symbol_count: entry.symbol_count,
                size: covered,
            }),
        }
    }
    totals.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.section.cmp(&b.section)));
    totals
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symbol_model::{SymbolTableInfo, SCHEMA_VERSION};

    fn row(name: &str, address: u64, size: u64, region: &str, symbol_type: &str) -> SymbolRow {
        SymbolRow {
            address,
            size,
            size_hex: String::new(),
            kind: "symbol".to_string(),
            name: name.to_string(),
            section: String::new(),
            region: region.to_string(),
            range: String::new(),
            size_human: String::new(),
            share_percent: 0.0,
            symbol_type: symbol_type.to_string(),
            preview: None,
            section_index: Some(1),
            raw_name: String::new(),
        }
    }

    fn report(rows: Vec<SymbolRow>) -> FullSymbolReport {
        FullSymbolReport {
            schema_version: SCHEMA_VERSION,
            file: "firmware.elf".to_string(),
            is_arm: false,
            table: SymbolTableInfo {
                source: "symtab".to_string(),
                sections: 4,
                has_symtab: true,
                has_dynsym: false,
            },
            symbols: rows,
        }
    }

    #[test]
    fn parse_size_handles_decimal_hex_suffixes_and_junk() {
        assert_eq!(parse_size("4096"), Ok(4096));
        assert_eq!(parse_size("0x1000"), Ok(4096));
        assert_eq!(parse_size("0X1000"), Ok(4096));
        assert_eq!(parse_size("2KiB"), Ok(2048));
        assert_eq!(parse_size("2kib"), Ok(2048));
        assert_eq!(parse_size(" 2 MiB "), Ok(2 * 1024 * 1024));
        assert_eq!(parse_size("1GiB"), Ok(1024 * 1024 * 1024));
        assert!(parse_size("").is_err());
        assert!(parse_size("12xyz").is_err());
        assert!(parse_size("-4").is_err());
        assert!(parse_size("999999999999999999999999GiB").is_err());
    }

    #[test]
    fn parse_sort_and_symbol_type_validate_input() {
        assert_eq!(parse_sort(""), Ok("size".to_string()));
        assert_eq!(parse_sort(" SIZE "), Ok("size".to_string()));
        assert_eq!(parse_sort("name"), Ok("name".to_string()));
        assert!(parse_sort("date").is_err());
        assert_eq!(parse_symbol_type("OBJECT"), Ok("object".to_string()));
        assert_eq!(parse_symbol_type("func"), Ok("func".to_string()));
        assert_eq!(parse_symbol_type("any"), Ok("any".to_string()));
        assert!(parse_symbol_type("").is_err());
        assert!(parse_symbol_type("file").is_err());
    }

    #[test]
    fn select_exact_names_missing_names_and_requested_order() {
        let full = report(vec![
            row("alpha", 0x100, 10, "read-only", "func"),
            row("beta", 0x200, 20, "writable", "object"),
            row("gamma", 0x300, 30, "read-only", "func"),
        ]);

        let mut selection = SelectionInfo {
            names: vec![
                "gamma".into(),
                "alpha".into(),
                "ghost".into(),
                "ghost".into(),
            ],
            ..SelectionInfo::default()
        };
        let result = select(&full, &selection);
        assert_eq!(result.missing_names, vec!["ghost"]);
        assert_eq!(
            result
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "gamma"]
        );

        selection.requested_order = true;
        let ordered = select(&full, &selection);
        assert_eq!(
            ordered
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["gamma", "alpha"]
        );
        assert_eq!(ordered.selection.names, selection.names);
    }

    #[test]
    fn select_substring_filter_is_case_sensitive() {
        let full = report(vec![
            row("UART_init", 1, 4, "read-only", "func"),
            row("uart_read", 2, 4, "read-only", "func"),
            row("spi_init", 3, 4, "read-only", "func"),
        ]);
        let selection = SelectionInfo {
            filter: Some("uart".into()),
            ..SelectionInfo::default()
        };
        let result = select(&full, &selection);
        assert_eq!(
            result
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["uart_read"]
        );
    }

    #[test]
    fn select_regex_exclude_type_and_region_filters_combine() {
        let full = report(vec![
            row("net_send", 1, 8, "writable", "func"),
            row("net_recv", 2, 8, "read-only", "func"),
            row("net_config", 3, 8, "writable", "object"),
            row("wifi_scan", 4, 8, "writable", "func"),
        ]);
        let selection = SelectionInfo {
            regex: Some("^net_".into()),
            exclude: vec!["recv".into()],
            symbol_type: Some("func".into()),
            writable_only: true,
            ..SelectionInfo::default()
        };
        let result = select(&full, &selection);
        assert_eq!(
            result
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["net_send"]
        );

        let mut flash = selection.clone();
        flash.writable_only = false;
        flash.exclude.clear();
        flash.in_flash_only = true;
        let flash_result = select(&full, &flash);
        assert_eq!(
            flash_result
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["net_recv"]
        );

        let mut bad_regex = SelectionInfo {
            regex: Some("[".into()),
            ..SelectionInfo::default()
        };
        bad_regex.filter = Some("net_".into());
        let fallback = select(&full, &bad_regex);
        assert_eq!(fallback.symbol_count, 3);
        assert!(fallback
            .warnings
            .iter()
            .any(|w| w.contains("invalid regex")));
    }

    #[test]
    fn select_size_bounds_are_inclusive() {
        let full = report(vec![
            row("small", 1, 10, "read-only", "object"),
            row("mid", 2, 20, "read-only", "object"),
            row("large", 3, 30, "read-only", "object"),
        ]);
        let selection = SelectionInfo {
            min_size: Some(10),
            max_size: Some(20),
            ..SelectionInfo::default()
        };
        let result = select(&full, &selection);
        assert_eq!(
            result
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["small", "mid"]
        );
    }

    #[test]
    fn select_sorts_by_address_size_or_name_and_reverses() {
        let full = report(vec![
            row("zeta", 0x300, 10, "read-only", "func"),
            row("alpha", 0x100, 30, "read-only", "func"),
            row("mid", 0x200, 20, "read-only", "func"),
        ]);

        let by_address = select(&full, &SelectionInfo::default());
        assert_eq!(
            by_address
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "mid", "zeta"]
        );

        let by_size = select(
            &full,
            &SelectionInfo {
                sort: "size".into(),
                ..SelectionInfo::default()
            },
        );
        assert_eq!(
            by_size
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "mid", "zeta"]
        );

        let by_name = select(
            &full,
            &SelectionInfo {
                sort: "name".into(),
                reverse: true,
                ..SelectionInfo::default()
            },
        );
        assert_eq!(
            by_name
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["zeta", "mid", "alpha"]
        );

        let reversed = select(
            &full,
            &SelectionInfo {
                reverse: true,
                ..SelectionInfo::default()
            },
        );
        assert_eq!(
            reversed
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["zeta", "mid", "alpha"]
        );
    }

    #[test]
    fn select_totals_percent_alias_and_zero_size_warnings_without_mutation() {
        let full = report(vec![
            row("alias_a", 0x100, 40, "read-only", "func"),
            row("alias_b", 0x100, 60, "read-only", "func"),
            row("empty", 0x200, 0, "read-only", "notype"),
        ]);
        let result = select(
            &full,
            &SelectionInfo {
                include_all: true,
                ..SelectionInfo::default()
            },
        );

        // The aliases overlap in [0x100, 0x128), so the total is the 60-byte
        // union rather than the 100-byte sum.
        assert_eq!(result.symbol_count, 3);
        assert_eq!(result.total_size, 60);
        assert_eq!(result.total_size_hex, "0x3c");
        assert_eq!(result.overlap_size, 40);
        assert_eq!(result.symbols[1].share_percent, 100.0);
        assert_eq!(result.symbols[2].share_percent, 0.0);
        assert_eq!(result.symbols[0].range, "[0x100, 0x128)");
        assert_eq!(result.symbols[0].size_hex, "0x28");
        assert_eq!(result.symbols[0].size_human, "40 B");

        assert_eq!(result.warnings.len(), 2);
        assert!(
            result.warnings[0].contains("1 address is shared by aliases (alias_a = alias_b)"),
            "{}",
            result.warnings[0]
        );
        assert!(result.warnings[1].contains("zero size"));

        // The input report is untouched.
        assert_eq!(full.symbols[0].share_percent, 0.0);
        assert_eq!(full.symbols[0].size_hex, "");
        assert_eq!(full.symbols[0].range, "");

        let clean = select(
            &FullSymbolReport {
                symbols: vec![row("solo", 0x10, 4, "read-only", "func")],
                ..report(Vec::new())
            },
            &SelectionInfo::default(),
        );
        assert!(clean.warnings.is_empty());
        assert_eq!(clean.overlap_size, 0);
    }

    #[test]
    fn default_hides_symbols_that_occupy_no_image_bytes() {
        let mut absolute = row("rom_printf", 0x4000_0000, 0x100, "absolute", "func");
        absolute.kind = "A".into();
        absolute.section_index = None;
        let mut undefined = row("ext_fn", 0, 8, "undefined", "func");
        undefined.kind = "U".into();
        undefined.section_index = None;
        let full = report(vec![
            row("real", 0x100, 16, "read-only", "func"),
            row("label", 0x110, 0, "read-only", "notype"),
            absolute,
            undefined,
        ]);

        let result = select(&full, &SelectionInfo::default());
        assert_eq!(result.symbol_count, 1);
        assert_eq!(result.symbols[0].name, "real");
        assert_eq!(
            result.hidden,
            HiddenCounts {
                zero_size: 1,
                absolute: 1,
                undefined: 1,
            }
        );
        assert_eq!(result.total_size, 16);
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);

        // Hiding is counted only among rows that passed the other filters.
        let filtered = select(
            &full,
            &SelectionInfo {
                filter: Some("rom_".into()),
                ..SelectionInfo::default()
            },
        );
        assert_eq!(filtered.symbol_count, 0);
        assert_eq!(filtered.hidden.total(), 1);

        let all = select(
            &full,
            &SelectionInfo {
                include_all: true,
                ..SelectionInfo::default()
            },
        );
        assert_eq!(all.symbol_count, 4);
        assert_eq!(all.hidden.total(), 0);

        let named = select(
            &full,
            &SelectionInfo {
                names: vec!["label".into(), "rom_printf".into()],
                ..SelectionInfo::default()
            },
        );
        assert_eq!(named.symbol_count, 2);
        assert!(named.missing_names.is_empty());
    }

    #[test]
    fn section_totals_merge_overlaps_per_section_only() {
        let mut data = row("in_data", 0x0, 8, "writable", "object");
        data.section = ".data".into();
        data.section_index = Some(2);
        let mut text_a = row("text_a", 0x0, 8, "executable", "func");
        text_a.section = ".text".into();
        let mut text_b = row("text_b", 0x4, 8, "executable", "func");
        text_b.section = ".text".into();
        let result = select(
            &report(vec![text_a, text_b, data]),
            &SelectionInfo::default(),
        );

        // .text covers [0x0, 0xc); .data starts at the same address but is a
        // different section, so it neither merges nor raises an alias warning.
        assert_eq!(result.total_size, 12 + 8);
        assert_eq!(result.overlap_size, 4);
        assert_eq!(result.sections.len(), 2);
        assert_eq!(result.sections[0].section, ".text");
        assert_eq!(result.sections[0].size, 12);
        assert_eq!(result.sections[0].symbol_count, 2);
        assert_eq!(result.sections[1].section, ".data");
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    }

    #[test]
    fn truncate_keeps_totals_and_counts_omitted_rows() {
        let full = report(
            (1..=5)
                .map(|index| {
                    row(
                        &format!("s{index}"),
                        index * 0x10,
                        index,
                        "read-only",
                        "func",
                    )
                })
                .collect(),
        );
        let mut result = select(
            &full,
            &SelectionInfo {
                sort: "size".into(),
                ..SelectionInfo::default()
            },
        );
        truncate(&mut result, 2);
        assert_eq!(
            result
                .symbols
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            vec!["s5", "s4"]
        );
        assert_eq!(result.omitted_count, 3);
        assert_eq!(result.symbol_count, 5);
        assert_eq!(result.total_size, 15);

        truncate(&mut result, 0);
        assert_eq!(result.symbols.len(), 2);
    }

    #[test]
    fn in_flash_includes_executable_regions() {
        let full = report(vec![
            row("ro", 1, 4, "read-only", "object"),
            row("code", 2, 8, "executable", "func"),
            row("data", 3, 4, "writable", "object"),
        ]);
        let result = select(
            &full,
            &SelectionInfo {
                in_flash_only: true,
                ..SelectionInfo::default()
            },
        );
        assert_eq!(
            result
                .symbols
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            vec!["ro", "code"]
        );
    }

    #[test]
    fn selection_matches_raw_name_after_demangling() {
        let mut symbol = row("foo()", 1, 4, "read-only", "func");
        symbol.raw_name = "_Z3foov".into();
        let result = select(
            &report(vec![symbol]),
            &SelectionInfo {
                names: vec!["_Z3foov".into()],
                ..SelectionInfo::default()
            },
        );
        assert_eq!(result.symbol_count, 1);
        assert!(result.missing_names.is_empty());
        assert_eq!(result.symbols[0].name, "foo()");
    }
}
