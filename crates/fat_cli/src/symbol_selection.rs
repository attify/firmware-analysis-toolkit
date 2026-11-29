//! Selection, validation and ordering for `fat inspect symbols`.
//!
//! Analysis stays immutable: every row that leaves this module is a copy with
//! presentation fields refreshed against the selected total.

use std::collections::HashMap;

use regex::Regex;

use crate::symbol_model::{
    address_range, human_size, percent, FullSymbolReport, SelectedSymbols, SelectionInfo, SymbolRow,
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

/// Parse the sort key. Empty input means the default, `address`.
pub fn parse_sort(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Ok("address".to_string());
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
            "size" => matched.sort_by(|a, b| a.size.cmp(&b.size).then_with(|| a.name.cmp(&b.name))),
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

    let total_size = symbols
        .iter()
        .fold(0_u64, |sum, row| sum.saturating_add(row.size));
    let total_size_hex = format!("0x{total_size:x}");
    let symbol_count = symbols.len();

    for row in &mut symbols {
        row.share_percent = percent(row.size, total_size);
        row.size_hex = format!("0x{:x}", row.size);
        row.range = address_range(row.address, row.size);
        row.size_human = human_size(row.size);
    }

    // One warning for all aliases, naming every symbol in a colliding group.
    let mut nonzero_at: HashMap<u64, usize> = HashMap::new();
    for row in &symbols {
        if row.size != 0 {
            *nonzero_at.entry(row.address).or_insert(0) += 1;
        }
    }
    let mut alias_names: Vec<&str> = Vec::new();
    for row in &symbols {
        if row.size != 0
            && nonzero_at.get(&row.address).copied().unwrap_or(0) >= 2
            && !alias_names.contains(&row.name.as_str())
        {
            alias_names.push(row.name.as_str());
        }
    }
    if !alias_names.is_empty() {
        warnings.push(format!(
            "alias risk: {} share an address with nonzero size; sizes may be double-counted",
            alias_names.join(", ")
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
        missing_names,
        warnings,
    }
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
        assert_eq!(parse_sort(""), Ok("address".to_string()));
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
            vec!["zeta", "mid", "alpha"]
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
        let result = select(&full, &SelectionInfo::default());

        assert_eq!(result.symbol_count, 3);
        assert_eq!(result.total_size, 100);
        assert_eq!(result.total_size_hex, "0x64");
        let share_sum: f64 = result.symbols.iter().map(|row| row.share_percent).sum();
        assert_eq!(share_sum, 100.0);
        assert_eq!(result.symbols[0].share_percent, 40.0);
        assert_eq!(result.symbols[1].share_percent, 60.0);
        assert_eq!(result.symbols[2].share_percent, 0.0);
        assert_eq!(result.symbols[0].range, "[0x100, 0x128)");
        assert_eq!(result.symbols[0].size_hex, "0x28");
        assert_eq!(result.symbols[0].size_human, "40 B");

        assert_eq!(result.warnings.len(), 2);
        assert!(result.warnings[0].contains("alias_a"));
        assert!(result.warnings[0].contains("alias_b"));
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
