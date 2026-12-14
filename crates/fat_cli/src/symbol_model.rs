//! Shared data model for `fat inspect symbols`.
//!
//! Analysis produces a full symbol table; selection and presentation consume
//! copies of it. Presentation never mutates analysis results.

use serde::Serialize;

pub const SCHEMA_VERSION: &str = "elf-symbols/v3";

pub const DIFF_SCHEMA_VERSION: &str = "elf-symbol-diff/v1";

#[derive(Debug, Clone, Serialize)]
pub struct SymbolRow {
    pub address: u64,
    pub size: u64,
    pub size_hex: String,
    pub kind: String,
    pub name: String,
    /// Section name from the ELF section header (filled by enrichment).
    pub section: String,
    /// Flag-derived label: "writable", "read-only", "executable", or "unknown".
    pub region: String,
    /// Half-open address span, e.g. `[0x4080de70, 0x4080de80)`.
    pub range: String,
    /// Thousands-separated bytes plus a binary unit when useful.
    pub size_human: String,
    /// Percentage of the selected total, 0.0 when total is zero.
    pub share_percent: f64,
    /// ELF `st_info` type: "object", "func", "notype", etc.
    pub symbol_type: String,
    /// Optional first-N-bytes preview from file-backed sections only.
    pub preview: Option<String>,
    /// Resolved `st_shndx`; used for section and preview lookup, not serialized.
    #[serde(skip)]
    pub section_index: Option<u32>,
    /// Original name before demangling; used for exact-name selection.
    #[serde(skip)]
    pub raw_name: String,
}

impl SymbolRow {
    /// ARM encodes Thumb state in bit zero of a function's raw st_value.
    pub fn byte_address(&self, is_arm: bool) -> u64 {
        if is_arm && self.symbol_type == "func" {
            self.address & !1
        } else {
            self.address
        }
    }

    /// Absolute symbols and imports retain their declared sizes for display.
    /// Neither contributes bytes to the image.
    pub fn covered_size(&self) -> u64 {
        if matches!(self.kind.as_str(), "A" | "U") {
            0
        } else {
            self.size
        }
    }

    /// Name used for selection: the raw ELF name when demangling is enabled.
    pub fn match_name(&self) -> &str {
        if self.raw_name.is_empty() {
            &self.name
        } else {
            &self.raw_name
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolTableInfo {
    /// "symtab" or "dynsym".
    pub source: String,
    pub sections: usize,
    pub has_symtab: bool,
    pub has_dynsym: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullSymbolReport {
    pub schema_version: &'static str,
    pub file: String,
    #[serde(skip)]
    pub is_arm: bool,
    pub table: SymbolTableInfo,
    pub symbols: Vec<SymbolRow>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SelectionInfo {
    pub names: Vec<String>,
    pub filter: Option<String>,
    pub regex: Option<String>,
    pub exclude: Vec<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub symbol_type: Option<String>,
    pub writable_only: bool,
    pub in_ram_only: bool,
    pub in_flash_only: bool,
    pub sort: String,
    pub reverse: bool,
    pub requested_order: bool,
    /// Keep zero-size, absolute and undefined symbols in the listing.
    pub include_all: bool,
}

/// Symbols that matched every filter but were hidden because they occupy no
/// bytes in the image: zero-size labels, absolute symbols (linker constants,
/// register offsets, ROM functions) and undefined references.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct HiddenCounts {
    pub zero_size: usize,
    pub absolute: usize,
    pub undefined: usize,
}

impl HiddenCounts {
    pub fn total(&self) -> usize {
        self.zero_size + self.absolute + self.undefined
    }
}

/// Bytes covered by the selected symbols in one section.
#[derive(Debug, Clone, Serialize)]
pub struct SectionTotal {
    /// Section name; empty for symbols without a section.
    pub section: String,
    pub region: String,
    pub symbol_count: usize,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelectedSymbols {
    pub schema_version: &'static str,
    pub file: String,
    pub selection: SelectionInfo,
    pub symbols: Vec<SymbolRow>,
    /// Number of selected symbols, including any dropped by a row limit.
    pub symbol_count: usize,
    /// Bytes covered by the selected symbols; aliases that share an address
    /// range are counted once.
    pub total_size: u64,
    pub total_size_hex: String,
    /// Bytes that per-symbol sizes count more than once because of aliases.
    pub overlap_size: u64,
    /// Covered bytes per section, largest first.
    pub sections: Vec<SectionTotal>,
    pub hidden: HiddenCounts,
    /// Selected symbols left out of `symbols` by a row limit.
    pub omitted_count: usize,
    /// Requested exact names that did not match a symbol.
    pub missing_names: Vec<String>,
    /// Non-fatal observations such as aliases sharing an address range.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffRow {
    pub name: String,
    pub status: String,
    pub size_a: Option<u64>,
    pub size_b: Option<u64>,
    pub size_delta: i64,
    pub address_a: Option<u64>,
    pub address_b: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub schema_version: &'static str,
    pub file_a: String,
    pub file_b: String,
    pub rows: Vec<DiffRow>,
    pub unchanged: usize,
}

pub fn human_size(size: u64) -> String {
    let grouped = group_digits(size);
    if size < 1024 {
        format!("{grouped} B")
    } else {
        let units = ["KiB", "MiB", "GiB", "TiB"];
        let mut value = size as f64 / 1024.0;
        let mut unit = 0;
        while value >= 1024.0 && unit + 1 < units.len() {
            value /= 1024.0;
            unit += 1;
        }
        format!("{value:.1} {} ({grouped} B)", units[unit])
    }
}

pub fn address_range(address: u64, size: u64) -> String {
    format!("[0x{address:x}, 0x{:x})", address.saturating_add(size))
}

pub fn percent(size: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (size as f64 / total as f64) * 100.0
    }
}

pub fn group_digits(value: u64) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (index, ch) in raw.chars().enumerate() {
        if index > 0 && (raw.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}
