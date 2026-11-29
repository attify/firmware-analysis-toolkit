//! Batch symbol-name input and stripped-ELF guidance for `fat inspect symbols`.
//!
//! This module owns only the ingestion of requested symbol names and the
//! construction of a few user-facing messages. It never touches the shared
//! symbol model in `symbol_model.rs`.

use std::collections::HashSet;
use std::io::Read;

/// Load requested symbol names from `source`.
///
/// `source == "-"` reads from stdin; any other value is treated as a file path.
/// Lines may hold one name or several comma-separated names. Blank lines and
/// lines whose first non-whitespace character is `#` are ignored. Names are
/// trimmed and deduplicated while preserving first-seen order.
pub fn load_names(source: &str) -> Result<Vec<String>, String> {
    let text = if source == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|error| format!("Failed to read symbol names from stdin: {error}"))?;
        buffer
    } else {
        std::fs::read_to_string(source)
            .map_err(|error| format!("Failed to read symbol names from '{source}': {error}"))?
    };

    Ok(parse_names(&text))
}

/// Parse raw text into a deduplicated, first-seen-ordered list of names.
///
/// Factored out of [`load_names`] so the parsing rules can be unit-tested
/// without reading stdin or the filesystem.
fn parse_names(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut names = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        for field in line.split(',') {
            let name = field.trim();
            if name.is_empty() {
                continue;
            }
            if seen.insert(name.to_string()) {
                names.push(name.to_string());
            }
        }
    }

    names
}

/// Build a short, actionable hint for a missing symbol-table error.
pub fn stripped_elf_hint(has_dynsym: bool) -> String {
    if has_dynsym {
        "A .dynsym table exists, but dynamic symbols may be incomplete. Use --dynsym if you want to include them.".to_string()
    } else {
        "No symbol table found. Rebuild with debug symbols, or inspect the binary with gdb or rabin2.".to_string()
    }
}

/// Build the plain message for an exact name that matched no symbol.
pub fn missing_name_message(name: &str) -> String {
    format!("Requested symbol not found: {name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newline_list_preserves_order() {
        let names = parse_names("alpha\nbeta\ngamma\n");
        assert_eq!(names, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn comma_separated_names_on_one_line() {
        let names = parse_names("alpha, beta,gamma");
        assert_eq!(names, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let text = "# leading comment\n\nalpha\n   # indented comment\nbeta\n";
        assert_eq!(parse_names(text), vec!["alpha", "beta"]);
    }

    #[test]
    fn dedupe_keeps_first_seen_order() {
        assert_eq!(parse_names("b, a, b\nc\na\nc"), vec!["b", "a", "c"]);
    }

    #[test]
    fn unreadable_path_returns_err() {
        let result = load_names("/no/such/directory/fat-symbols-names.txt");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_lowercase().contains("failed"));
    }

    #[test]
    fn hint_with_dynsym_suggests_flag() {
        let hint = stripped_elf_hint(true);
        assert!(hint.contains(".dynsym"));
        assert!(hint.contains("--dynsym"));
        assert!(!hint.contains('\u{2014}'));
    }

    #[test]
    fn hint_without_dynsym_suggests_rebuild_and_tools() {
        let hint = stripped_elf_hint(false);
        let lowered = hint.to_lowercase();
        assert!(lowered.contains("debug"));
        assert!(lowered.contains("gdb"));
        assert!(lowered.contains("rabin2"));
        assert!(!hint.contains('\u{2014}'));
    }

    #[test]
    fn missing_name_message_is_plain() {
        assert_eq!(
            missing_name_message("foo"),
            "Requested symbol not found: foo"
        );
    }
}
