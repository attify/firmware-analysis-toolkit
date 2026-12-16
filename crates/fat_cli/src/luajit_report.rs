//! Text and JSON presentation for `fat inspect luajit`.
//!
//! Rendering never changes the analysis model or the JSON output.

use std::error::Error;
use std::path::Path;

use fat_analyze::luajit::{self, LuaJitConstant, LuaJitNumber, LuaJitReport};

use crate::report::Report;

type DynResult<T> = Result<T, Box<dyn Error>>;

/// Keep text tables short; JSON always carries the complete constant list.
const MAX_CONSTANT_ROWS: usize = 25;

pub fn run(file: &Path, json: bool) -> DynResult<()> {
    match luajit::inspect_file(file) {
        Ok(report) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", render(&report));
            }
            Ok(())
        }
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": luajit::SCHEMA_VERSION,
                        "error": error,
                    }))?
                );
            }
            Err(Box::new(error))
        }
    }
}

pub fn render(report: &LuaJitReport) -> String {
    let mut view = Report::new("LuaJIT bytecode");
    view.kv("File", report.file.clone());
    view.kv("Size", format!("{} bytes", report.size));
    view.kv("Version", report.version.to_string());

    let mut flag_names = Vec::new();
    if report.big_endian {
        flag_names.push("big-endian");
    }
    if report.stripped {
        flag_names.push("stripped");
    }
    if report.ffi {
        flag_names.push("ffi");
    }
    let flags = if flag_names.is_empty() {
        format!("0x{:02x}", report.flags)
    } else {
        format!("0x{:02x} ({})", report.flags, flag_names.join(", "))
    };
    view.kv("Flags", flags);
    view.kv(
        "Chunk",
        report
            .chunk_name
            .as_deref()
            .map(escape_controls)
            .unwrap_or_else(|| "(stripped)".to_string()),
    );
    view.kv("Prototypes", report.prototype_count.to_string());

    for proto in &report.prototypes {
        view.section(&format!("Prototype {}", proto.index));
        view.kv(
            "Record",
            format!(
                "offset 0x{:08x}, {} payload bytes",
                proto.offset, proto.size
            ),
        );
        view.kv("Parameters", proto.num_params.to_string());
        view.kv("Frame size", proto.frame_size.to_string());
        view.kv("Upvalues", proto.upvalues.to_string());
        view.kv(
            "Stored instructions",
            proto.bytecode_instructions.to_string(),
        );
        if !proto.constants.is_empty() {
            let visible = proto.constants.len().min(MAX_CONSTANT_ROWS);
            let mut rows = proto.constants[..visible]
                .iter()
                .map(constant_row)
                .collect::<Vec<_>>();
            if visible < proto.constants.len() {
                rows.push(vec![
                    "...".to_string(),
                    String::new(),
                    format!(
                        "{} more constants; use --json for all",
                        proto.constants.len() - visible
                    ),
                ]);
            }
            view.table(&["Kind", "Offset", "Value"], &rows);
        }
    }
    view.finish()
}

fn constant_row(constant: &LuaJitConstant) -> Vec<String> {
    let offset = format!("0x{:08x}", constant.offset());
    match constant {
        LuaJitConstant::String { bytes, value, .. } => vec![
            "string".to_string(),
            offset,
            format!("\"{}\" ({} bytes)", escape_controls(value), bytes),
        ],
        LuaJitConstant::Integer { value, .. } => {
            vec!["integer".to_string(), offset, value.to_string()]
        }
        LuaJitConstant::Number { value, .. } => {
            vec!["number".to_string(), offset, number_text(value)]
        }
        LuaJitConstant::Table {
            array_entries,
            hash_entries,
            ..
        } => vec![
            "table".to_string(),
            offset,
            format!("{array_entries} array, {hash_entries} hash entries"),
        ],
        LuaJitConstant::CData { subtype, words, .. } => vec![
            "cdata".to_string(),
            offset,
            format!(
                "{subtype}: {}",
                words
                    .iter()
                    .map(|word| format!("0x{word:x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ],
        LuaJitConstant::Child { .. } => {
            vec![
                "child".to_string(),
                offset,
                "prototype reference".to_string(),
            ]
        }
    }
}

fn number_text(value: &LuaJitNumber) -> String {
    match value {
        LuaJitNumber::Float(value) => value.to_string(),
        LuaJitNumber::Special(text) => text.clone(),
    }
}

fn escape_controls(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            ch if ch.is_control() => out.push_str(&format!("\\u{{{:x}}}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fat_analyze::luajit::LuaJitPrototype;

    #[test]
    fn text_caps_constant_rows_without_changing_the_model() {
        let report = LuaJitReport {
            schema_version: luajit::SCHEMA_VERSION,
            file: "x".to_string(),
            size: 1,
            version: 1,
            flags: 0,
            big_endian: false,
            stripped: false,
            ffi: false,
            chunk_name: None,
            prototype_count: 1,
            prototypes: vec![LuaJitPrototype {
                index: 0,
                offset: 0,
                size: 1,
                flags: 0,
                num_params: 0,
                frame_size: 0,
                upvalues: 0,
                bytecode_instructions: 1,
                bytecode_offset: 0,
                constants: (0..30)
                    .map(|i| LuaJitConstant::Integer {
                        offset: i,
                        value: i as i64,
                    })
                    .collect(),
            }],
        };
        let text = render(&report);
        assert_eq!(text.matches("integer").count(), MAX_CONSTANT_ROWS);
        assert!(text.contains("5 more constants"), "{text}");
        assert_eq!(report.prototypes[0].constants.len(), 30);
    }
}
