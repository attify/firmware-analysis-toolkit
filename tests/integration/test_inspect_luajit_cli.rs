//! CLI coverage uses one small literal v1 dump; encoding details live in the
//! parser's unit tests. No bytecode is decoded, loaded, or executed.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

/// Named v1 dump: one stored instruction, string `qa`, two's-complement
/// integer -1000 and double 1.5.
const DUMP: &[u8] = &[
    0x1b, 0x4c, 0x4a, 0x01, 0x00, 0x03, b'@', b'q', b'a', 0x1a, 0x00, 0x01, 0x02, 0x00, 0x01, 0x02,
    0x01, 0x00, 0x25, 0x00, 0x00, 0x00, 0x07, b'q', b'a', 0xb0, 0xf0, 0xff, 0xff, 0x1f, 0x01, 0x80,
    0x80, 0xe0, 0xff, 0x03, 0x00,
];

fn write(bytes: &[u8], name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join(name);
    fs::write(&path, bytes).expect("write dump");
    (dir, path)
}

fn run(path: &Path, json: bool) -> std::process::Output {
    let mut args = vec!["inspect", "luajit", path.to_str().expect("path")];
    if json {
        args.push("--json");
    }
    Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(args)
        .output()
        .expect("inspect runs")
}

#[test]
fn fat_inspect_luajit_reports_the_positional_file() {
    let (_dir, file) = write(DUMP, "qa.ljbc");
    let output = run(&file, true);
    assert!(
        output.status.success(),
        "status {:?}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(report["schema_version"], "luajit-inspect/v1");
    assert_eq!(report["file"], file.to_str().expect("path"));
    assert_eq!(report["size"], DUMP.len());
    assert_eq!(report["version"], 1);
    assert_eq!(report["chunk_name"], "@qa");
    assert_eq!(report["prototype_count"], 1);

    let proto = &report["prototypes"][0];
    assert_eq!(proto["bytecode_instructions"], 1);
    assert_eq!(proto["bytecode_offset"], 18);
    let constants = proto["constants"].as_array().expect("constants");
    assert_eq!(constants.len(), 3);
    assert_eq!(constants[0]["kind"], "string");
    assert_eq!(constants[0]["value"], "qa");
    assert_eq!(constants[0]["data_offset"], 23);
    assert_eq!(constants[1]["kind"], "integer");
    assert_eq!(constants[1]["value"], -1000);
    assert_eq!(constants[2]["kind"], "number");
    assert_eq!(constants[2]["value"], 1.5);

    // The customary --file form stays a cheap alias for the issue's positional form.
    let flagged = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args([
            "inspect",
            "luajit",
            "--file",
            file.to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("alias runs");
    assert!(flagged.status.success());
    assert_eq!(flagged.stdout, output.stdout);
}

#[test]
fn fat_inspect_luajit_renders_text_and_structured_errors() {
    let (_dir, file) = write(DUMP, "qa.ljbc");
    let output = run(&file, false);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("text");
    assert!(text.contains("LuaJIT bytecode"), "{text}");
    assert!(text.contains("Prototype 0"), "{text}");
    let instructions = text
        .lines()
        .find(|line| line.trim_start().starts_with("Stored instructions:"))
        .expect("stored instructions row");
    assert_eq!(instructions.split_once(':').expect("colon").1.trim(), "1");
    assert!(text.contains("-1000"), "{text}");
    assert!(text.contains("1.5"), "{text}");
    assert!(
        text.ends_with('\n'),
        "text report must end with a newline: {text}"
    );

    let mut bad_magic = DUMP.to_vec();
    bad_magic[2] = b'X';
    let mut bad_version = DUMP.to_vec();
    bad_version[3] = 2;
    let mut bad_flags = DUMP.to_vec();
    bad_flags[4] = 0x40;
    let mut excess_payload = DUMP.to_vec();
    excess_payload[29] = 0x3f;
    let cases = [
        (bad_magic, "bad_header", None),
        (bad_version, "unsupported_version", Some(3)),
        (bad_flags, "unsupported_flags", Some(4)),
        (excess_payload, "bad_varint", None),
        (DUMP[..DUMP.len() - 1].to_vec(), "truncated", None),
        ([DUMP, b"junk"].concat(), "trailing_data", None),
    ];
    for (index, (bytes, kind, offset)) in cases.iter().enumerate() {
        let (_dir, file) = write(bytes, &format!("bad{index}.ljbc"));
        let output = run(&file, true);
        assert!(!output.status.success(), "case {index} must fail");
        let parsed: Value = serde_json::from_slice(&output.stdout).expect("json error");
        assert_eq!(parsed["schema_version"], "luajit-inspect/v1");
        assert_eq!(parsed["error"]["kind"], *kind, "case {index}");
        assert!(parsed["error"]["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty()));
        if let Some(expected) = offset {
            assert_eq!(parsed["error"]["offset"], *expected);
        }
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("error:"),
            "nonzero exit needs a diagnostic"
        );
    }
}
