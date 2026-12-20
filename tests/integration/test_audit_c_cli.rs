//! `fat audit c` — Joern CPG command-injection proof over a C source tree.

use std::process::{Command, Output};

use tempfile::tempdir;

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn fat(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(args)
        .output()
        .expect("fat runs")
}

#[test]
fn audit_c_help_documents_the_cpg_and_source_flags() {
    let output = fat(&["audit", "c", "--help"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    for needle in [
        "--rootfs",
        "--decompiled",
        "--primary-source",
        "--secondary-source",
        "--cpg",
    ] {
        assert!(stdout.contains(needle), "{needle} missing: {stdout}");
    }
}

#[test]
fn audit_c_rejects_a_missing_source_directory() {
    let output = fat(&["audit", "c", "--rootfs", "/nonexistent/c/sources"]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("C source directory not found"), "{stderr}");
}

#[test]
fn audit_c_decompiled_requires_at_least_one_c_file() {
    let dir = tempdir().unwrap();
    let output = fat(&[
        "audit",
        "c",
        "--rootfs",
        dir.path().to_str().unwrap(),
        "--decompiled",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no .c files found"), "{stderr}");
}

#[test]
fn audit_c_rejects_a_hidden_source_root_without_decompiled_cleaning() {
    let dir = tempfile::Builder::new()
        .prefix(".hidden-c-")
        .tempdir()
        .unwrap();
    std::fs::write(
        dir.path().join("sample.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();
    let output = fat(&["audit", "c", "--rootfs", dir.path().to_str().unwrap()]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("starts with '.', which c2cpg skips"),
        "{stderr}"
    );
}

#[cfg(unix)]
const FAKE_C2CPG: &str = r#"#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "${FAKE_C2CPG_MODE:-ok}" = "no-create" ]; then
  exit 0
fi
printf '%s' "${FAKE_C2CPG_CONTENT:-new-cpg-marker}" > "$out"
if [ "${FAKE_C2CPG_MODE:-ok}" = "write-then-fail" ]; then
  echo "c2cpg exploded" >&2
  exit 1
fi
exit 0
"#;

#[cfg(unix)]
const FAKE_JOERN: &str = r#"#!/bin/sh
if [ "$1" = "--help" ]; then
  exit 0
fi
if [ "${FAKE_JOERN_FAIL:-0}" = "1" ]; then
  echo "joern exploded" >&2
  exit 1
fi
mkdir -p workspace
printf 'scratch' > workspace/marker
printf '%s' "${FAKE_JOERN_OUTPUT:-fresh-query-output}"
exit 0
"#;

#[cfg(unix)]
struct FakeTools {
    _bin: tempfile::TempDir,
    path_var: OsString,
}

#[cfg(unix)]
fn fake_tools() -> FakeTools {
    let bin = tempfile::Builder::new()
        .prefix("fat-fake-joern-")
        .tempdir()
        .unwrap();
    for (name, body) in [("c2cpg", FAKE_C2CPG), ("joern", FAKE_JOERN)] {
        let path = bin.path().join(name);
        std::fs::write(&path, body).unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).unwrap();
    }
    let mut path_var = bin.path().as_os_str().to_os_string();
    path_var.push(":");
    path_var.push(std::env::var_os("PATH").unwrap_or_default());
    FakeTools {
        _bin: bin,
        path_var,
    }
}

#[cfg(unix)]
fn fat_with_fake_tools(args: &[&str], tools: &FakeTools, envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fat"));
    command.args(args).env("PATH", &tools.path_var);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("fat runs")
}

#[cfg(unix)]
fn visible_source_tree() -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("fat-c-src-")
        .tempdir()
        .unwrap();
    std::fs::write(
        dir.path().join("sample.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn audit_c_does_not_reuse_an_existing_output_when_the_producer_creates_nothing() {
    let tools = fake_tools();
    let source = visible_source_tree();
    let out_dir = tempfile::Builder::new()
        .prefix("fat-c-out-")
        .tempdir()
        .unwrap();
    let target = out_dir.path().join("result.bin");
    std::fs::write(&target, "previous-run-marker").unwrap();

    let output = fat_with_fake_tools(
        &[
            "audit",
            "c",
            "--rootfs",
            source.path().to_str().unwrap(),
            "--cpg",
            target.to_str().unwrap(),
            "--json",
        ],
        &tools,
        &[("FAKE_C2CPG_MODE", "no-create")],
    );
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("produced no CPG artifact"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "previous-run-marker"
    );
}

#[cfg(unix)]
#[test]
fn audit_c_preserves_existing_output_when_the_producer_writes_then_fails() {
    let tools = fake_tools();
    let source = visible_source_tree();
    let out_dir = tempfile::Builder::new()
        .prefix("fat-c-out-")
        .tempdir()
        .unwrap();
    let target = out_dir.path().join("result.bin");
    std::fs::write(&target, "previous-run-marker").unwrap();

    let output = fat_with_fake_tools(
        &[
            "audit",
            "c",
            "--rootfs",
            source.path().to_str().unwrap(),
            "--cpg",
            target.to_str().unwrap(),
        ],
        &tools,
        &[("FAKE_C2CPG_MODE", "write-then-fail")],
    );
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "previous-run-marker"
    );
    let leftovers: Vec<_> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers.len(), 1, "{leftovers:?}");
}

#[cfg(unix)]
#[test]
fn audit_c_preserves_existing_output_when_the_query_fails() {
    let tools = fake_tools();
    let source = visible_source_tree();
    let out_dir = tempfile::Builder::new()
        .prefix("fat-c-out-")
        .tempdir()
        .unwrap();
    let target = out_dir.path().join("result.bin");
    std::fs::write(&target, "previous-run-marker").unwrap();

    let output = fat_with_fake_tools(
        &[
            "audit",
            "c",
            "--rootfs",
            source.path().to_str().unwrap(),
            "--cpg",
            target.to_str().unwrap(),
            "--json",
        ],
        &tools,
        &[("FAKE_JOERN_FAIL", "1")],
    );
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "previous-run-marker"
    );
    let leftovers: Vec<_> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, vec![OsString::from("result.bin")]);
}

#[cfg(unix)]
#[test]
fn audit_c_publishes_a_fresh_artifact_and_keeps_scratch_out_of_the_output_dir() {
    let tools = fake_tools();
    let source = visible_source_tree();
    let out_dir = tempfile::Builder::new()
        .prefix("fat-c-out-")
        .tempdir()
        .unwrap();
    let target = out_dir.path().join("result.bin");
    std::fs::write(&target, "previous-run-marker").unwrap();

    let output = fat_with_fake_tools(
        &[
            "audit",
            "c",
            "--rootfs",
            source.path().to_str().unwrap(),
            "--cpg",
            target.to_str().unwrap(),
            "--json",
        ],
        &tools,
        &[
            ("FAKE_C2CPG_CONTENT", "new-cpg-marker"),
            ("FAKE_JOERN_OUTPUT", "fresh-query-output"),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "new-cpg-marker");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["cpg"], target.to_str().unwrap());
    assert_eq!(report["cpg_retained"], true);
    assert_eq!(report["query_output"], "fresh-query-output");

    let entries: Vec<_> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, vec![OsString::from("result.bin")]);
}

#[cfg(unix)]
#[test]
fn audit_c_reports_unretained_cpg_as_null_and_does_not_print_a_deleted_path() {
    let tools = fake_tools();
    let source = visible_source_tree();
    let rootfs = source.path().to_str().unwrap();

    let json_output = fat_with_fake_tools(
        &["audit", "c", "--rootfs", rootfs, "--json"],
        &tools,
        &[("FAKE_JOERN_OUTPUT", "fresh-query-output")],
    );
    assert!(json_output.status.success(), "{json_output:?}");
    let report: serde_json::Value = serde_json::from_slice(&json_output.stdout).unwrap();
    assert!(report["cpg"].is_null(), "{report}");
    assert_eq!(report["cpg_retained"], false);
    assert_eq!(report["query_output"], "fresh-query-output");

    let text_output = fat_with_fake_tools(
        &["audit", "c", "--rootfs", rootfs],
        &tools,
        &[("FAKE_JOERN_OUTPUT", "fresh-query-output")],
    );
    assert!(text_output.status.success(), "{text_output:?}");
    let stdout = String::from_utf8_lossy(&text_output.stdout);
    let stderr = String::from_utf8_lossy(&text_output.stderr);
    assert!(stdout.contains("fresh-query-output"), "{stdout}");
    assert!(stderr.contains("not retained"), "{stderr}");
    assert!(!stderr.contains("sources.cpg.bin"), "{stderr}");
}
