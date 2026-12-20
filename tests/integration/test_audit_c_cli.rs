//! `fat audit c` — Joern CPG command-injection proof over a C source tree.

use std::process::{Command, Output};

use tempfile::tempdir;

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
