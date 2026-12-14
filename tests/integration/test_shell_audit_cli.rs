//! `fat audit shell` — profile-driven shell sink sweep with provenance.
//!
//! The fixture keeps one sink with a named source (`$1` → `$mode` → `sed -i`)
//! and one sink with no source (`eval "echo ready"`), plus a non-script file
//! that neither pass may scan.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::{tempdir, TempDir};

fn fat(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(args)
        .output()
        .expect("fat runs")
}

fn write(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, body).expect("write");
}

fn fixture() -> TempDir {
    let dir = tempdir().expect("tempdir");
    write(
        dir.path(),
        "init/rewrite.sh",
        concat!(
            "#!/bin/sh\n",
            "mode=$1\n",
            "sed -i \"s/x/$mode/g\" /etc/f.conf\n",
        ),
    );
    write(
        dir.path(),
        "init/eval_literal.sh",
        "#!/bin/sh\neval \"echo ready\"\n",
    );
    write(dir.path(), "etc/version", "eval $x\n");
    dir
}

#[test]
fn audit_shell_summary_marks_provenance_and_sink_only_hits() {
    let dir = fixture();
    let root = dir.path().to_string_lossy().into_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("COLUMNS", "120")
        .env("FAT_COLOR", "never")
        .args(["audit", "shell", "--rootfs", &root, "--summary"])
        .output()
        .expect("fat runs");
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Shell audit"), "{stdout}");
    assert!(
        stdout.contains("2 script file(s) · 2 finding(s) · 1 with provenance"),
        "{stdout}"
    );
    assert!(stdout.contains("┌") && stdout.contains("└"), "{stdout}");
    assert!(
        stdout.lines().any(|line| line.contains("init/rewrite.sh:3")
            && line.contains("sed-var-injection")
            && line.contains("provenance")),
        "{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.contains("init/eval_literal.sh:2")
                && line.contains("dynamic-eval")
                && line.contains("sink-only")),
        "{stdout}"
    );
    assert!(!stdout.contains("etc/version"), "{stdout}");
}

#[test]
fn audit_shell_json_joins_the_flow_to_its_sink() {
    let dir = fixture();
    let root = dir.path().to_string_lossy().into_owned();
    let output = fat(&["audit", "shell", "--rootfs", &root, "--json"]);
    assert!(output.status.success(), "{output:?}");

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("audit JSON parses");
    assert_eq!(report["schema_version"], "fat.shell-audit.v1");
    assert_eq!(report["summary"]["files_scanned"], 2);
    assert_eq!(report["summary"]["findings"], 2);
    assert_eq!(report["summary"]["with_provenance"], 1);
    assert_eq!(report["summary"]["flows"], 1);

    let findings = report["findings"].as_array().expect("findings array");
    let sed = findings
        .iter()
        .find(|finding| finding["family"] == "sed-var-injection")
        .expect("sed finding");
    assert_eq!(sed["file"], "init/rewrite.sh");
    assert_eq!(sed["line"], 3);
    assert_eq!(sed["flows"][0]["source"]["label"], "$1");
    assert_eq!(sed["flows"][0]["sink"]["line"], 3);

    let eval = findings
        .iter()
        .find(|finding| finding["family"] == "dynamic-eval")
        .expect("eval finding");
    // Empty flow lists are omitted rather than serialized as [].
    assert!(eval.get("flows").is_none(), "{eval}");
}

#[test]
fn audit_shell_family_filter_recomputes_the_summary() {
    let dir = fixture();
    let root = dir.path().to_string_lossy().into_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("COLUMNS", "120")
        .args([
            "audit",
            "shell",
            "--rootfs",
            &root,
            "--family",
            "dynamic-eval",
            "--summary",
        ])
        .output()
        .expect("fat runs");
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("1 finding(s) · 0 with provenance"),
        "{stdout}"
    );
    assert!(stdout.contains("dynamic-eval"), "{stdout}");
    assert!(!stdout.contains("sed-var-injection"), "{stdout}");
}

#[test]
fn audit_shell_rejects_unknown_family_with_available_names() {
    let dir = fixture();
    let root = dir.path().to_string_lossy().into_owned();
    let output = fat(&["audit", "shell", "--rootfs", &root, "--family", "list"]);
    assert!(!output.status.success(), "{output:?}");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown sink family 'list'"), "{stderr}");
    assert!(stderr.contains("sed-var-injection"), "{stderr}");
}

#[test]
fn audit_shell_respects_color_and_width_invariants() {
    let dir = fixture();
    let root = dir.path().to_string_lossy().into_owned();
    for width in [40, 80, 120] {
        for summary in [false, true] {
            let run = |color: &str| {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_fat"));
                cmd.envs([("FAT_COLOR", color), ("COLUMNS", &width.to_string())])
                    .args(["audit", "shell", "--rootfs", &root]);
                if summary {
                    cmd.arg("--summary");
                }
                let output = cmd.output().expect("fat runs");
                assert!(output.status.success(), "{output:?}");
                String::from_utf8(output.stdout).expect("utf8")
            };
            let plain = run("never");
            let colored = run("always");
            assert!(!plain.contains('\u{1b}'));
            assert!(colored.contains("\u{1b}["));
            for line in plain.lines() {
                assert!(
                    line.chars().count() <= width,
                    "width={width} summary={summary}: {line:?}"
                );
            }
        }
    }
}

#[test]
fn audit_shell_rejects_elf_only_profiles() {
    let dir = fixture();
    let root = dir.path().to_string_lossy().into_owned();
    let output = fat(&[
        "audit",
        "shell",
        "--rootfs",
        &root,
        "--profile",
        "linux-command-exec",
    ]);
    assert!(!output.status.success(), "{output:?}");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("shell-target sink profile"), "{stderr}");
}

#[test]
fn audit_shell_help_documents_rootfs_and_profiles() {
    let output = fat(&["audit", "shell", "--help"]);
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--rootfs"), "{stdout}");
    assert!(stdout.contains("--profile"), "{stdout}");
    assert!(stdout.contains("shell-command-exec"), "{stdout}");
}
