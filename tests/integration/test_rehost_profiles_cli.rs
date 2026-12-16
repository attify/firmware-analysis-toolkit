use std::fs;
use std::process::Command;

use sha2::{Digest, Sha256};

const VALID_PACK_YAML: &str = r#"
id: example/camera
kind: rehosting-pack
version: "0.1"
match:
  architecture: mipsel
  signals:
    - soc:ingenic-t31
    - fs:squashfs
validators:
  - goal: init-handoff
    kind: serial-log-pattern
    pattern: app_init.sh
caveats:
  - no camera ISP fidelity
"#;

#[test]
fn rehost_profiles_validate_accepts_valid_pack() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pack = dir.path().join("example-camera.yaml");
    fs::write(
        &pack,
        r#"
id: example/camera
kind: rehosting-pack
version: "0.1"
match:
  architecture: mipsel
  signals:
    - soc:ingenic-t31
    - fs:squashfs
validators:
  - goal: init-handoff
    kind: serial-log-pattern
    pattern: app_init.sh
caveats:
  - no camera ISP fidelity
"#,
    )
    .expect("write pack");

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["rehost", "profiles", "validate"])
        .arg(&pack)
        .output()
        .expect("fat runs");

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("valid rehosting pack: example/camera"),
        "{stdout}"
    );
}

#[test]
fn rehost_profiles_validate_rejects_overbroad_pack() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pack = dir.path().join("generic.yaml");
    fs::write(
        &pack,
        r#"
id: generic/mipsel
kind: rehosting-pack
version: "0.1"
match:
  architecture: mipsel
validators:
  - goal: shell-access
    kind: surface-ready
"#,
    )
    .expect("write pack");

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["rehost", "profiles", "validate"])
        .arg(&pack)
        .output()
        .expect("fat runs");

    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("matcher-overbroad"), "{stderr}");
}

#[test]
fn rehost_profiles_show_emits_json_pack_and_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pack = dir.path().join("example-camera.yaml");
    fs::write(
        &pack,
        r#"
id: example/camera
kind: rehosting-pack
version: "0.1"
match:
  architecture: mipsel
  signals:
    - soc:ingenic-t31
    - fs:squashfs
validators:
  - goal: init-handoff
    kind: serial-log-pattern
    pattern: app_init.sh
caveats:
  - no camera ISP fidelity
"#,
    )
    .expect("write pack");

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["rehost", "profiles", "show", "--json"])
        .arg(&pack)
        .output()
        .expect("fat runs");

    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("json output from show");
    assert_eq!(value["pack"]["id"], "example/camera");
    assert_eq!(value["validation"]["valid"], true);
}

fn write_project(project: &std::path::Path, firmware: &[u8]) -> std::path::PathBuf {
    let rootfs = project.join("work/rootfs");
    fs::create_dir_all(project.join("analysis")).unwrap();
    fs::create_dir_all(project.join("input")).unwrap();
    fs::create_dir_all(&rootfs).unwrap();
    fs::write(project.join("analysis/signals.txt"), "arch:armel\n").unwrap();
    fs::write(project.join("input/firmware.bin"), firmware).unwrap();
    fs::create_dir_all(project.join("work")).unwrap();
    fs::write(
        project.join("work/extraction-manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "rootfs_path": rootfs,
            "kernel_paths": [],
            "file_count": 0
        }))
        .unwrap(),
    )
    .unwrap();
    project.join("work/rootfs")
}

#[test]
fn rehost_match_reports_invalid_packs_instead_of_silently_skipping_them() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    write_project(&project, b"firmware");
    let packs = temp.path().join("packs");
    fs::create_dir_all(&packs).unwrap();
    fs::write(
        packs.join("invalid.yaml"),
        "id: invalid/pack\nkind: rehosting-pack\nversion: \"0.1\"\nmatch:\n  architecture: armel\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["rehost", "match"])
        .arg(&project)
        .args(["--packs-dir"])
        .arg(&packs)
        .arg("--json")
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid rehosting pack"), "{stderr}");
    assert!(stderr.contains("missing-validators"), "{stderr}");
}

#[test]
fn rehost_match_consumes_firmware_hash_and_declared_target_paths() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let firmware = b"exact firmware bytes";
    let rootfs = write_project(&project, firmware);
    fs::create_dir_all(rootfs.join("etc/init.d")).unwrap();
    fs::write(rootfs.join("etc/init.d/rcS"), "#!/bin/sh\n").unwrap();
    let digest = format!("{:x}", Sha256::digest(firmware));
    let packs = temp.path().join("packs");
    fs::create_dir_all(&packs).unwrap();
    fs::write(
        packs.join("exact.yaml"),
        format!(
            r#"id: exact/device
kind: rehosting-pack
version: "0.1"
match:
  architecture: mipsel
  firmware_sha256: ["{digest}"]
  paths: ["/etc/init.d/rcS"]
validators:
  - goal: init-handoff
    kind: file-exists
    path: /etc/init.d/rcS
caveats: ["test pack"]
"#
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["rehost", "match"])
        .arg(&project)
        .args(["--packs-dir"])
        .arg(&packs)
        .arg("--json")
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let rows: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let row = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "exact/device")
        .unwrap();
    assert_eq!(row["is_match"], true);
    assert_eq!(row["sha_exact"], true);
    assert_eq!(row["matched_paths"][0], "/etc/init.d/rcS");
}

/// FAT used to always search a bundled `profiles/rehosting` tree, so a pack it
/// shipped could match and be applied without the operator choosing anything.
/// Discovery is now explicit-source-only: with no `--packs-dir` and no
/// `FAT_REHOSTING_PACKS`, nothing is found — including a pack left behind in a
/// data directory by an older install.
#[test]
fn no_selected_source_discovers_no_packs_even_with_a_populated_data_directory() {
    let data_root = tempfile::tempdir().expect("data root");
    let stale = data_root.path().join("profiles").join("rehosting");
    fs::create_dir_all(&stale).expect("stale pack dir");
    fs::write(stale.join("leftover.yaml"), VALID_PACK_YAML).expect("stale pack");

    let project = tempfile::tempdir().expect("project dir");
    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("FAT_DATA_DIR", data_root.path())
        .env_remove("FAT_REHOSTING_PACKS")
        .args([
            "rehost",
            "match",
            "--project",
            project.path().to_str().expect("project path"),
        ])
        .output()
        .expect("fat rehost match runs");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("leftover"),
        "a pack in the data directory must not be discovered without an explicit source: {combined}"
    );
}

/// The same project does find a pack once a source is named, which keeps the
/// test above from passing merely because discovery is broken.
#[test]
fn an_explicitly_named_source_discovers_its_packs() {
    let packs = tempfile::tempdir().expect("packs dir");
    fs::write(packs.path().join("example-camera.yaml"), VALID_PACK_YAML).expect("pack");

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args([
            "rehost",
            "profiles",
            "validate",
            packs
                .path()
                .join("example-camera.yaml")
                .to_str()
                .expect("pack path"),
        ])
        .output()
        .expect("fat rehost profiles validate runs");

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("example/camera"), "{stdout}");
}

/// An arbitrary input digest must not be reported as an embedded-profile
/// match; the hint is anchored to the exact SHA-256 declared by a profile.
#[test]
fn preflight_has_no_embedded_profile_hint_for_nonmatching_input() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    write_project(&project, b"synthetic non-BMC firmware");

    let text = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("FAT_COLOR", "never")
        .args(["preflight"])
        .arg(&project)
        .output()
        .unwrap();
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(!stdout.contains("embedded BMC profile"), "{stdout}");

    let json = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["preflight", "--json"])
        .arg(&project)
        .output()
        .unwrap();
    assert!(json.status.success(), "{json:?}");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["schema"], "fat.preflight.v1");
    assert_eq!(value["embedded_bmc_profiles"], serde_json::json!([]));
}

/// Without an input digest there is nothing to match, so neither a project
/// without input nor a signal-only preflight may surface a profile.
#[test]
fn preflight_has_no_embedded_profile_hint_without_a_digest() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(project.join("analysis")).unwrap();
    fs::write(project.join("analysis/signals.txt"), "arch:armel\n").unwrap();

    let project_json = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["preflight", "--json"])
        .arg(&project)
        .output()
        .unwrap();
    assert!(project_json.status.success(), "{project_json:?}");
    let value: serde_json::Value = serde_json::from_slice(&project_json.stdout).unwrap();
    assert_eq!(value["embedded_bmc_profiles"], serde_json::json!([]));

    let signal_json = Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(["preflight", "--json", "--signal", "arch:armel"])
        .output()
        .unwrap();
    assert!(signal_json.status.success(), "{signal_json:?}");
    let value: serde_json::Value = serde_json::from_slice(&signal_json.stdout).unwrap();
    assert_eq!(value["embedded_bmc_profiles"], serde_json::json!([]));
}

/// The hint is informational: with no operator-supplied source, `rehost
/// match` still discovers nothing and never selects an embedded profile.
#[test]
fn rehost_match_never_auto_applies_embedded_profiles_after_preflight() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    write_project(&project, b"synthetic firmware");

    let output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env_remove("FAT_REHOSTING_PACKS")
        .args(["rehost", "match"])
        .arg(&project)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("no rehosting packs found"), "{stdout}");
    assert!(!stdout.contains("bmc-"), "{stdout}");
}

#[test]
fn profile_list_labels_columns_and_keeps_long_machine_names_when_stacked() {
    let list = |width: &str, args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_fat"))
            .envs([("FAT_COLOR", "never"), ("COLUMNS", width)])
            .args(["rehost", "profiles", "list"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let json = list("40", &["--json"]);
    assert_eq!(json, list("100", &["--json"]));
    let packs: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert!(packs
        .iter()
        .any(|p| p["runtime"]["bmc_boot"]["machine"].as_str().unwrap().len() > 30));
    for width in [40, 80, 100] {
        let text = list(&width.to_string(), &[]);
        assert!(!text.contains('\x1b'));
        assert!(
            text.lines().all(|line| line.chars().count() <= width),
            "{text}"
        );
        assert_eq!(text.starts_with('┌'), width >= 64);
        for label in [
            "Profile",
            "Boot mode",
            "Machine",
            "full-flash",
            "vendor-kernel",
        ] {
            assert!(text.contains(label), "{text}");
        }
        assert!(text.contains("fmc-model=mx66u51235f"), "{text}");
        let joined = text.replace('│', "").split_whitespace().collect::<String>();
        for pack in &packs {
            for value in [&pack["id"], &pack["runtime"]["bmc_boot"]["machine"]] {
                assert!(joined.contains(value.as_str().unwrap()), "{text}");
            }
        }
    }
}
