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

/// A native BMC run stopped with `--stop` may be relaunched with the same
/// `--session-id`: the second launch must get a distinct run and a fresh
/// staging root, leaving the first run's staged flash byte-for-byte intact.
/// Before the restart-rebind change the second launch reused the old run and
/// failed in `create_new` on the already-staged flash ("File exists").
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn native_bmc_stop_then_restart_with_same_session_id_uses_fresh_run_and_staging() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Output, Stdio};
    use std::time::Duration;
    use wait_timeout::ChildExt;

    // Hard timeout: wait with a deadline, then drain the pipes. Only the
    // child we spawned is signalled if it overruns the deadline.
    fn run_bounded(command: &mut Command) -> Output {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fat");
        if child
            .wait_timeout(Duration::from_secs(30))
            .expect("wait fat")
            .is_none()
        {
            let _ = child.kill();
            child.wait().expect("reap fat");
            panic!("fat command exceeded 30s hard timeout");
        }
        // The child has exited, so wait_with_output reuses its cached status.
        child.wait_with_output().expect("collect fat output")
    }

    fn field<'a>(stdout: &'a str, key: &str) -> &'a str {
        stdout
            .lines()
            .find_map(|line| {
                line.split_once(": ")
                    .filter(|(name, _)| *name == key)
                    .map(|(_, value)| value.trim())
            })
            .unwrap_or_else(|| panic!("missing {key} in {stdout}"))
    }

    fn staging_roots(project: &Path) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = fs::read_dir(project.join("work/rehosting"))
            .expect("rehosting dir")
            .filter_map(Result::ok)
            .flat_map(|session| fs::read_dir(session.path()).expect("session staging dir"))
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.join("flash.bin").is_file())
            .collect();
        roots.sort();
        roots
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let firmware = b"SYNTHETIC-BMC-FLASH-RESTART-REGRESSION-PAYLOAD";
    let digest = format!("{:x}", Sha256::digest(firmware));
    let projects = temp.path().join("projects");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin dir");

    // Harmless stub: answers --version, then a bounded sleep that also
    // self-terminates if the test panics before its explicit stop.
    let stub = bin.join("qemu-system-arm");
    fs::write(
        &stub,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'QEMU emulator version 9.0.0 (synthetic stub)'; exit 0; fi\nexec /bin/sleep 20\n",
    )
    .expect("qemu stub");
    let mut permissions = fs::metadata(&stub).expect("stub metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&stub, permissions).expect("stub permissions");

    // Tiny pack shaped like crates/fat_cli/assets/bmc/bmc-romulus.yaml, pinned
    // to the synthetic bytes only (no vendor image, hash or live service).
    let pack = temp.path().join("bmc-tiny.yaml");
    fs::write(
        &pack,
        format!(
            r#"id: test/bmc-restart
kind: rehosting-pack
version: '1'
match:
  architecture: armel
  firmware_sha256: ["{digest}"]
runtime:
  substrate: system
  bmc_boot:
    machine: romulus-bmc
    flash_offset: 0
    flash_size: {}
    source_sha256: "{digest}"
    nic_count: 1
    management_nic: 0
    vendor_kernel: null
validators:
- goal: redfish-service
  kind: http
  port: 443
  path: /redfish/v1/
caveats: [synthetic integration-test fixture]
"#,
            firmware.len()
        ),
    )
    .expect("pack");

    let firmware_path = temp.path().join("firmware.bin");
    fs::write(&firmware_path, firmware).expect("firmware");
    let created = run_bounded(Command::new(env!("CARGO_BIN_EXE_fat")).args([
        "new",
        firmware_path.to_str().expect("firmware path"),
        "--projects-dir",
        projects.to_str().expect("projects dir"),
    ]));
    assert!(created.status.success(), "{created:?}");
    let project = projects.join("firmware");
    fs::write(project.join("analysis/signals.txt"), "arch:armel\n").expect("signals");

    // Launch and stop share one base command; only the tail differs.
    let emulate_command = |stop: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fat"));
        command.env("PATH", &bin).args([
            "emulate",
            "--project",
            project.to_str().expect("project path"),
            "--session-id",
            "demo",
        ]);
        if stop {
            command.arg("--stop");
        } else {
            command
                .env("FAT_COLOR", "never")
                .args(["--pack", pack.to_str().expect("pack path")]);
        }
        command
    };
    let emulate = || {
        let mut command = emulate_command(false);
        run_bounded(&mut command)
    };
    let stop = || {
        let mut command = emulate_command(true);
        run_bounded(&mut command)
    };

    let first = emulate();
    assert!(first.status.success(), "first launch failed: {first:?}");
    let first_text = String::from_utf8_lossy(&first.stdout);
    let session = field(&first_text, "session").to_string();
    let first_run = field(&first_text, "run").to_string();
    let first_roots = staging_roots(&project);
    assert_eq!(
        first_roots.len(),
        1,
        "one staging root per run: {first_text}"
    );
    let first_flash = fs::read(first_roots[0].join("flash.bin")).expect("first flash");
    assert_eq!(first_flash.as_slice(), &firmware[..]);

    let stopped = stop();
    assert!(stopped.status.success(), "stop failed: {stopped:?}");

    let second = emulate();
    assert!(
        second.status.success(),
        "restart after --stop failed: {second:?}"
    );
    let second_text = String::from_utf8_lossy(&second.stdout);
    assert_eq!(field(&second_text, "session"), session);
    let second_run = field(&second_text, "run").to_string();
    assert_ne!(second_run, first_run, "restart must get a distinct run id");

    let second_roots = staging_roots(&project);
    assert_eq!(
        second_roots.len(),
        2,
        "restart must add a fresh staging root"
    );
    assert!(second_roots.contains(&first_roots[0]));
    let fresh_root = second_roots
        .iter()
        .find(|root| **root != first_roots[0])
        .expect("fresh staging root");
    assert_eq!(
        fs::read(fresh_root.join("flash.bin"))
            .expect("fresh flash")
            .as_slice(),
        &firmware[..],
        "second staging must be clean"
    );
    assert_eq!(
        fs::read(first_roots[0].join("flash.bin")).expect("first flash immutable"),
        first_flash,
        "first staged flash must not be overwritten"
    );

    let cleanup = stop();
    assert!(cleanup.status.success(), "final stop failed: {cleanup:?}");
}
