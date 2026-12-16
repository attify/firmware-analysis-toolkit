#[path = "../support/port.rs"]
mod port;
use port::no_listener_port;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

use tempfile::tempdir;

use fat_core::rehosting::{AttemptRecord, ReadinessReport, TargetExecutionProfile};
use fat_core::runtime_store::RuntimeStore;

#[test]
fn fat_cli_runs_and_inspects_the_first_real_phase1_runtime_path() {
    let projects_dir = tempdir().expect("projects dir");
    let firmware_dir = tempdir().expect("firmware dir");
    let path_dir = tempdir().expect("path dir");
    let firmware_path = firmware_dir.path().join("demo.bin");
    std::fs::write(&firmware_path, b"firmware-bytes").expect("firmware file");
    let no_listener = no_listener_port();
    let port = no_listener.port.to_string();
    make_executable(
        path_dir.path().join("fat-qemu-direct"),
        "#!/bin/sh\nprintf 'phase1-launch-ok\\n'\nexit 0\n",
    );
    let ssh_args_log = path_dir.path().join("ssh-args.log");
    make_executable(
        path_dir.path().join("ssh"),
        "#!/bin/sh\nprintf '%s\n' \"$@\" > \"$FAT_TEST_SSH_ARGS\"\nport=''\nif [ \"$1\" = \"-p\" ]; then port=\"$2\"; shift 2; fi\ntarget=\"$1\"; shift\nprintf 'ssh-port:%s\\n' \"$port\"\nprintf 'ssh-target:%s\\n' \"$target\"\nexit 0\n",
    );
    let nc_args_log = path_dir.path().join("nc-args.log");
    make_executable(
        path_dir.path().join("nc"),
        "#!/bin/sh\nprintf '%s\n' \"$@\" > \"$FAT_TEST_NC_ARGS\"\nhost=\"$1\"; port=\"$2\"\ninput=\"$(cat)\"\nprintf 'nc-host:%s\\n' \"$host\"\nprintf 'nc-port:%s\\n' \"$port\"\nprintf 'monitor-command:%s\\n' \"$input\"\nexit 0\n",
    );
    let gdb_args_log = path_dir.path().join("gdb-args.log");
    make_executable(
        path_dir.path().join("gdb"),
        "#!/bin/sh\nprintf '%s\n' \"$@\" > \"$FAT_TEST_GDB_ARGS\"\nprintf 'gdb-args:%s\\n' \"$*\"\nexit 0\n",
    );

    let new_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .args([
            "new",
            firmware_path.to_str().expect("firmware path"),
            "--projects-dir",
            projects_dir.path().to_str().expect("projects dir"),
        ])
        .output()
        .expect("fat new runs");

    assert!(new_output.status.success(), "{new_output:?}");

    let project_dir = projects_dir.path().join("demo");
    std::fs::create_dir_all(project_dir.join("analysis")).expect("analysis dir");
    std::fs::write(
        project_dir.join("analysis").join("signals.txt"),
        "arch:armel\nfs:squashfs\ninit:busybox\nweb:cgi\n",
    )
    .expect("signals file");

    let emulate_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .args([
            "emulate",
            "--project",
            project_dir.to_str().expect("project path"),
            "--backend",
            "qemu-direct",
            "--port",
            port.as_str(),
            "--session-id",
            "phase1-live-1",
        ])
        .output()
        .expect("fat emulate runs");

    assert!(emulate_output.status.success(), "{emulate_output:?}");
    let emulate_stdout = String::from_utf8_lossy(&emulate_output.stdout);
    let parsed = parse_keyed_output(&emulate_stdout);
    let session_id = parsed.get("session").expect("session id");
    assert_eq!(
        parsed.get("backend").map(String::as_str),
        Some("qemu-direct")
    );
    assert_eq!(
        parsed.get("run-status").map(String::as_str),
        Some("running")
    );
    assert_eq!(
        parsed.get("session status").map(String::as_str),
        Some("active")
    );
    assert_eq!(
        parsed.get("substrate").map(String::as_str),
        Some("native-host")
    );
    assert_eq!(
        parsed.get("active endpoints").map(String::as_str),
        Some("4")
    );

    let store = RuntimeStore::open(&project_dir).expect("runtime store");
    let target_id = fat_core::targets::derive_target_id("demo", "demo.bin");
    let target_profile = read_single_json_record::<TargetExecutionProfile>(
        &store
            .target_path(&target_id)
            .parent()
            .expect("target parent")
            .join("rehosting")
            .join("profiles"),
    );
    assert_eq!(target_profile.project_id, "demo");
    assert_eq!(target_profile.target_id, target_id);

    let attempt = read_single_json_record::<AttemptRecord>(
        &store
            .run_path(session_id, parsed.get("run").expect("run id"))
            .parent()
            .expect("run parent")
            .join("rehosting")
            .join("attempts"),
    );
    assert_eq!(attempt.session_id, session_id.as_str());
    assert_eq!(attempt.target_id, target_id);

    let readiness = read_single_json_record::<ReadinessReport>(
        &store
            .run_path(session_id, parsed.get("run").expect("run id"))
            .parent()
            .expect("run parent")
            .join("rehosting")
            .join("readiness"),
    );
    assert_eq!(readiness.session_id, session_id.as_str());
    assert_eq!(readiness.target_id, target_id);
    // The launcher stub only declares a forward. It never starts a service.
    assert!(readiness
        .requested_goals
        .iter()
        .any(|goal| goal == "listener-bind"));
    assert!(!readiness
        .validated_goals
        .iter()
        .any(|goal| goal == "listener-bind"));
    let forward = readiness
        .surfaces
        .iter()
        .find(|surface| surface.name == format!("port-{port}"))
        .expect("recorded forward");
    assert_eq!(
        forward.readiness,
        fat_core::rehosting::SurfaceReadiness::Ready
    );
    assert!(forward.validation_note.is_none());

    let status_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .args([
            "emulate",
            "--project",
            project_dir.to_str().expect("project path"),
            "--session-id",
            session_id,
            "--status",
        ])
        .output()
        .expect("fat emulate --status runs");

    assert!(status_output.status.success(), "{status_output:?}");
    let status_stdout = String::from_utf8_lossy(&status_output.stdout);
    assert!(status_stdout.contains("endpoint shell: ssh://127.0.0.1:10022"));
    assert!(status_stdout.contains("endpoint debugger: tcp://127.0.0.1:10023"));
    assert!(status_stdout.contains("endpoint monitor: tcp://127.0.0.1:10024"));
    assert!(status_stdout.contains(&format!("endpoint port-{port}: 127.0.0.1:{port}")));

    let info_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .args(["info", project_dir.to_str().expect("project path")])
        .output()
        .expect("fat info runs");

    assert!(info_output.status.success(), "{info_output:?}");
    let info_stdout = String::from_utf8_lossy(&info_output.stdout);
    assert!(info_stdout.contains("active session:"));
    assert!(info_stdout.contains("active run:"));
    assert!(info_stdout.contains("active backend: qemu-direct"));
    assert!(info_stdout.contains("active substrate: native-host"));
    assert!(info_stdout.contains("active logical substrate: service"));
    assert!(info_stdout.contains("active substrate preference: auto"));
    assert!(info_stdout.contains("active session status: active"));
    assert!(info_stdout.contains("active run status: running"));
    assert!(info_stdout.contains("active endpoints: 4"));
    assert!(info_stdout.contains("active readiness summary: launch completed with ready surfaces"));

    let debug_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .args([
            "debug",
            "surfaces",
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("fat debug surfaces runs");

    assert!(debug_output.status.success(), "{debug_output:?}");
    let debug_stdout = String::from_utf8_lossy(&debug_output.stdout);
    assert!(debug_stdout.contains("surface count: 4"));
    assert!(debug_stdout.contains("surface shell [shell] state=ready: ssh://127.0.0.1:10022"));
    assert!(debug_stdout.contains("surface debugger [debugger] state=ready: tcp://127.0.0.1:10023"));
    assert!(debug_stdout.contains("surface monitor [monitor] state=ready: tcp://127.0.0.1:10024"));
    assert!(debug_stdout.contains(&format!(
        "surface port-{port} [forwarded-port] state=ready: 127.0.0.1:{port}"
    )));
    assert!(debug_stdout.contains("capability: observe-supported"));
    assert!(debug_stdout.contains("capability: diagnostics-supported"));

    let suggest_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .args([
            "debug",
            "suggest",
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("fat debug suggest runs");

    assert!(suggest_output.status.success(), "{suggest_output:?}");
    let suggest_stdout = String::from_utf8_lossy(&suggest_output.stdout);
    assert!(suggest_stdout.contains("suggestion: Prefer shell attach first"));
    assert!(suggest_stdout.contains("fat observe net --project"));

    let observe_net_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("COLUMNS", "100")
        .env("PATH", path_dir.path())
        .args([
            "observe",
            "net",
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("fat observe net runs");

    assert!(
        observe_net_output.status.success(),
        "{observe_net_output:?}"
    );
    let observe_net_stdout = String::from_utf8_lossy(&observe_net_output.stdout);
    // Check provenance on every row, then compare the states and addresses
    // using the same labels as the corresponding debug surface assertions.
    assert_eq!(observe_net_stdout.matches(" recorded-state=").count(), 4);
    let observe_net_stdout = observe_net_stdout.replace(" recorded-state=", " state=");
    assert!(observe_net_stdout.contains("network endpoint count: 4"));
    assert!(observe_net_stdout.contains("network shell [shell] state=ready: ssh://127.0.0.1:10022"));
    assert!(observe_net_stdout
        .contains("network debugger [debugger] state=ready: tcp://127.0.0.1:10023"));
    assert!(observe_net_stdout.contains(&format!(
        "network port-{port} [forwarded-port] state=ready: 127.0.0.1:{port}"
    )));

    let debug_shell_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .env("FAT_TEST_SSH_ARGS", &ssh_args_log)
        .args([
            "debug",
            "shell",
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("fat debug shell runs");

    assert!(
        debug_shell_output.status.success(),
        "{debug_shell_output:?}"
    );
    let debug_shell_stdout = String::from_utf8_lossy(&debug_shell_output.stdout);
    assert!(debug_shell_stdout.contains("ssh-port:10022"));
    assert!(debug_shell_stdout.contains("ssh-target:root@127.0.0.1"));
    let ssh_args = std::fs::read_to_string(&ssh_args_log).expect("ssh args log");
    assert!(ssh_args.contains("-p"));
    assert!(ssh_args.contains("10022"));
    assert!(ssh_args.contains("root@127.0.0.1"));

    let debug_monitor_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .env("FAT_TEST_NC_ARGS", &nc_args_log)
        .args([
            "debug",
            "monitor",
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("fat debug monitor runs");

    assert!(
        debug_monitor_output.status.success(),
        "{debug_monitor_output:?}"
    );
    let debug_monitor_stdout = String::from_utf8_lossy(&debug_monitor_output.stdout);
    assert!(debug_monitor_stdout.contains("nc-host:127.0.0.1"));
    assert!(debug_monitor_stdout.contains("nc-port:10024"));
    let nc_args = std::fs::read_to_string(&nc_args_log).expect("nc args log");
    assert!(nc_args.contains("127.0.0.1"));
    assert!(nc_args.contains("10024"));

    let debug_gdb_output = Command::new(env!("CARGO_BIN_EXE_fat"))
        .env("PATH", path_dir.path())
        .env("FAT_TEST_GDB_ARGS", &gdb_args_log)
        .args([
            "debug",
            "gdb",
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("fat debug gdb runs");

    assert!(debug_gdb_output.status.success(), "{debug_gdb_output:?}");
    let debug_gdb_stdout = String::from_utf8_lossy(&debug_gdb_output.stdout);
    assert!(debug_gdb_stdout.contains("gdb-args:"));
    let gdb_args = std::fs::read_to_string(&gdb_args_log).expect("gdb args log");
    assert!(gdb_args.contains("--quiet"));
    assert!(gdb_args.contains("target remote 127.0.0.1:10023"));
}

fn parse_keyed_output(stdout: &str) -> HashMap<String, String> {
    stdout
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

fn make_executable(path: PathBuf, contents: &str) {
    std::fs::write(&path, contents).expect("script written");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).expect("permissions");
    }
}

fn read_single_json_record<T>(dir: &std::path::Path) -> T
where
    T: serde::de::DeserializeOwned,
{
    let mut entries = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()))
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"));
    let path = entries
        .next()
        .unwrap_or_else(|| panic!("no json records found in {}", dir.display()));
    assert!(
        entries.next().is_none(),
        "expected exactly one json record in {}",
        dir.display()
    );
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

#[test]
fn session_display_shows_recorded_state_and_utc_without_changing_saved_values() {
    use fat_core::rehosting::{RuntimeSurfaceRecord, SurfaceReadiness};
    use fat_core::runs::{RuntimeEndpoint, RuntimeEndpointKind};

    let root = tempdir().unwrap();
    let (project, store, mut run) = recorded_run(root.path(), "qemu-direct");
    run.finished_at = Some("unix-ms:1792662531450".into());
    run.last_health_check_at = Some("unix-ms:2000".into());
    for port in [8080, 8081] {
        run.active_endpoints.push(RuntimeEndpoint::new(
            RuntimeEndpointKind::Service,
            "recorded",
            "192.0.2.10",
            port,
        ));
    }
    store.write_run(&run).unwrap();
    let surface = RuntimeSurfaceRecord::new(
        "demo",
        "target",
        &run.session_id,
        &run.run_id,
        "recorded",
        "service",
        "saved",
        SurfaceReadiness::Validated,
    )
    .with_host("192.0.2.10")
    .with_port(8080);
    store
        .write_readiness_report(&ReadinessReport::new(
            "demo",
            "target",
            &run.session_id,
            &run.run_id,
            vec![],
            vec![surface],
        ))
        .unwrap();

    let [network, suggestions] = session_reports(&project, &store, &run);
    assert_eq!(network["endpoints"][0]["recorded_state"], "validated");
    assert!(network["endpoints"][1].get("recorded_state").is_none());
    for (command, report) in [
        (["observe", "net"], network),
        (["debug", "suggest"], suggestions),
    ] {
        assert_eq!(report["session_id"], run.session_id);
        assert_eq!(report["run_id"], run.run_id);
        assert_eq!(
            report["session_context"]["finished_at"],
            "unix-ms:1792662531450"
        );
        let output = Command::new(env!("CARGO_BIN_EXE_fat"))
            .env("COLUMNS", "48")
            .env("PATH", &project)
            .args(command)
            .arg("--project")
            .arg(&project)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("2026-10-22 09:48:51.450 UTC"), "{text}");
        assert!(text.contains("1970-01-01 00:00:02 UTC"), "{text}");
        assert!(
            !text.contains("unix-ms:")
                && !text.contains(&run.run_id)
                && !text
                    .lines()
                    .any(|line| line.starts_with("session: ") || line.starts_with("run: ")),
            "{text}"
        );
        if command[0] == "observe" {
            assert_eq!(
                text.matches("recorded-state=validated").count(),
                1,
                "{text}"
            );
            assert!(text.lines().all(|l| l.chars().count() <= 48), "{text}");
        } else {
            assert!(
                text.lines()
                    .filter(|line| !line.starts_with("  command: "))
                    .all(|line| line.chars().count() <= 48),
                "{text}"
            );
            for suggestion in report["suggestions"].as_array().unwrap() {
                if let Some(command) = suggestion["command"].as_str() {
                    assert!(text.lines().any(|l| l.ends_with(command)));
                }
            }
        }
    }
}

#[test]
fn session_json_distinguishes_saved_endpoints_from_the_last_health_check() {
    use fat_core::runs::{RuntimeEndpoint, RuntimeEndpointKind};

    let root = tempdir().unwrap();
    let (project, store, mut run) = recorded_run(root.path(), "qemu-direct");
    run.active_endpoints.push(RuntimeEndpoint::new(
        RuntimeEndpointKind::Service,
        "recorded",
        "192.0.2.10",
        8080,
    ));
    run.started_at = Some("unix-ms:1000".into());
    run.last_health_check_at = Some("unix-ms:2000".into());
    run.finished_at = Some("unix-ms:3000".into());
    store.write_run(&run).unwrap();

    let reports = session_reports(&project, &store, &run);
    // No matching readiness report. Keep the old endpoint shape readable.
    assert!(reports[0]["endpoints"][0].get("recorded_state").is_none());
    for report in reports {
        assert_eq!(
            report["session_context"],
            serde_json::json!({
                "run_status": "completed",
                "started_at": "unix-ms:1000",
                "finished_at": "unix-ms:3000",
                "last_health_check_at": "unix-ms:2000",
                "network_source": "saved-endpoints",
                "network_observed_at": null,
            })
        );
    }
}

#[cfg(unix)]
#[test]
fn session_json_records_one_helper_observation_per_report_with_no_run_times() {
    let root = tempdir().unwrap();
    let (project, store, run) = recorded_run(root.path(), "emux");
    store.write_run(&run).unwrap();
    make_executable(
        project.join("docker"),
        r#"#!/bin/sh
case "$*" in
    --version) echo Docker ;;
    *emuxnetstat*) echo helper >> calls; echo 'tcp 0 0 0.0.0.0:22222 0.0.0.0:* LISTEN' ;;
    *) exit 2 ;;
esac
"#,
    );

    let reports = session_reports(&project, &store, &run);
    assert_eq!(reports[0]["endpoints"][0]["port"], 22222);
    for report in reports {
        let context = &report["session_context"];
        assert_eq!(context["network_source"], "emux-helper");
        assert!(context["network_observed_at"]
            .as_str()
            .unwrap()
            .starts_with("unix-ms:"));
        for key in ["started_at", "finished_at", "last_health_check_at"] {
            assert!(context.get(key).unwrap().is_null());
        }
    }
    assert_eq!(
        std::fs::read_to_string(project.join("calls")).unwrap(),
        "helper\nhelper\n"
    );
}

#[cfg(unix)]
#[test]
fn session_json_does_not_date_a_failed_helper_as_an_observation() {
    let root = tempdir().unwrap();
    let (project, store, run) = recorded_run(root.path(), "emux");
    store.write_run(&run).unwrap();
    make_executable(project.join("docker"), "#!/bin/sh\nexit 1\n");

    for report in session_reports(&project, &store, &run) {
        let context = &report["session_context"];
        assert_eq!(context["network_source"], "emux-helper");
        assert_eq!(
            context.get("network_observed_at"),
            Some(&serde_json::Value::Null)
        );
    }
}

fn recorded_run(
    root: &std::path::Path,
    backend: &str,
) -> (PathBuf, RuntimeStore, fat_core::runs::RunRecord) {
    use fat_core::database::ProjectDb;
    use fat_core::project::{Project, ProjectStatus};
    use fat_core::runs::{RunOrigin, RunRecord, RunStatus, SubstrateKind};
    use fat_core::sessions::{SessionOrigin, SessionRecord, SessionStatus};

    let project = root.join("demo");
    std::fs::create_dir(&project).unwrap();
    ProjectDb::open(&project)
        .unwrap()
        .save(&Project {
            name: "demo".into(),
            firmware_name: "demo.bin".into(),
            status: ProjectStatus::Analyzed,
            fingerprint: None,
        })
        .unwrap();
    let store = RuntimeStore::open(&project).unwrap();
    let session = SessionRecord::new(
        "demo",
        "target",
        "test",
        "native-host",
        SessionOrigin::Manual,
        "unix-ms:1",
    )
    .with_status(SessionStatus::Completed);
    let run = RunRecord::new(
        &session.session_id,
        "recipe",
        backend,
        SubstrateKind::NativeHost,
        1,
        RunOrigin::Manual,
    )
    .with_status(RunStatus::Completed);
    store
        .write_session(&session.with_run_ids(vec![run.run_id.clone()]))
        .unwrap();
    (project, store, run)
}

fn session_reports(
    project: &std::path::Path,
    store: &RuntimeStore,
    run: &fat_core::runs::RunRecord,
) -> [serde_json::Value; 2] {
    let outputs = store
        .run_path(&run.session_id, &run.run_id)
        .parent()
        .unwrap()
        .join("outputs");
    [
        (["observe", "net"], "network-snapshot.json"),
        (["debug", "suggest"], "debug-suggestion-report.json"),
    ]
    .map(|(command, file)| {
        let output = Command::new(env!("CARGO_BIN_EXE_fat"))
            .env("PATH", project)
            .env("FAT_EMUX_DIR", project)
            .args(command)
            .arg("--project")
            .arg(project)
            .arg("--json")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let saved = std::fs::read_to_string(outputs.join(file)).unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim_end(), saved);
        if command[0] == "observe" {
            serde_json::from_str::<fat_core::debug::ObservedNetworkSnapshot>(&saved).unwrap();
        } else {
            serde_json::from_str::<fat_core::debug::DebugSuggestionReport>(&saved).unwrap();
        }
        serde_json::from_str(&saved).unwrap()
    })
}

#[test]
fn observe_ps_explains_unsupported_backend_without_writing_a_snapshot() {
    let root = tempdir().unwrap();
    let (project, store, run) = recorded_run(root.path(), "qemu-direct");
    store.write_run(&run).unwrap();

    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fat"));
        command
            .env("PATH", &project)
            .args(["observe", "ps", "--project"])
            .arg(&project);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("observe ps"), "{error}");
        assert!(error.contains("qemu-direct"), "{error}");
        assert!(error.contains("completed"), "{error}");
        assert!(error.contains("guest process"), "{error}");
        assert!(error.contains("network endpoints"), "{error}");
    }
    let snapshot = store
        .run_path(&run.session_id, &run.run_id)
        .parent()
        .unwrap()
        .join("outputs/process-snapshot.json");
    assert!(!snapshot.exists());
}
