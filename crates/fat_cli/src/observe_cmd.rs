use std::error::Error;
use std::path::Path;

use fat_core::artifacts::ArtifactKind;

use crate::debug_cmd::{
    build_network_snapshot, build_process_snapshot, build_service_snapshot, load_context,
    load_latest_readiness_report, readiness_state_for_network_entry, write_runtime_json_artifact,
};
use crate::report::Report;

type DynResult<T> = Result<T, Box<dyn Error>>;

pub fn run_ps(project_dir: &Path, session_id: Option<&str>, json: bool) -> DynResult<()> {
    let context = load_context(project_dir, session_id)?;
    let snapshot = build_process_snapshot(&context)?;
    write_runtime_json_artifact(
        &context.store,
        &context.project,
        &snapshot.session_id,
        &snapshot.run_id,
        ArtifactKind::RuntimeCapture,
        "process-snapshot",
        "fat observe ps",
        "normalized observed processes",
        "observe",
        &snapshot.backend_id,
        context.view.run.substrate_kind,
        &serde_json::to_string_pretty(&snapshot)?,
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
    } else {
        println!("{}", render_process_snapshot(&snapshot));
    }
    Ok(())
}

pub fn run_services(project_dir: &Path, session_id: Option<&str>, json: bool) -> DynResult<()> {
    let context = load_context(project_dir, session_id)?;
    let snapshot = build_service_snapshot(&context.store, &context.view)?;
    write_runtime_json_artifact(
        &context.store,
        &context.project,
        &snapshot.session_id,
        &snapshot.run_id,
        ArtifactKind::RuntimeCapture,
        "service-snapshot",
        "fat observe services",
        "normalized observed services",
        "observe",
        &snapshot.backend_id,
        context.view.run.substrate_kind,
        &serde_json::to_string_pretty(&snapshot)?,
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
    } else {
        println!("{}", render_service_snapshot(&snapshot));
    }
    Ok(())
}

fn render_process_snapshot(snapshot: &fat_core::debug::ObservedProcessSnapshot) -> String {
    let mut view = Report::new("Observed processes");
    view.kv("session", &snapshot.session_id);
    view.kv("run", &snapshot.run_id);
    view.kv("backend", &snapshot.backend_id);
    view.kv("process count", snapshot.processes.len().to_string());
    if snapshot.processes.is_empty() {
        view.empty("No processes were observed.");
    } else {
        view.section("Processes");
        let rows = snapshot
            .processes
            .iter()
            .map(|process| {
                vec![
                    process.pid.to_string(),
                    process.source_kind.clone(),
                    process.command.clone(),
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["PID", "Source", "Command"], &rows);
    }
    view.finish()
}

pub fn run_net(project_dir: &Path, session_id: Option<&str>, json: bool) -> DynResult<()> {
    let context = load_context(project_dir, session_id)?;
    let (mut snapshot, observed_at) = build_network_snapshot(&context)?;
    if let Some(report) =
        load_latest_readiness_report(&context.store, &snapshot.session_id, &snapshot.run_id)?
        && report.session_id == snapshot.session_id
        && report.run_id == snapshot.run_id
    {
        for endpoint in &mut snapshot.endpoints {
            endpoint.recorded_state = readiness_state_for_network_entry(&report, endpoint);
        }
    }
    let contents = crate::debug_cmd::session_report_json(
        &snapshot,
        &context.view.run,
        observed_at.as_deref(),
    )?;
    write_runtime_json_artifact(
        &context.store,
        &context.project,
        &snapshot.session_id,
        &snapshot.run_id,
        ArtifactKind::RuntimeCapture,
        "network-snapshot",
        "fat observe net",
        "normalized observed network endpoints",
        "observe",
        &snapshot.backend_id,
        snapshot.substrate_kind,
        &contents,
    )?;

    if json {
        println!("{contents}");
    } else {
        println!("{}", crate::debug_cmd::session_context(&context.view.run));
        println!("{}", render_network_snapshot(&snapshot));
    }
    Ok(())
}

fn render_service_snapshot(snapshot: &fat_core::debug::ObservedServiceSnapshot) -> String {
    let mut view = Report::new("Observed services");
    let palette = view.palette();
    view.kv("session", &snapshot.session_id);
    view.kv("run", &snapshot.run_id);
    view.kv("backend", &snapshot.backend_id);
    view.kv("service count", snapshot.services.len().to_string());
    if snapshot.services.is_empty() {
        view.empty("No services were observed.");
    } else {
        view.section("Services");
        let rows = snapshot
            .services
            .iter()
            .map(|service| {
                vec![
                    palette.info(&service.name),
                    service
                        .endpoint
                        .clone()
                        .unwrap_or_else(|| palette.muted("—")),
                    service.source_kind.clone(),
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["Service", "Endpoint", "Source"], &rows);
    }
    view.finish()
}

fn render_network_snapshot(snapshot: &fat_core::debug::ObservedNetworkSnapshot) -> String {
    let mut view = Report::new("Observed network endpoints");
    view.kv("backend", &snapshot.backend_id);
    view.kv(
        "network endpoint count",
        snapshot.endpoints.len().to_string(),
    );
    if snapshot.endpoints.is_empty() {
        view.empty("No network endpoints were observed.");
        return view.finish();
    }
    view.section("Endpoints");
    view.text("Recorded readiness from the run's readiness report · not a live listener check.");
    for endpoint in &snapshot.endpoints {
        view.text(network_endpoint_row(endpoint));
    }
    view.finish()
}

fn network_endpoint_row(endpoint: &fat_core::debug::ObservedNetworkEntry) -> String {
    let address = endpoint
        .uri
        .clone()
        .unwrap_or_else(|| format!("{}:{}", endpoint.host, endpoint.port));
    let state = endpoint
        .recorded_state
        .map(|state| format!(" recorded-state={}", state.as_str()))
        .unwrap_or_default();
    format!(
        "network {} [{}]{state}: {address}",
        endpoint.name,
        endpoint.surface_kind.as_str()
    )
}
