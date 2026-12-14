use std::error::Error;
use std::path::Path;

use fat_core::artifacts::ArtifactKind;

use crate::debug_cmd::{
    build_network_snapshot, build_process_snapshot, build_service_snapshot, load_context,
    load_latest_readiness_report, readiness_state_for_network_entry, write_runtime_json_artifact,
};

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
        print!("{}", render_process_snapshot(&snapshot));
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
        print!("{}", render_service_snapshot(&snapshot));
    }
    Ok(())
}

fn render_process_snapshot(snapshot: &fat_core::debug::ObservedProcessSnapshot) -> String {
    let mut output = String::new();
    output.push_str(&format!("session: {}\n", snapshot.session_id));
    output.push_str(&format!("run: {}\n", snapshot.run_id));
    output.push_str(&format!("backend: {}\n", snapshot.backend_id));
    output.push_str(&format!("process count: {}\n", snapshot.processes.len()));
    for process in &snapshot.processes {
        output.push_str(&format!(
            "process {} [{}]: {}\n",
            process.pid, process.source_kind, process.command
        ));
    }
    output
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
        print!("{}", render_network_snapshot(&snapshot));
    }
    Ok(())
}

fn render_service_snapshot(snapshot: &fat_core::debug::ObservedServiceSnapshot) -> String {
    let mut output = String::new();
    output.push_str(&format!("session: {}\n", snapshot.session_id));
    output.push_str(&format!("run: {}\n", snapshot.run_id));
    output.push_str(&format!("backend: {}\n", snapshot.backend_id));
    output.push_str(&format!("service count: {}\n", snapshot.services.len()));
    for service in &snapshot.services {
        match &service.endpoint {
            Some(endpoint) => output.push_str(&format!(
                "service {} {} [{}]\n",
                service.name, endpoint, service.source_kind
            )),
            None => output.push_str(&format!(
                "service {} [{}]\n",
                service.name, service.source_kind
            )),
        }
    }
    output
}

fn render_network_snapshot(snapshot: &fat_core::debug::ObservedNetworkSnapshot) -> String {
    let width = crate::report::terminal_width();
    let mut output = format!(
        "backend: {}\nnetwork endpoint count: {}\n",
        snapshot.backend_id,
        snapshot.endpoints.len()
    );
    for endpoint in &snapshot.endpoints {
        let address = endpoint
            .uri
            .clone()
            .unwrap_or_else(|| format!("{}:{}", endpoint.host, endpoint.port));
        let state = endpoint
            .recorded_state
            .map(|s| format!(" recorded-state={}", s.as_str()))
            .unwrap_or_default();
        let row = format!(
            "network {} [{}]{state}: {address}",
            endpoint.name,
            endpoint.surface_kind.as_str()
        );
        for (index, line) in crate::terminal_text::wrap(&row, width, false)
            .iter()
            .enumerate()
        {
            if index > 0 && crate::terminal_text::display_width(line) + 2 <= width {
                output.push_str("  ");
            }
            output.push_str(line.trim_end());
            output.push('\n');
        }
    }
    output
}
