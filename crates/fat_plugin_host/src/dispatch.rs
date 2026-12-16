use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use fat_analyze::request::{ArtifactDocument, NormalizedAnalysisRequest};
use fat_core::artifacts::ArtifactRecord;
use fat_core::database::ProjectDb;
use fat_core::diagnostics::{DiagnosticRecord, TargetDiagnosticRecord};
use fat_core::finding::Finding;
use fat_core::inventory::AnalysisSnapshot;
use fat_core::project::Project;
use fat_core::runtime_store::RuntimeStore;
use fat_core::targets::TargetArtifactRecord;
use fat_plugin_api::{
    AnalysisResult, AnalysisTrigger, ArtifactRef, ArtifactScope, ProducedArtifact,
};

type DynResult<T> = Result<T, Box<dyn Error>>;

pub fn dispatch_target_analysis(
    project_dir: &Path,
    target_id: &str,
    trigger: AnalysisTrigger,
    snapshot: Option<AnalysisSnapshot>,
) -> DynResult<AnalysisResult> {
    dispatch_target_analysis_with_inventory(project_dir, target_id, trigger, snapshot, None)
}

/// The caller supplies the same inventory it saves alongside the project summary.
pub fn dispatch_target_analysis_with_inventory(
    project_dir: &Path,
    target_id: &str,
    trigger: AnalysisTrigger,
    snapshot: Option<AnalysisSnapshot>,
    inventory: Option<&fat_analyze::edge_ai::Inventory>,
) -> DynResult<AnalysisResult> {
    let store = RuntimeStore::open(project_dir)?;
    let project = load_project(project_dir)?;
    let target_artifacts = store.read_target_artifacts(target_id)?;
    let mut request =
        NormalizedAnalysisRequest::new(trigger, project.name.clone(), target_id.to_string())
            .with_artifacts(target_artifact_refs(&target_artifacts))
            .with_artifact_documents(target_artifact_documents(project_dir, &target_artifacts)?);
    if let Some(snapshot) = snapshot {
        request = request.with_snapshot(snapshot);
    }

    if let Some(inv) = inventory {
        request.edge_ai_findings = inv.findings();
    }
    let mut result = fat_analyze::built_in_engine().analyze_request(&request);
    persist_target_findings(&store, target_id, &result.findings)?;
    if let Some(inv) = inventory {
        reconcile_inventory(
            &store,
            target_id,
            &request.edge_ai_findings,
            inv.coverage.incomplete,
        )?;
    }
    persist_target_diagnostics(&store, &project, target_id, &result.diagnostics)?;
    result.produced_artifact_ids = persist_produced_artifacts(
        &store,
        &project,
        target_id,
        request.request.session_id.as_deref(),
        request.request.run_id.as_deref(),
        &result.produced_artifacts,
    )?;
    Ok(result)
}

pub fn dispatch_run_analysis(
    project_dir: &Path,
    trigger: AnalysisTrigger,
    session_id: &str,
    run_id: &str,
) -> DynResult<AnalysisResult> {
    let store = RuntimeStore::open(project_dir)?;
    let project = load_project(project_dir)?;
    let session = store.read_session(session_id)?;
    let run_artifacts = store.read_run_artifacts(session_id, run_id)?;
    let diagnostics = sort_diagnostics(store.read_run_diagnostics(session_id, run_id)?);
    let historical_diagnostics = sort_diagnostics(store.read_diagnostic_index()?);
    let request =
        NormalizedAnalysisRequest::new(trigger, project.name.clone(), session.target_id.clone())
            .with_session_id(session_id)
            .with_run_id(run_id)
            .with_artifacts(run_artifact_refs(&run_artifacts))
            .with_artifact_documents(run_artifact_documents(project_dir, &run_artifacts)?)
            .with_diagnostics(diagnostics)
            .with_historical_diagnostics(historical_diagnostics);

    let mut result = fat_analyze::built_in_engine().analyze_request(&request);
    persist_run_findings(&store, session_id, run_id, &result.findings)?;
    persist_run_diagnostics(&store, session_id, &result.diagnostics)?;
    result.produced_artifact_ids = persist_produced_artifacts(
        &store,
        &project,
        &session.target_id,
        Some(session_id),
        Some(run_id),
        &result.produced_artifacts,
    )?;
    Ok(result)
}

fn target_artifact_refs(artifacts: &[TargetArtifactRecord]) -> Vec<ArtifactRef> {
    let mut refs = artifacts
        .iter()
        .map(|artifact| {
            ArtifactRef::new(&artifact.artifact_id, artifact.kind, ArtifactScope::Target)
        })
        .collect::<Vec<_>>();
    refs.sort_by(|left, right| left.artifact_id.cmp(&right.artifact_id));
    refs
}

fn run_artifact_refs(artifacts: &[ArtifactRecord]) -> Vec<ArtifactRef> {
    let mut refs = artifacts
        .iter()
        .map(|artifact| ArtifactRef::new(&artifact.artifact_id, artifact.kind, ArtifactScope::Run))
        .collect::<Vec<_>>();
    refs.sort_by(|left, right| left.artifact_id.cmp(&right.artifact_id));
    refs
}

fn target_artifact_documents(
    project_dir: &Path,
    artifacts: &[TargetArtifactRecord],
) -> DynResult<Vec<ArtifactDocument>> {
    let mut documents = artifacts
        .iter()
        .map(|artifact| {
            build_document(
                project_dir,
                ArtifactScope::Target,
                &artifact.artifact_id,
                artifact.kind,
                &artifact.subkind,
                &artifact.path,
                &artifact.content_type,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    documents.sort_by(|left, right| left.artifact_id.cmp(&right.artifact_id));
    Ok(documents)
}

fn run_artifact_documents(
    project_dir: &Path,
    artifacts: &[ArtifactRecord],
) -> DynResult<Vec<ArtifactDocument>> {
    let mut documents = artifacts
        .iter()
        .map(|artifact| {
            build_document(
                project_dir,
                ArtifactScope::Run,
                &artifact.artifact_id,
                artifact.kind,
                &artifact.subkind,
                &artifact.path,
                &artifact.content_type,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    documents.sort_by(|left, right| left.artifact_id.cmp(&right.artifact_id));
    Ok(documents)
}

fn build_document(
    project_dir: &Path,
    scope: ArtifactScope,
    artifact_id: &str,
    kind: fat_core::artifacts::ArtifactKind,
    subkind: &str,
    path: &str,
    content_type: &str,
) -> DynResult<ArtifactDocument> {
    let artifact_path = std::path::PathBuf::from(path);
    let rel_path = artifact_path
        .strip_prefix(project_dir)
        .ok()
        .map(|path| path.display().to_string())
        .or_else(|| Some(path.to_string()));
    let text_content = if content_type.starts_with("text/") || content_type == "application/json" {
        Some(fs::read_to_string(&artifact_path)?)
    } else {
        None
    };

    Ok(ArtifactDocument::new(
        artifact_id,
        kind,
        scope,
        subkind,
        rel_path,
        content_type,
        text_content,
    ))
}

// Plugins that can produce inventory findings: "<plugin>-<24 lowercase hex>".
const EDGE_AI_PLUGINS: &[&str] = &[
    "edge-ai",
    "tflite-model",
    "magik-model",
    "onnx-model",
    "dlc-model",
    "nvtm-model",
    "ai3-model",
    "novatek-model",
    "hikvision-model",
];

// Pre-inventory built-in IDs and the plugin attributed to each one, as emitted
// by the analyzers at d59fa56. Counters start at one and have no padding.
const LEGACY_EDGE_AI_IDS: &[(&str, &str)] = &[
    ("tflite-model", "tflite-model"),
    ("tflite-binary", "tflite-model"),
    ("tflite-embedded", "tflite-model"),
    ("ai-library-tflite", "tflite-model"),
    ("magik-model", "magik-model"),
    ("ai-library", "magik-model"),
    ("dlc-model", "dlc-model"),
    ("ai-library-dlc", "dlc-model"),
    ("onnx-model", "onnx-model"),
    ("ai-library-onnx", "onnx-model"),
];

fn numeric_suffix(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|suffix| {
            matches!(suffix.as_bytes().first(), Some(b'1'..=b'9'))
                && suffix.parse::<usize>().is_ok()
        })
}

fn is_owned_edge_ai_id(id: &str, plugin: &str) -> bool {
    let current_key = EDGE_AI_PLUGINS.contains(&plugin)
        && id
            .strip_prefix(plugin)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|key| {
                key.len() == 24
                    && key
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
    current_key
        || LEGACY_EDGE_AI_IDS
            .iter()
            .any(|&(prefix, owner)| plugin == owner && numeric_suffix(id, prefix))
}

// Limit cleanup to our own generated IDs. A partial pass cannot demonstrate
// removal, so preserve the previous observation and mark it as historical.
fn reconcile_inventory(
    store: &RuntimeStore,
    target: &str,
    current: &[Finding],
    partial: bool,
) -> DynResult<()> {
    let ids = current
        .iter()
        .map(|f| f.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for old in store.read_target_findings(target)? {
        let Some(plugin) = old.plugin_id.as_deref() else {
            continue;
        };
        if ids.contains(old.id.as_str()) || !is_owned_edge_ai_id(&old.id, plugin) {
            continue;
        }
        let path = store.target_finding_path(target, &old.id);
        if partial {
            let history = store
                .target_path(target)
                .parent()
                .unwrap()
                .join("previous-edge-ai");
            fs::create_dir_all(&history)?;
            fs::rename(&path, history.join(format!("{}.json", old.id)))?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn persist_target_findings(
    store: &RuntimeStore,
    target_id: &str,
    findings: &[Finding],
) -> DynResult<()> {
    for finding in findings {
        store.write_target_finding(target_id, finding)?;
    }
    Ok(())
}

fn persist_run_findings(
    store: &RuntimeStore,
    session_id: &str,
    run_id: &str,
    findings: &[Finding],
) -> DynResult<()> {
    for finding in findings {
        store.write_run_finding(session_id, run_id, finding)?;
    }
    Ok(())
}

fn persist_run_diagnostics(
    store: &RuntimeStore,
    session_id: &str,
    diagnostics: &[DiagnosticRecord],
) -> DynResult<()> {
    for diagnostic in diagnostics {
        store.write_diagnostic(session_id, diagnostic)?;
        store.append_diagnostic_index(diagnostic)?;
    }
    Ok(())
}

fn persist_target_diagnostics(
    store: &RuntimeStore,
    project: &Project,
    target_id: &str,
    diagnostics: &[DiagnosticRecord],
) -> DynResult<()> {
    for diagnostic in diagnostics {
        store.write_target_diagnostic(&TargetDiagnosticRecord::from_runless_diagnostic(
            project.name.clone(),
            target_id.to_string(),
            diagnostic,
        ))?;
    }
    Ok(())
}

fn persist_produced_artifacts(
    store: &RuntimeStore,
    project: &Project,
    target_id: &str,
    session_id: Option<&str>,
    run_id: Option<&str>,
    artifacts: &[ProducedArtifact],
) -> DynResult<Vec<String>> {
    let mut artifact_ids = Vec::new();
    for artifact in artifacts {
        match artifact.scope {
            ArtifactScope::Run => {
                let Some(session_id) = session_id else {
                    continue;
                };
                let Some(run_id) = run_id else {
                    continue;
                };
                let persisted =
                    persist_run_artifact(store, project, target_id, session_id, run_id, artifact)?;
                artifact_ids.push(persisted.artifact_id);
            }
            ArtifactScope::Target => {
                let persisted = persist_target_artifact(store, project, target_id, artifact)?;
                artifact_ids.push(persisted.artifact_id);
            }
        }
    }
    Ok(artifact_ids)
}

fn persist_run_artifact(
    store: &RuntimeStore,
    project: &Project,
    target_id: &str,
    session_id: &str,
    run_id: &str,
    artifact: &ProducedArtifact,
) -> DynResult<ArtifactRecord> {
    let outputs_dir = store
        .run_path(session_id, run_id)
        .parent()
        .map(|path| path.join("outputs"))
        .ok_or("run path missing parent")?;
    fs::create_dir_all(&outputs_dir)?;
    let path = outputs_dir.join(format!("{}.json", artifact.subkind));
    fs::write(&path, &artifact.text_content)?;
    let record = ArtifactRecord::new(
        project.name.clone(),
        target_id.to_string(),
        session_id.to_string(),
        run_id.to_string(),
        artifact.kind,
        artifact.subkind.clone(),
        "analyzer",
        artifact.subkind.clone(),
        current_timestamp_string(),
        path.to_string_lossy().into_owned(),
        artifact.content_type.clone(),
        artifact.text_content.len() as u64,
        None,
        artifact.provenance.clone(),
        fat_core::artifacts::ArtifactRetentionPolicy::Session,
    )
    .with_labels(artifact.labels.clone())
    .with_related_artifact_ids(artifact.related_artifact_ids.clone())
    .with_phase("analysis");
    store.write_artifact(&record)?;
    store.append_artifact_index(&record)?;
    Ok(record)
}

fn persist_target_artifact(
    store: &RuntimeStore,
    project: &Project,
    target_id: &str,
    artifact: &ProducedArtifact,
) -> DynResult<TargetArtifactRecord> {
    let outputs_dir = store.project_dir().join("analysis").join("generated");
    fs::create_dir_all(&outputs_dir)?;
    let path = outputs_dir.join(format!("{}.json", artifact.subkind));
    fs::write(&path, &artifact.text_content)?;
    let record = TargetArtifactRecord::new(
        project.name.clone(),
        target_id.to_string(),
        artifact.kind,
        artifact.subkind.clone(),
        "analyzer",
        artifact.subkind.clone(),
        current_timestamp_string(),
        path.to_string_lossy().into_owned(),
        artifact.content_type.clone(),
        artifact.text_content.len() as u64,
        None,
        artifact.provenance.clone(),
        fat_core::artifacts::ArtifactRetentionPolicy::Project,
    )
    .with_labels(artifact.labels.clone())
    .with_related_artifact_ids(artifact.related_artifact_ids.clone())
    .with_phase("analysis");
    store.write_target_artifact(&record)?;
    store.append_target_artifact_index(&record)?;
    Ok(record)
}

fn current_timestamp_string() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_millis();
    format!("unix-ms:{millis}")
}

fn load_project(project_dir: &Path) -> DynResult<Project> {
    let db = ProjectDb::open(project_dir)?;
    let name = project_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid project directory name: {}", project_dir.display()))?;

    db.get(name)?
        .ok_or_else(|| format!("project metadata not found for {}", project_dir.display()).into())
}

fn sort_diagnostics(mut diagnostics: Vec<DiagnosticRecord>) -> Vec<DiagnosticRecord> {
    diagnostics.sort_by(|left, right| left.diagnostic_id.cmp(&right.diagnostic_id));
    diagnostics
}

#[cfg(test)]
mod tests {
    use super::*;
    use fat_core::finding::{FindingSeverity, FindingSubject};

    const TARGET: &str = "target-1";
    const KEY: &str = "0123456789abcdef01234567";

    fn finding(id: &str, plugin: &str) -> Finding {
        Finding::new(
            id,
            "edge AI observation",
            FindingSeverity::Info,
            FindingSubject::File {
                rel_path: "firmware.bin".into(),
            },
        )
        .with_plugin_id(plugin)
    }

    fn seed(store: &RuntimeStore, entries: &[(&str, &str)]) {
        for &(id, plugin) in entries {
            store
                .write_target_finding(TARGET, &finding(id, plugin))
                .unwrap();
        }
    }

    fn ids(store: &RuntimeStore) -> Vec<String> {
        let mut ids = store
            .read_target_findings(TARGET)
            .unwrap()
            .into_iter()
            .map(|f| f.id)
            .collect::<Vec<_>>();
        ids.sort();
        ids
    }

    fn history(store: &RuntimeStore) -> std::path::PathBuf {
        store
            .target_path(TARGET)
            .parent()
            .unwrap()
            .join("previous-edge-ai")
    }

    #[test]
    fn complete_scan_retires_owned_legacy_and_inventory_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RuntimeStore::open(tmp.path()).unwrap();
        seed(
            &store,
            &[
                ("tflite-model-3", "tflite-model"),
                ("tflite-binary-1", "tflite-model"),
                ("tflite-embedded-2", "tflite-model"),
                ("ai-library-tflite-1", "tflite-model"),
                ("magik-model-4", "magik-model"),
                ("ai-library-2", "magik-model"),
                ("dlc-model-1", "dlc-model"),
                ("ai-library-dlc-1", "dlc-model"),
                ("onnx-model-1", "onnx-model"),
                ("ai-library-onnx-1", "onnx-model"),
                ("edge-ai-deadbeefdeadbeefdeadbeef", "edge-ai"),
                (&format!("nvtm-model-{KEY}"), "nvtm-model"),
            ],
        );
        let current = finding("dlc-model-aaaaaaaaaaaaaaaaaaaaaaaa", "dlc-model");
        store.write_target_finding(TARGET, &current).unwrap();

        reconcile_inventory(&store, TARGET, std::slice::from_ref(&current), false).unwrap();

        assert_eq!(ids(&store), vec![current.id]);
        assert!(!history(&store).exists());
    }

    #[test]
    fn partial_scan_moves_owned_ids_to_previous_edge_ai() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RuntimeStore::open(tmp.path()).unwrap();
        let stale = [
            ("tflite-binary-2", "tflite-model"),
            ("ai-library-1", "magik-model"),
            (&format!("tflite-model-{KEY}"), "tflite-model"),
        ];
        seed(&store, &stale);
        seed(&store, &[("other-static-1", "other-plugin")]);

        reconcile_inventory(&store, TARGET, &[], true).unwrap();

        assert_eq!(ids(&store), vec!["other-static-1".to_string()]);
        let moved = history(&store);
        assert_eq!(std::fs::read_dir(&moved).unwrap().count(), stale.len());
        for (id, _) in stale {
            assert!(moved.join(format!("{id}.json")).is_file(), "missing {id}");
        }
    }

    #[test]
    fn similar_prefixes_and_noncanonical_keys_are_retained() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RuntimeStore::open(tmp.path()).unwrap();
        let retained = [
            ("tflite-binary-extra-1", "tflite-model"),
            ("ai-library-other-1", "magik-model"),
            ("tflite-model-deadbeef", "tflite-model"),
            ("tflite-model-0123456789ABCDEF01234567", "tflite-model"),
            ("edge-ai-0123456789abcdef0123456", "edge-ai"),
            ("edge-ai-0123456789abcdef012345678", "edge-ai"),
            ("tflite-model-1e3", "tflite-model"),
            ("tflite-model-0002", "tflite-model"),
            ("ai-library-0", "magik-model"),
            ("tflite-binary-18446744073709551616", "tflite-model"),
            ("tflite-binary-1", "other-plugin"),
            ("ai-library-1", "tflite-model"),
            ("nvtm-model-7", "nvtm-model"),
            ("tflite-model-", "tflite-model"),
        ];
        seed(&store, &retained);
        let mut expected = retained
            .iter()
            .map(|(id, _)| (*id).to_string())
            .collect::<Vec<_>>();
        expected.sort();

        reconcile_inventory(&store, TARGET, &[], false).unwrap();

        assert_eq!(ids(&store), expected);
        assert!(!history(&store).exists());
    }
}
