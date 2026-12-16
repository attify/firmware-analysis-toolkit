use fat_analyze::analyzers::binary_static::BinaryStaticAnalyzer;
use fat_analyze::analyzers::config_static::ConfigStaticAnalyzer;
use fat_analyze::analyzers::credential_static::CredentialStaticAnalyzer;
use fat_analyze::analyzers::web_surface_static::WebSurfaceStaticAnalyzer;
use fat_analyze::edge_ai::{scan_edge_ai_root, EdgeAiFormat};
use fat_analyze::engine::{AnalysisEngine, AnalyzerRegistry};
use fat_analyze::request::{ArtifactDocument, NormalizedAnalysisRequest};
use fat_core::artifacts::ArtifactKind;
use fat_core::finding::{FindingSeverity, FindingSubject};
use fat_core::inventory::{AnalysisSnapshot, BinaryRecord};
use fat_core::project::Architecture;
use fat_plugin_api::{AnalysisTrigger, ArtifactRef, ArtifactScope};

#[test]
fn static_analyzers_emit_findings_from_normalized_extraction_and_target_artifacts() {
    let mut registry = AnalyzerRegistry::new();
    registry.register(BinaryStaticAnalyzer);
    registry.register(CredentialStaticAnalyzer);
    registry.register(ConfigStaticAnalyzer);
    registry.register(WebSurfaceStaticAnalyzer);
    let engine = AnalysisEngine::new(registry);

    let request = NormalizedAnalysisRequest::new(
        AnalysisTrigger::AnalysisRequested,
        "project-demo",
        "target-demo",
    )
    .with_artifacts(vec![
        ArtifactRef::new(
            "art-analysis-1",
            ArtifactKind::Analysis,
            ArtifactScope::Target,
        ),
        ArtifactRef::new(
            "art-config-1",
            ArtifactKind::Analysis,
            ArtifactScope::Target,
        ),
    ])
    .with_artifact_documents(vec![
        ArtifactDocument::new(
            "art-credential-1",
            ArtifactKind::Analysis,
            ArtifactScope::Target,
            "credential-summary",
            Some("analysis/credentials.txt".to_string()),
            "text/plain",
            Some("default_password=admin".to_string()),
        ),
        ArtifactDocument::new(
            "art-config-1",
            ArtifactKind::Analysis,
            ArtifactScope::Target,
            "config",
            Some("etc/config/uhttpd".to_string()),
            "text/plain",
            Some("option listen_http 0.0.0.0:80".to_string()),
        ),
        ArtifactDocument::new(
            "art-web-1",
            ArtifactKind::Analysis,
            ArtifactScope::Target,
            "web-surface",
            Some("www/cgi-bin/status.cgi".to_string()),
            "text/plain",
            Some("cgi endpoint".to_string()),
        ),
    ])
    .with_snapshot(AnalysisSnapshot {
        binaries: vec![BinaryRecord {
            id: "bin-1".to_string(),
            name: "httpd".to_string(),
            rel_path: "bin/httpd".to_string(),
            architecture: Architecture::Armel,
            nx: Some(false),
            pie: Some(false),
            canary: Some(true),
        }],
        findings: Vec::new(),
    });

    let result = engine.analyze_request(&request);
    assert!(result.findings.len() >= 4);
    assert!(result.findings.iter().any(|finding| {
        matches!(
            finding.subject,
            FindingSubject::Binary { ref binary_id } if binary_id == "bin-1"
        )
    }));
}

#[test]
fn static_analyzers_attach_supporting_artifact_ids_and_plugin_identity() {
    let mut registry = AnalyzerRegistry::new();
    registry.register(CredentialStaticAnalyzer);
    let engine = AnalysisEngine::new(registry);

    let request = NormalizedAnalysisRequest::new(
        AnalysisTrigger::AnalysisRequested,
        "project-demo",
        "target-demo",
    )
    .with_artifact_documents(vec![ArtifactDocument::new(
        "art-credential-1",
        ArtifactKind::Analysis,
        ArtifactScope::Target,
        "credential-summary",
        Some("analysis/credentials.txt".to_string()),
        "text/plain",
        Some("default_password=admin".to_string()),
    )]);

    let result = engine.analyze_request(&request);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(
        result.findings[0].plugin_id.as_deref(),
        Some("credential-static")
    );
    assert_eq!(
        result.findings[0].evidence_artifact_ids,
        vec!["art-credential-1".to_string()]
    );
}

#[test]
fn static_analyzers_do_not_depend_on_backend_specific_layouts() {
    let mut registry = AnalyzerRegistry::new();
    registry.register(WebSurfaceStaticAnalyzer);
    let engine = AnalysisEngine::new(registry);

    let request = NormalizedAnalysisRequest::new(
        AnalysisTrigger::AnalysisRequested,
        "project-demo",
        "target-demo",
    )
    .with_artifact_documents(vec![ArtifactDocument::new(
        "art-web-1",
        ArtifactKind::Analysis,
        ArtifactScope::Target,
        "web-surface",
        Some("generic/www/index.html".to_string()),
        "text/plain",
        Some("http management".to_string()),
    )]);

    let result = engine.analyze_request(&request);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(
        result.findings[0].plugin_id.as_deref(),
        Some("web-surface-static")
    );
}

#[test]
fn edge_ai_scan_api_reuses_rust_magik_scanner_for_arbitrary_rootfs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rootfs = dir.path().join("squashfs-root");
    let models = rootfs.join("usr/share/ai");
    std::fs::create_dir_all(&models).expect("model dir");

    let mut magik = Vec::new();
    for word in [0x08ACu32, 0, 1, 320, 240, 3, 0, 6, 36] {
        magik.extend_from_slice(&word.to_le_bytes());
    }
    magik.extend_from_slice(&[0u8; 64]);
    std::fs::write(models.join("persondet.bin"), magik).expect("magik fixture");

    let report = scan_edge_ai_root(&rootfs, &[EdgeAiFormat::Magik]).expect("scan rootfs");

    assert_eq!(report.schema_version, "edge-ai-scan/v1");
    assert_eq!(report.formats, vec![EdgeAiFormat::Magik]);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].plugin_id.as_deref(), Some("magik-model"));
    assert_eq!(report.findings[0].severity, FindingSeverity::Info);
    assert!(
        matches!(
            &report.findings[0].subject,
            FindingSubject::File { rel_path } if rel_path == "usr/share/ai/persondet.bin"
        ),
        "expected rootfs-relative MAGIK finding, got {:?}",
        report.findings[0].subject
    );
}

#[test]
fn edge_ai_scan_json_reports_structured_metadata_for_all_model_formats() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rootfs = dir.path().join("edge-rootfs");
    let models = rootfs.join("opt/models");
    std::fs::create_dir_all(&models).expect("model dir");

    let mut magik = Vec::new();
    for word in [0x08ACu32, 0, 1, 320, 240, 3, 0, 6, 36] {
        magik.extend_from_slice(&word.to_le_bytes());
    }
    magik.extend_from_slice(&[0u8; 64]);
    std::fs::write(models.join("persondet.bin"), magik).expect("magik fixture");

    let tflite = tiny_tflite();
    std::fs::write(models.join("wake_word.tflite"), tflite).expect("tflite fixture");

    std::fs::write(models.join("vision.onnx"), minimal_onnx_model()).expect("onnx fixture");

    let mut dlc = Vec::new();
    dlc.extend_from_slice(
        b"model_name=lane_policy\0source_framework=onnx\0quantization=int8\0QNN\0Hexagon\0HTA\0",
    );
    dlc.resize(64 * 1024, 0);
    std::fs::write(models.join("lane_policy.dlc"), dlc).expect("dlc fixture");

    let report = scan_edge_ai_root(&rootfs, &[]).expect("scan rootfs");
    let report_json = serde_json::to_value(&report).expect("json report");
    let findings = report_json["findings"].as_array().expect("findings array");

    let magik = finding_by_plugin(findings, "magik-model");
    assert_eq!(magik["metadata"]["format"], "magik");
    assert_eq!(magik["metadata"]["variant"], "MAGIK persondet");
    assert_eq!(magik["metadata"]["input_shape"], "320x240x3");
    assert_eq!(magik["metadata"]["layer_count"], "6");

    let tflite = finding_by_plugin(findings, "tflite-model");
    assert_eq!(tflite["metadata"]["format"], "tflite");
    assert_eq!(tflite["metadata"]["embedding"], "direct-file");
    assert_eq!(tflite["metadata"]["input_shapes"], "1x3x40");
    assert_eq!(tflite["metadata"]["input_types"], "INT8");
    assert!(tflite["metadata"]["op_types"]
        .as_str()
        .expect("tflite op_types")
        .contains("RELU"));

    let onnx = finding_by_plugin(findings, "onnx-model");
    assert_eq!(onnx["metadata"]["format"], "onnx");
    assert_eq!(onnx["metadata"]["ir_version"], "8");
    assert_eq!(onnx["metadata"]["graph_name"], "edge_graph");
    assert_eq!(onnx["metadata"]["input_names"], "camera_input");
    assert_eq!(onnx["metadata"]["output_names"], "person_score");
    assert_eq!(onnx["metadata"]["input_shapes"], "camera_input:1x224x224x3");
    assert!(onnx["metadata"]["op_types"]
        .as_str()
        .expect("onnx op_types")
        .contains("Conv"));

    let dlc = finding_by_plugin(findings, "dlc-model");
    assert_eq!(report.model_count, 3);
    assert_eq!(dlc["metadata"]["artifact_kind"], "candidate");
    assert_eq!(dlc["metadata"]["format"], "dlc");
    assert_eq!(dlc["metadata"]["model_name"], "lane_policy");
    assert_eq!(dlc["metadata"]["source_framework"], "onnx");
    assert_eq!(dlc["metadata"]["quantization"], "int8");
    assert!(dlc["metadata"]["accelerator_hints"]
        .as_str()
        .expect("dlc accelerator_hints")
        .contains("Hexagon"));
}

#[test]
fn edge_ai_scan_covers_deterministic_synthetic_model_fixtures() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture_root = temp.path();
    std::fs::create_dir_all(fixture_root.join("magik")).unwrap();
    std::fs::create_dir_all(fixture_root.join("onnx")).unwrap();
    let mut magik = Vec::new();
    for word in [0x08ACu32, 0, 1, 320, 240, 3, 0, 6, 36] {
        magik.extend_from_slice(&word.to_le_bytes());
    }
    magik.extend_from_slice(&[0u8; 64]);
    std::fs::write(fixture_root.join("magik/persondet.bin"), magik).unwrap();
    std::fs::write(fixture_root.join("onnx/sigmoid.onnx"), minimal_onnx_model()).unwrap();

    let report = scan_edge_ai_root(fixture_root, &[EdgeAiFormat::Magik, EdgeAiFormat::Onnx])
        .expect("scan real model fixtures");

    let report_json = serde_json::to_value(&report).expect("json report");
    let findings = report_json["findings"].as_array().expect("findings array");

    let magik = findings
        .iter()
        .find(|finding| finding["plugin_id"] == "magik-model")
        .expect("MAGIK finding from real fixture");
    assert_eq!(magik["metadata"]["format"], "magik");
    assert_ne!(
        magik["metadata"]["file_size_bytes"],
        serde_json::Value::Null
    );

    let onnx = findings
        .iter()
        .find(|finding| finding["plugin_id"] == "onnx-model")
        .expect("ONNX finding from real fixture");
    assert_eq!(onnx["metadata"]["format"], "onnx");
    assert_ne!(onnx["metadata"]["ir_version"], serde_json::Value::Null);
}

fn finding_by_plugin<'a>(
    findings: &'a [serde_json::Value],
    plugin_id: &str,
) -> &'a serde_json::Value {
    findings
        .iter()
        .find(|finding| finding["plugin_id"] == plugin_id)
        .unwrap_or_else(|| panic!("missing finding {plugin_id}: {findings:#?}"))
}

fn minimal_onnx_model() -> Vec<u8> {
    let conv = onnx_node("conv_1", "Conv", &["camera_input"], &["conv_out"]);
    let relu = onnx_node("relu_1", "Relu", &["conv_out"], &["person_score"]);
    let graph = onnx_message(vec![
        onnx_bytes_field(1, &conv),
        onnx_bytes_field(1, &relu),
        onnx_string_field(2, "edge_graph"),
        onnx_bytes_field(11, &onnx_value_info("camera_input", &[1, 224, 224, 3])),
        onnx_bytes_field(12, &onnx_value_info("person_score", &[1, 1])),
    ]);

    onnx_message(vec![
        onnx_varint_field(1, 8),
        onnx_string_field(2, "fat-fixture"),
        onnx_bytes_field(7, &graph),
    ])
}

fn onnx_node(name: &str, op_type: &str, inputs: &[&str], outputs: &[&str]) -> Vec<u8> {
    let mut fields = Vec::new();
    for input in inputs {
        fields.push(onnx_string_field(1, input));
    }
    for output in outputs {
        fields.push(onnx_string_field(2, output));
    }
    fields.push(onnx_string_field(3, name));
    fields.push(onnx_string_field(4, op_type));
    onnx_message(fields)
}

fn onnx_value_info(name: &str, dims: &[u64]) -> Vec<u8> {
    let dim_fields = dims
        .iter()
        .map(|dim| onnx_bytes_field(1, &onnx_message(vec![onnx_varint_field(1, *dim)])))
        .collect::<Vec<_>>();
    let shape = onnx_message(dim_fields);
    let tensor_type = onnx_message(vec![onnx_varint_field(1, 1), onnx_bytes_field(2, &shape)]);
    let type_proto = onnx_message(vec![onnx_bytes_field(1, &tensor_type)]);
    onnx_message(vec![
        onnx_string_field(1, name),
        onnx_bytes_field(2, &type_proto),
    ])
}

fn onnx_message(fields: Vec<Vec<u8>>) -> Vec<u8> {
    fields.into_iter().flatten().collect()
}

fn onnx_string_field(field_number: u64, value: &str) -> Vec<u8> {
    onnx_bytes_field(field_number, value.as_bytes())
}

fn onnx_bytes_field(field_number: u64, value: &[u8]) -> Vec<u8> {
    let mut out = encode_varint((field_number << 3) | 2);
    out.extend(encode_varint(value.len() as u64));
    out.extend_from_slice(value);
    out
}

fn onnx_varint_field(field_number: u64, value: u64) -> Vec<u8> {
    let mut out = encode_varint(field_number << 3);
    out.extend(encode_varint(value));
    out
}

fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

// Synthetic schema v3 FlatBuffer generated by flatc. One RELU maps x to y,
// both INT8 [1,3,40], scale 0.125, zero point -3. No SDK needed at test time.
fn tiny_tflite() -> Vec<u8> {
    [
        24u32, 860636756, 917504, 262164, 786440, 1048576, 14, 3, 344, 24, 4, 1, 8, 262148, 4, 1,
        20, 917504, 262168, 786440, 1310736, 14, 96, 84, 72, 20, 4, 4, 1852399981, 0, 1, 16,
        655360, 12, 524292, 10, 16, 4, 1, 1, 1, 0, 1, 1, 1, 0, 2, 100, 4, 4294967218, 150994944,
        48, 60, 4, 4294967204, 24, 4, 1, 4294967293, 4294967295, 0, 1, 1040187392, 3, 1, 3, 40, 1,
        917625, 524308, 7, 1048588, 14, 150994944, 56, 68, 16, 786444, 0, 524292, 12, 20, 4, 1,
        4294967293, 4294967295, 1, 1040187392, 3, 1, 3, 40, 1, 120, 1, 16, 786444, 7, 524288, 12,
        318767104, 19,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

#[test]
fn tflite_scans_later_hits_and_preserves_unknown_extents() {
    use fat_analyze::edge_ai::{scan, Input};
    let dir = tempfile::tempdir().unwrap();
    let tiny = tiny_tflite();
    let data = [b"\x08\0\0\0TFL3bad".as_slice(), &tiny, &tiny, b"trailer"].concat();
    let file = dir.path().join("weights.bin");
    std::fs::write(&file, data).unwrap();
    let inv = scan(Input::File(&file), &[]).unwrap();
    assert_eq!((inv.model_count, inv.model_occurrences), (1, 2));
    assert!(inv.coverage.incomplete);
    let a = &inv.artifacts[0];
    assert!(a.size_bytes.is_none() && a.sha256.is_none());
    assert_eq!(a.locations[0].offset, 11);
    assert_eq!(a.locations[1].offset, 11 + tiny.len() as u64);
    let t = &a.details["subgraphs"][0]["inputs"][0];
    assert_eq!(t["scale"][0], 0.125);
    assert_eq!(t["zero_point"][0], -3);
    std::fs::write(dir.path().join("wake.TFLITE"), &tiny).unwrap();
    std::fs::write(
        dir.path().join("libvoice.so.1"),
        [b"\x7fELF".as_slice(), &tiny].concat(),
    )
    .unwrap();
    let bytes = tiny
        .iter()
        .map(|v| format!("{v:#04x}"))
        .collect::<Vec<_>>()
        .join(",");
    std::fs::write(
        dir.path().join("word.cc"),
        format!("const uint8_t wake[] = {{{bytes},}};"),
    )
    .unwrap();
    let all = scan(Input::Directory(dir.path()), &[]).unwrap();
    assert_eq!((all.model_count, all.model_occurrences), (1, 5));
    assert_eq!(all.artifacts[0].size_bytes, Some(tiny.len() as u64));
    std::fs::write(&file, &tiny[..tiny.len() - 16]).unwrap();
    assert_eq!(scan(Input::File(&file), &[]).unwrap().model_count, 0);
}

#[test]
fn onnx_accepts_field_reordering_but_rejects_trailing_garbage_and_graphless_models() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = minimal_onnx_model();
    assert_eq!(&model[..2], &[8, 8]);
    model.rotate_left(2);
    std::fs::write(dir.path().join("weights.bin"), &model).unwrap();
    std::fs::write(dir.path().join("same.ONNX"), &model).unwrap();
    model.push(0xff);
    std::fs::write(dir.path().join("broken.onnx"), &model).unwrap();
    std::fs::write(dir.path().join("empty.onnx"), [8, 8, 18, 1, 65]).unwrap();
    let r = scan_edge_ai_root(dir.path(), &[]).unwrap();
    assert_eq!((r.model_count, r.model_occurrences), (1, 2));
    assert_eq!(r.coverage.issues.len(), 2);
}

#[test]
fn edge_ai_does_not_promote_header_stubs_library_hints_or_candidates() {
    let temp = tempfile::tempdir().unwrap();
    let p = temp.path();
    std::fs::write(p.join("empty.dlc"), vec![0; 51200]).unwrap();
    std::fs::write(p.join("tag.tflite"), b"\x08\0\0\0TFL3").unwrap();
    std::fs::write(p.join("nog.of.onnx"), b"\x08\x08\x12\x00").unwrap();
    std::fs::write(p.join("libonnxruntime.so.3"), b"\x7fELF").unwrap();
    std::fs::write(
        p.join("bad-header.bin"),
        [0x8acu32, 0, 1, 320, 240, 0, 6, 8, 36]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let r = scan_edge_ai_root(p, &[]).unwrap();
    assert_eq!((r.model_count, r.finding_count), (0, 2));
    assert_eq!(r.counts["candidate"], 1);
    assert_eq!(r.counts["filename-match"], 1);
    assert!(r.coverage.incomplete);
    let ids = r.findings.iter().map(|f| &f.id).collect::<Vec<_>>();
    std::fs::write(p.join("a.tflite"), tiny_tflite()).unwrap();
    let new = scan_edge_ai_root(p, &[]).unwrap();
    assert!(ids
        .iter()
        .all(|id| new.findings.iter().any(|f| f.id == **id)));
}
