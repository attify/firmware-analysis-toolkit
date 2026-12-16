use super::edge_ai_common;
use super::model_metadata::{
    first_assignment_value, insert_if_present, join_limited, metadata, printable_strings,
    unique_limited,
};
use crate::edge_ai::{scan_edge_ai_root, EdgeAiFormat};
use crate::{Analyzer, NormalizedAnalysisRequest};
use fat_core::finding::Finding;
use fat_plugin_api::{AnalysisResult, PluginDescriptor};
use std::path::Path;
#[derive(Debug, Clone)]
struct DlcMetadata {
    file_size: u64,
    model_name: Option<String>,
    source_framework: Option<String>,
    quantization: Option<String>,
    accelerator_hints: Vec<String>,
}

fn parse_dlc_metadata(data: &[u8], file_size: u64) -> DlcMetadata {
    let strings = printable_strings(&data[..data.len().min(1024 * 1024)], 3, 512);
    let haystack = strings.join("\n").to_ascii_lowercase();

    let accelerator_hints = unique_limited(
        [
            ("snpe", "SNPE"),
            ("qnn", "QNN"),
            ("hexagon", "Hexagon"),
            ("hta", "HTA"),
            ("dsp", "DSP"),
        ]
        .into_iter()
        .filter(|&(needle, _label)| haystack.contains(needle))
        .map(|(_needle, label)| label.to_string()),
        8,
    );

    DlcMetadata {
        file_size,
        model_name: first_assignment_value(&strings, "model_name"),
        source_framework: first_assignment_value(&strings, "source_framework"),
        quantization: first_assignment_value(&strings, "quantization").or_else(|| {
            ["uint8", "int8", "float16", "float32"]
                .iter()
                .find(|marker| haystack.contains(**marker))
                .map(|marker| (*marker).to_string())
        }),
        accelerator_hints,
    }
}

fn dlc_metadata(metadata_value: &DlcMetadata) -> super::model_metadata::ModelMetadata {
    let mut values = metadata([
        ("format", "dlc".to_string()),
        ("file_size_bytes", metadata_value.file_size.to_string()),
        (
            "accelerator_hints",
            join_limited(&metadata_value.accelerator_hints, 8),
        ),
    ]);
    insert_if_present(&mut values, "model_name", metadata_value.model_name.clone());
    insert_if_present(
        &mut values,
        "source_framework",
        metadata_value.source_framework.clone(),
    );
    insert_if_present(
        &mut values,
        "quantization",
        metadata_value.quantization.clone(),
    );
    values
}

pub(crate) fn inspect(data: &[u8]) -> super::model_metadata::ModelMetadata {
    dlc_metadata(&parse_dlc_metadata(data, data.len() as u64))
}

#[derive(Debug, Default)]
pub struct DLCModelAnalyzer;

pub fn scan_rootfs(root: &Path) -> Vec<Finding> {
    scan_edge_ai_root(root, &[EdgeAiFormat::Dlc])
        .map(|r| r.findings)
        .unwrap_or_default()
}
impl Analyzer for DLCModelAnalyzer {
    fn descriptor(&self) -> PluginDescriptor {
        edge_ai_common::descriptor("dlc-model", "Dlc model scanner")
    }
    fn analyze(&self, request: &NormalizedAnalysisRequest) -> AnalysisResult {
        edge_ai_common::project(request, "dlc-model")
    }
}
