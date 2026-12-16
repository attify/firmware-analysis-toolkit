use super::edge_ai_common;
use crate::edge_ai::{scan_edge_ai_root, EdgeAiFormat};
use crate::{Analyzer, NormalizedAnalysisRequest};
use fat_core::finding::Finding;
use fat_plugin_api::{AnalysisResult, PluginDescriptor};
use std::path::Path;

#[derive(Debug, Default)]
pub struct TFLiteModelAnalyzer;

pub fn scan_rootfs(root: &Path) -> Vec<Finding> {
    scan_edge_ai_root(root, &[EdgeAiFormat::Tflite])
        .map(|r| r.findings)
        .unwrap_or_default()
}
impl Analyzer for TFLiteModelAnalyzer {
    fn descriptor(&self) -> PluginDescriptor {
        edge_ai_common::descriptor("tflite-model", "Tflite model scanner")
    }
    fn analyze(&self, request: &NormalizedAnalysisRequest) -> AnalysisResult {
        edge_ai_common::project(request, "tflite-model")
    }
}
