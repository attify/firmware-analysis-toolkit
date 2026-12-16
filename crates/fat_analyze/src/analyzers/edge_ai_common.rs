//! Adapters for the existing plugin IDs. Discovery runs once per request,
//! before plugin dispatch. A snapshot alone carries no filesystem authority.
use crate::request::NormalizedAnalysisRequest;
use fat_plugin_api::{
    AnalysisResult, AnalysisTrigger, AnalyzerClass, PluginDescriptor, PluginTrustTier,
};

pub(super) fn descriptor(id: &str, title: &str) -> PluginDescriptor {
    PluginDescriptor::new(
        id,
        title,
        AnalyzerClass::Static,
        PluginTrustTier::FirstParty,
    )
    .with_supported_triggers(vec![
        AnalysisTrigger::ExtractionCompleted,
        AnalysisTrigger::AnalysisRequested,
    ])
}
pub(super) fn project(request: &NormalizedAnalysisRequest, id: &str) -> AnalysisResult {
    let findings = request
        .edge_ai_findings
        .iter()
        .filter(|f| {
            let plugin = f.plugin_id.as_deref().unwrap_or_default();
            if id == "edge-ai" {
                !matches!(
                    plugin,
                    "magik-model" | "tflite-model" | "onnx-model" | "dlc-model"
                )
            } else {
                plugin == id
            }
        })
        .cloned()
        .collect();
    AnalysisResult {
        findings,
        ..Default::default()
    }
}
pub struct InventoryAnalyzer;
impl crate::Analyzer for InventoryAnalyzer {
    fn descriptor(&self) -> PluginDescriptor {
        descriptor("edge-ai", "Edge AI inventory")
    }
    fn analyze(&self, r: &NormalizedAnalysisRequest) -> AnalysisResult {
        project(r, "edge-ai")
    }
}
