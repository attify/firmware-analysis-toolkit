#![doc = include_str!("../README.md")]

/// Plugin contracts and data types, also available at the crate root.
pub mod types;

pub use types::{
    AnalysisRequest, AnalysisResult, AnalysisTrigger, AnalyzerClass, AnalyzerPlugin,
    ArtifactInputRef, ArtifactRef, ArtifactScope, PluginDescriptor, PluginTrustTier,
    ProducedArtifact,
};
