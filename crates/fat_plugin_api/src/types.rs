use fat_core::artifacts::ArtifactKind;
use fat_core::diagnostics::DiagnosticRecord;
use fat_core::finding::Finding;
use serde::{Deserialize, Serialize};

/// The span of evidence an analyzer works with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnalyzerClass {
    /// Examines a target independently of a run.
    Static,
    /// Examines observations from one run.
    Runtime,
    /// Compares evidence across runs.
    CrossRun,
}

/// Trust level declared by the plugin. Callers decide which plugins to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginTrustTier {
    FirstParty,
    Curated,
    Community,
    Local,
}

/// The event that prompted a request. Each run outcome is a distinct trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnalysisTrigger {
    ExtractionCompleted,
    AnalysisRequested,
    RunCompleted,
    RunDegradedCompleted,
    RunFailed,
}

/// An input kind declared in a [`PluginDescriptor`].
///
/// Use [`ArtifactRef`] for a particular artifact supplied with a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInputRef {
    pub kind: ArtifactKind,
    pub required: bool,
}

impl ArtifactInputRef {
    pub fn required(kind: ArtifactKind) -> Self {
        Self {
            kind,
            required: true,
        }
    }

    pub fn optional(kind: ArtifactKind) -> Self {
        Self {
            kind,
            required: false,
        }
    }
}

/// Metadata a caller can inspect before invoking [`AnalyzerPlugin::analyze`].
///
/// [`Self::new`] starts with empty trigger and input lists. The two builder
/// methods replace their respective lists, so supply all entries in one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDescriptor {
    /// Stable identifier used for lookup. Choose a distinct ID within the host.
    pub plugin_id: String,
    /// Human-readable name shown to users.
    pub display_name: String,
    pub class: AnalyzerClass,
    pub trust_tier: PluginTrustTier,
    pub supported_triggers: Vec<AnalysisTrigger>,
    pub supported_artifacts: Vec<ArtifactInputRef>,
}

impl PluginDescriptor {
    pub fn new(
        plugin_id: impl Into<String>,
        display_name: impl Into<String>,
        class: AnalyzerClass,
        trust_tier: PluginTrustTier,
    ) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            display_name: display_name.into(),
            class,
            trust_tier,
            supported_triggers: Vec::new(),
            supported_artifacts: Vec::new(),
        }
    }

    pub fn with_supported_triggers(mut self, supported_triggers: Vec<AnalysisTrigger>) -> Self {
        self.supported_triggers = supported_triggers;
        self
    }

    pub fn with_supported_artifacts(mut self, supported_artifacts: Vec<ArtifactInputRef>) -> Self {
        self.supported_artifacts = supported_artifacts;
        self
    }
}

/// Which record an input belongs to or an output should be saved with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactScope {
    /// The target as a whole.
    Target,
    /// A specific run within a session.
    Run,
}

/// A reference to an existing artifact. The caller manages access to its contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub artifact_id: String,
    pub kind: ArtifactKind,
    pub scope: ArtifactScope,
}

impl ArtifactRef {
    pub fn new(artifact_id: impl Into<String>, kind: ArtifactKind, scope: ArtifactScope) -> Self {
        Self {
            artifact_id: artifact_id.into(),
            kind,
            scope,
        }
    }
}

/// Text returned for the caller to store with a target or run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducedArtifact {
    pub scope: ArtifactScope,
    pub kind: ArtifactKind,
    pub subkind: String,
    /// Media type of [`Self::text_content`], such as `application/json`.
    pub content_type: String,
    pub text_content: String,
    /// How the plugin derived the output.
    pub provenance: String,
    pub labels: Vec<String>,
    /// IDs of existing artifacts that contributed to this output.
    pub related_artifact_ids: Vec<String>,
}

impl ProducedArtifact {
    pub fn text(
        scope: ArtifactScope,
        kind: ArtifactKind,
        subkind: impl Into<String>,
        content_type: impl Into<String>,
        text_content: impl Into<String>,
        provenance: impl Into<String>,
    ) -> Self {
        Self {
            scope,
            kind,
            subkind: subkind.into(),
            content_type: content_type.into(),
            text_content: text_content.into(),
            provenance: provenance.into(),
            labels: Vec::new(),
            related_artifact_ids: Vec::new(),
        }
    }

    pub fn with_labels(mut self, labels: Vec<String>) -> Self {
        self.labels = labels;
        self
    }

    pub fn with_related_artifact_ids(mut self, related_artifact_ids: Vec<String>) -> Self {
        self.related_artifact_ids = related_artifact_ids;
        self
    }
}

/// One event for a project and target, optionally tied to a particular run.
///
/// [`Self::new`] starts with no artifacts. For a run, set both [`Self::session_id`]
/// and [`Self::run_id`]. Check each [`ArtifactRef::scope`] because a request can
/// contain references from both scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRequest {
    pub trigger: AnalysisTrigger,
    pub project_id: String,
    pub target_id: String,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub artifacts: Vec<ArtifactRef>,
}

impl AnalysisRequest {
    pub fn new(
        trigger: AnalysisTrigger,
        project_id: impl Into<String>,
        target_id: impl Into<String>,
    ) -> Self {
        Self {
            trigger,
            project_id: project_id.into(),
            target_id: target_id.into(),
            session_id: None,
            run_id: None,
            artifacts: Vec::new(),
        }
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    pub fn with_run_id(mut self, run_id: impl Into<String>) -> Self {
        self.run_id = Some(run_id.into());
        self
    }

    pub fn with_artifacts(mut self, artifacts: Vec<ArtifactRef>) -> Self {
        self.artifacts = artifacts;
        self
    }
}

/// Output of one analysis. [`Self::default`] creates an empty result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AnalysisResult {
    /// Observations about the subject of the analysis.
    pub findings: Vec<Finding>,
    /// Information about the analysis itself, such as missing inputs.
    pub diagnostics: Vec<DiagnosticRecord>,
    /// New content the caller can persist.
    pub produced_artifacts: Vec<ProducedArtifact>,
    /// IDs assigned to stored outputs. Constructing an artifact leaves this list unchanged.
    pub produced_artifact_ids: Vec<String>,
}

/// An in-process analyzer that a caller can share across threads.
///
/// See the [crate example](crate) for a complete implementation.
pub trait AnalyzerPlugin: Send + Sync {
    /// Describe the plugin, the events it handles and the inputs it expects.
    fn descriptor(&self) -> PluginDescriptor;

    /// Handle one request. A direct call performs no automatic trigger or input checks.
    fn analyze(&self, request: &AnalysisRequest) -> AnalysisResult;
}
