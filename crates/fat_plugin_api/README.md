# FAT plugin API

`fat-toolkit-plugin-api` is the supported Rust library API for the
[Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit).
Import it as `fat_plugin_api`. Implement `AnalyzerPlugin` to describe the
events your analyzer handles and return results to a Rust caller.

Your application instantiates the plugin and calls it in process. The stock
`fat` CLI runs its built-in analyzers. Adding this dependency to a project
does not register a plugin with the CLI.

## Count the logs attached to a run

An `ArtifactRef` carries an ID, kind and scope. The example counts references
to run logs without opening any files. A completed run with no logs produces
a count of zero. A request for a different event produces no output.

In a Rust binary project, add the two packages below. The example uses
`ArtifactKind` from `fat_core` to construct and filter the input. Keep the
core version aligned with the plugin API because core types can change
between minor releases.

```toml
[dependencies]
fat-toolkit-plugin-api = "=2.1.0"
fat-toolkit-core = "=2.1.0"
```

Put this in `src/main.rs` and run `cargo run`.

```rust
use fat_core::artifacts::ArtifactKind;
use fat_plugin_api::{
    AnalysisRequest, AnalysisResult, AnalysisTrigger, AnalyzerClass, AnalyzerPlugin,
    ArtifactInputRef, ArtifactRef, ArtifactScope, PluginDescriptor, PluginTrustTier,
    ProducedArtifact,
};

struct LogCount;

impl AnalyzerPlugin for LogCount {
    fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor::new(
            "log-count",
            "Run log count",
            AnalyzerClass::Runtime,
            PluginTrustTier::Local,
        )
        .with_supported_triggers(vec![AnalysisTrigger::RunCompleted])
        .with_supported_artifacts(vec![ArtifactInputRef::optional(ArtifactKind::RuntimeLog)])
    }

    fn analyze(&self, request: &AnalysisRequest) -> AnalysisResult {
        let mut result = AnalysisResult::default();
        if request.trigger != AnalysisTrigger::RunCompleted {
            return result;
        }
        let count = request
            .artifacts
            .iter()
            .filter(|item| {
                item.scope == ArtifactScope::Run && item.kind == ArtifactKind::RuntimeLog
            })
            .count();
        result.produced_artifacts.push(ProducedArtifact::text(
            ArtifactScope::Run,
            ArtifactKind::Analysis,
            "log-count",
            "text/plain",
            count.to_string(),
            "Counted run-scoped log references",
        ));
        result
    }
}

fn main() {
    let other = AnalysisRequest::new(AnalysisTrigger::AnalysisRequested, "demo", "board");
    assert!(LogCount.analyze(&other).produced_artifacts.is_empty());

    let request = AnalysisRequest::new(AnalysisTrigger::RunCompleted, "demo", "board")
        .with_session_id("session-1")
        .with_run_id("run-1");
    let empty = LogCount.analyze(&request);
    assert_eq!(empty.produced_artifacts[0].text_content, "0");

    let request = request.with_artifacts(vec![
        ArtifactRef::new("serial", ArtifactKind::RuntimeLog, ArtifactScope::Run),
        ArtifactRef::new("setup", ArtifactKind::RuntimeLog, ArtifactScope::Target),
    ]);
    let result = LogCount.analyze(&request);
    assert_eq!(result.produced_artifacts[0].text_content, "1");
    println!("{}", result.produced_artifacts[0].text_content);
}
```

The program prints `1`. The target-scoped setup log belongs to the target
as a whole, so it does not contribute to the run count.

## Calling a plugin

- Read `descriptor()` to select a plugin by ID, trigger and required inputs.
  Calling `analyze()` directly bypasses selection. Check the trigger and
  handle missing inputs in your plugin or caller.
- Supply project and target IDs for every request. For a run, also supply
  the session and run IDs. Resolve artifact IDs in the caller if the plugin
  needs content.
- Read findings, diagnostics and new artifact content from `AnalysisResult`.
  A direct call returns the data in memory. The caller decides where to save
  it and assigns IDs to the saved artifacts.
