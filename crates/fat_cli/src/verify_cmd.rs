use std::error::Error;
use std::path::Path;

use crate::report::Report;
use crate::style::Palette;

type DynResult<T> = Result<T, Box<dyn Error>>;

pub fn run(fixture: Option<&Path>, json: bool) -> DynResult<()> {
    let fixture_path = fixture.ok_or("verify currently requires --fixture")?;
    let adapter_note = fat_query::adapters::registry::default_registry()
        .plan(
            &fat_query::target_detection::DetectedTarget::new(
                fat_query::target_detection::TargetKind::RuntimeSession,
                fixture_path,
            ),
            &fat_query::adapters::traits::QueryRequest::new(
                fat_query::adapters::traits::QueryKind::RuntimeVerify,
            ),
        )
        .map(|plan| {
            format!(
                "adapter plan for {:?}: {}",
                plan.query_kind,
                plan.adapter_ids.join(" -> ")
            )
        })
        .unwrap_or_else(|err| format!("no dedicated runtime adapter plan: {err}"));
    let result = fat_query::adapters::runtime::confirm_fixture(fixture_path)
        .map_err(|e| format!("verify failed: {e}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }

    let mut view = Report::new("Verification");
    let palette = view.palette();
    view.kv("adapter", palette.muted(&adapter_note));
    view.kv("finding", palette.accent(&result.finding_id));
    view.kv("verdict", verdict_style(&palette, &result.verdict));
    view.kv("observed_sink", &result.observed_sink);
    if !result.evidence.is_empty() {
        view.section("Evidence");
        let rows = result
            .evidence
            .iter()
            .enumerate()
            .map(|(index, evidence)| {
                vec![
                    palette.muted((index + 1).to_string()),
                    palette.info(evidence),
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["Step", "Evidence"], &rows);
    }
    println!("{}", view.finish());
    Ok(())
}

/// Color a runtime verdict: confirmation is good news, rejection is bad news,
/// and anything inconclusive (for example `inconclusive`) stays a warning.
fn verdict_style(palette: &Palette, verdict: &str) -> String {
    match verdict.to_ascii_lowercase().as_str() {
        "confirmed" => palette.good(verdict),
        "rejected" | "failed" | "false" => palette.bad(verdict),
        _ => palette.warn(verdict),
    }
}
