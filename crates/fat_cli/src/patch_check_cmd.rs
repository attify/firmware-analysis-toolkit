use std::error::Error;
use std::path::Path;

use crate::report::Report;
use crate::style::Palette;

type DynResult<T> = Result<T, Box<dyn Error>>;

pub fn run(
    fixture: Option<&Path>,
    repo: Option<&Path>,
    _find_variants: bool,
    mode: fat_query::adapters::traits::ExecutionMode,
    debug_bundle_dir: Option<&Path>,
    json: bool,
) -> DynResult<()> {
    let target = fixture
        .or(repo)
        .ok_or("patch check requires --fixture or --repo")?;
    let options = fat_query::adapters::invariant::PatchCheckOptions {
        mode,
        debug_bundle_dir: debug_bundle_dir.map(|path| path.to_path_buf()),
    };
    let result = fat_query::adapters::invariant::run_patch_check_with_options(target, &options)
        .map_err(|e| format!("patch check failed: {e}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }

    let mut view = Report::new("Patch check");
    let palette = view.palette();
    view.kv("mode", palette.accent(&result.mode));
    view.kv("required_call", palette.accent(&result.required_call));
    view.kv(
        "reference_sites",
        if result.reference_sites.is_empty() {
            palette.muted("<none>")
        } else {
            palette.good(result.reference_sites.len().to_string())
        },
    );
    view.kv(
        "variant_candidates",
        if result.variant_candidates.is_empty() {
            palette.muted("0")
        } else {
            palette.warn(result.variant_candidates.len().to_string())
        },
    );
    view.kv(
        "derived_facts",
        palette.accent(result.derived.facts.len().to_string()),
    );
    view.kv(
        "variant_leads",
        palette.warn(result.variant_leads.len().to_string()),
    );
    view.kv(
        "replay_candidates",
        palette.info(result.replay.candidates.len().to_string()),
    );
    if let Some(top) = result.replay.candidates.first() {
        view.kv(
            "replay_top1",
            format!(
                "{} ({})",
                top.symbol,
                top.matched_roles
                    .iter()
                    .map(|role| role.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    view.kv(
        "locality",
        format!(
            "{:?} vendored_scan={}",
            result.locality.locality, result.locality.allow_vendored_scan
        ),
    );

    if !result.reference_sites.is_empty() {
        view.section("Reference sites");
        for site in &result.reference_sites {
            view.text(format!("- {}", palette.info(site)));
        }
    }

    if result.variant_candidates.is_empty() {
        view.empty("No unguarded variant candidates outside the reference site.");
    } else {
        view.section("Variant candidates");
        for site in &result.variant_candidates {
            view.text(format!("- {}", palette.warn(site)));
        }
    }

    if !result.variant_leads.is_empty() {
        view.section("Variant leads");
        let rows = result
            .variant_leads
            .iter()
            .map(|lead| {
                vec![
                    palette.info(&lead.symbol),
                    palette.accent(lead.score.to_string()),
                    family_hits(&lead.family_pack_hits),
                    optional_path(lead.file.as_deref(), palette),
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["Symbol", "Score", "Family hits", "File"], &rows);
    }

    if !result.replay.candidates.is_empty() {
        view.section("Replay candidates");
        let rows = result
            .replay
            .candidates
            .iter()
            .map(|candidate| {
                vec![
                    palette.info(&candidate.symbol),
                    palette.accent(candidate.score.to_string()),
                    roles(&candidate.matched_roles),
                    roles(&candidate.missing_roles),
                    optional_path(candidate.file.as_deref(), palette),
                ]
            })
            .collect::<Vec<_>>();
        view.table(
            &["Symbol", "Score", "Matched roles", "Missing roles", "File"],
            &rows,
        );
    }

    println!("{}", view.finish());
    Ok(())
}

fn roles(roles: &[fat_query::result::ReplayRole]) -> String {
    if roles.is_empty() {
        return "<none>".into();
    }
    roles
        .iter()
        .map(|role| role.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn family_hits(hits: &[String]) -> String {
    if hits.is_empty() {
        return "<none>".into();
    }
    hits.join(", ")
}

fn optional_path(path: Option<&Path>, palette: Palette) -> String {
    match path {
        Some(path) => path.display().to_string(),
        None => palette.muted("<none>"),
    }
}
