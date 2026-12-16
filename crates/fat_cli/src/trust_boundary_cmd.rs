use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::Path;

use crate::report::Report;
use crate::schema_versions;
use fat_taint::recon::trust_boundary::{
    analyze_rootfs, check_rabin2, BinaryRole, DependencyChain, Evidence, TrustBoundaryReport,
};
use serde::Serialize;

type DynResult<T> = Result<T, Box<dyn Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderMode {
    TrustBoundary,
    TrustMap,
}

#[derive(Debug, Serialize, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrustTierCounts {
    pub(crate) executed_entrypoint: usize,
    pub(crate) linked_dependency: usize,
    pub(crate) crypto_or_verify_symbol: usize,
    pub(crate) string_hint: usize,
    pub(crate) artifact_only: usize,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct TrustCandidateSummary {
    pub(crate) candidate_classification: String,
    pub(crate) score: f64,
    pub(crate) path_confidence: String,
    pub(crate) tier_counts: TrustTierCounts,
    pub(crate) negative_evidence: Vec<String>,
    pub(crate) why: Vec<String>,
}

pub fn run(rootfs: &Path, json: bool, mode: RenderMode) -> DynResult<()> {
    if !rootfs.is_dir() {
        return Err(format!("rootfs path is not a directory: {}", rootfs.display()).into());
    }

    check_rabin2().map_err(|e| -> Box<dyn Error> { e.into() })?;

    eprintln!("Scanning rootfs: {}", rootfs.display());

    let report = analyze_rootfs(rootfs).map_err(|e| -> Box<dyn Error> { e.into() })?;

    if json {
        match mode {
            RenderMode::TrustBoundary => println!("{}", serde_json::to_string_pretty(&report)?),
            RenderMode::TrustMap => {
                let trust_map = build_trust_map_json_report(&report);
                println!("{}", serde_json::to_string_pretty(&trust_map)?);
            }
        }
    } else {
        match mode {
            RenderMode::TrustBoundary => render_report(&report),
            RenderMode::TrustMap => render_trust_map_report(&report),
        }
    }

    Ok(())
}

fn render_report(report: &TrustBoundaryReport) {
    let mut view = Report::new(&format!("Trust boundary analysis · {}", report.rootfs_path));
    let palette = view.palette();

    view.kv("Rootfs", &report.rootfs_path);
    view.kv("Binaries scanned", report.binaries_scanned.to_string());

    render_role_category(
        &mut view,
        palette,
        "Firmware update path",
        &report.update_binaries,
        "No firmware update binaries identified.",
    );
    render_role_category(
        &mut view,
        palette,
        "Authentication",
        &report.auth_binaries,
        "No authentication binaries identified.",
    );
    render_role_category(
        &mut view,
        palette,
        "Crypto usage",
        &report.crypto_binaries,
        "No crypto-using binaries identified.",
    );

    if !report.dependency_chains.is_empty() {
        view.section("Dependency chains");
        let rows = dependency_chain_rows(&report.dependency_chains, palette);
        view.table(&["Binary", "Library", "Symbols"], &rows);
    }

    println!("{}", view.finish());
}

fn render_role_category(
    view: &mut Report,
    palette: crate::style::Palette,
    title: &str,
    roles: &[BinaryRole],
    empty_message: &str,
) {
    view.section(title);
    if roles.is_empty() {
        view.empty(empty_message);
        return;
    }
    let rows = roles
        .iter()
        .map(|role| {
            let links = if role.linked_libraries.is_empty() {
                "-".to_string()
            } else {
                role.linked_libraries.join(", ")
            };
            vec![
                role.path.clone(),
                links,
                render_role_evidence(role, palette),
            ]
        })
        .collect::<Vec<_>>();
    view.table(&["Binary", "Links", "Evidence"], &rows);
}

fn render_role_evidence(role: &BinaryRole, palette: crate::style::Palette) -> String {
    let mut lines = Vec::new();
    let mut symbol_count = 0usize;
    let total_symbols = role
        .evidence
        .iter()
        .filter(|evidence| evidence.kind == "import" || evidence.kind == "export")
        .count();
    for evidence in &role.evidence {
        let is_symbol = evidence.kind == "import" || evidence.kind == "export";
        if is_symbol {
            symbol_count += 1;
            if symbol_count > MAX_SYMBOL_EVIDENCE {
                continue;
            }
        }
        let tag = match evidence.strength.as_str() {
            "strong" => palette.bad("STRONG"),
            "medium" => palette.warn("MEDIUM"),
            "weak" => palette.muted("WEAK"),
            other => other.to_string(),
        };
        lines.push(format!("[{tag}] {}", evidence.detail));
    }
    if total_symbols > MAX_SYMBOL_EVIDENCE {
        lines.push(format!(
            "... and {} more symbols",
            total_symbols - MAX_SYMBOL_EVIDENCE
        ));
    }
    if lines.is_empty() {
        "-".to_string()
    } else {
        lines.join("\n")
    }
}

fn dependency_chain_rows(
    chains: &[DependencyChain],
    palette: crate::style::Palette,
) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for chain in chains {
        if chain.imports_from.is_empty() {
            let links = if chain.links.is_empty() {
                "-".to_string()
            } else {
                chain.links.join(", ")
            };
            rows.push(vec![chain.binary.clone(), links, "-".to_string()]);
            continue;
        }
        for import in &chain.imports_from {
            let symbols = import
                .symbols
                .iter()
                .map(|symbol| {
                    if symbol.len() > 30 {
                        &symbol[..30]
                    } else {
                        symbol.as_str()
                    }
                })
                .take(5)
                .collect::<Vec<_>>();
            let suffix = if import.symbols.len() > 5 {
                format!(", ... +{} more", import.symbols.len() - 5)
            } else {
                String::new()
            };
            let symbols = if symbols.is_empty() {
                "-".to_string()
            } else {
                format!("{}{}", symbols.join(", "), suffix)
            };
            rows.push(vec![
                chain.binary.clone(),
                palette.info(&import.library),
                symbols,
            ]);
        }
    }
    rows
}

#[derive(Clone)]
struct TrustBearingBinary {
    path: String,
    labels: Vec<String>,
    evidence: Vec<Evidence>,
    linked_libraries: Vec<String>,
    score: f64,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct TrustMapJsonReport {
    pub(crate) schema_version: &'static str,
    pub(crate) rootfs_path: String,
    pub(crate) binaries_scanned: usize,
    pub(crate) classification: String,
    pub(crate) confidence: String,
    pub(crate) reason: String,
    pub(crate) evidence: Vec<String>,
    pub(crate) governing_update_path: Option<TrustMapCandidateJson>,
    pub(crate) candidates: Vec<TrustMapCandidateJson>,
    pub(crate) dependency_chains: Vec<DependencyChain>,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct TrustMapCandidateJson {
    pub(crate) path: String,
    pub(crate) candidate_role: String,
    pub(crate) candidate_classification: String,
    pub(crate) score: f64,
    pub(crate) update_path_score: f64,
    pub(crate) path_confidence: String,
    pub(crate) tier_counts: TrustTierCounts,
    pub(crate) negative_evidence: Vec<String>,
    pub(crate) why: Vec<String>,
    pub(crate) on_governing_path: bool,
    pub(crate) linked_libraries: Vec<String>,
    pub(crate) evidence: Vec<Evidence>,
}

pub(crate) fn stable_score_bucket(candidate_classification: &str) -> u8 {
    match candidate_classification {
        "governing-updater" => 0,
        "supporting-boundary" | "supporting-crypto-lib" => 1,
        "helper-only" => 2,
        _ => 3,
    }
}

fn render_trust_map_report(report: &TrustBoundaryReport) {
    let trust_map = build_trust_map_json_report(report);
    let mut view = Report::new(&format!("Trust map · {}", trust_map.rootfs_path));
    let palette = view.palette();

    view.kv("Rootfs", &trust_map.rootfs_path);
    view.kv("Binaries scanned", trust_map.binaries_scanned.to_string());

    view.section("Governing update path");
    if let Some(primary) = &trust_map.governing_update_path {
        view.kv("Path", palette.info(&primary.path));
        view.kv(
            "Candidate classification",
            &primary.candidate_classification,
        );
        view.kv("Score", format!("{:.2}", primary.score));
        view.kv("Path confidence", &primary.path_confidence);
        view.text(palette.key("why:"));
        for line in primary.why.iter().take(3) {
            view.text(format!("- {line}"));
        }
    } else {
        view.empty("No governing update path identified.");
    }

    view.section("Trust-bearing binaries");
    if trust_map.candidates.is_empty() {
        view.empty("No trust-bearing binaries identified.");
    } else {
        let rows = trust_map
            .candidates
            .iter()
            .map(|binary| {
                vec![
                    binary.path.clone(),
                    binary.candidate_role.clone(),
                    binary.candidate_classification.clone(),
                    format!("{:.2}", binary.score),
                    binary.path_confidence.clone(),
                ]
            })
            .collect::<Vec<_>>();
        view.table(
            &[
                "Binary",
                "Role",
                "Classification",
                "Score",
                "Path confidence",
            ],
            &rows,
        );

        let has_details = trust_map.candidates.iter().any(|binary| {
            !binary.why.is_empty()
                || !binary.negative_evidence.is_empty()
                || !binary.linked_libraries.is_empty()
        });
        if has_details {
            let rows = trust_map
                .candidates
                .iter()
                .map(|binary| {
                    vec![
                        binary.path.clone(),
                        render_note_list(&binary.why, 3),
                        render_note_list(&binary.negative_evidence, 3),
                        if binary.linked_libraries.is_empty() {
                            "-".to_string()
                        } else {
                            binary.linked_libraries.join(", ")
                        },
                    ]
                })
                .collect::<Vec<_>>();
            view.table(&["Binary", "Why", "Negative evidence", "Links"], &rows);
        }
    }

    if !trust_map.dependency_chains.is_empty() {
        view.section("Dependency chains");
        let rows = dependency_chain_rows(&trust_map.dependency_chains, palette);
        view.table(&["Binary", "Library", "Symbols"], &rows);
    }

    println!("{}", view.finish());
}

fn render_note_list(notes: &[String], limit: usize) -> String {
    if notes.is_empty() {
        return "-".to_string();
    }
    notes
        .iter()
        .take(limit)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
}

fn merge_roles(report: &TrustBoundaryReport) -> Vec<TrustBearingBinary> {
    let mut merged: BTreeMap<String, TrustBearingBinary> = BTreeMap::new();
    for role in report
        .update_binaries
        .iter()
        .chain(report.auth_binaries.iter())
        .chain(report.crypto_binaries.iter())
    {
        let entry = merged
            .entry(role.path.clone())
            .or_insert_with(|| TrustBearingBinary {
                path: role.path.clone(),
                labels: Vec::new(),
                evidence: Vec::new(),
                linked_libraries: role.linked_libraries.clone(),
                score: 0.0,
            });
        let label = role_label(role);
        if !entry.labels.contains(&label) {
            entry.labels.push(label);
        }
        entry.linked_libraries = role.linked_libraries.clone();
        for ev in role.evidence.iter().take(4) {
            if !entry
                .evidence
                .iter()
                .any(|existing| existing.detail == ev.detail)
            {
                entry.evidence.push(ev.clone());
            }
        }
        entry.score = entry.score.max(score_role(role));
    }
    merged.into_values().collect()
}

/// Symbol substrings that identify firmware-update-specific behavior, as
/// opposed to generic TLS/SSH primitives (`EVP_*`, `RSA_public_decrypt`) that
/// also match update patterns.
const UPDATE_SPECIFIC_SYMBOL_HINTS: &[&str] = &[
    "rsaverify",
    "fwup",
    "firmware_update",
    "flash_write",
    "mtd_write",
    "sysupgrade",
    "verifyimage",
    "verifyfirmwareimage",
    "verifybiosimage",
    "verifysignature",
];

/// Ranking key used to select the single governing updater among all
/// firmware-update candidates, independent of filesystem walk order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct UpdateCandidateRank {
    has_update_specific_symbol: bool,
    is_executable: bool,
    has_executed_entrypoint: bool,
    update_specific_symbols: usize,
    crypto_or_verify_symbols: usize,
}

fn is_shared_library_path(path: &str) -> bool {
    let basename = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path);
    basename.ends_with(".so") || basename.contains(".so.")
}

fn is_update_specific_symbol(symbol: &str) -> bool {
    let symbol = symbol.to_ascii_lowercase();
    UPDATE_SPECIFIC_SYMBOL_HINTS
        .iter()
        .any(|hint| symbol.contains(hint))
}

fn update_specific_symbol_count(role: &BinaryRole) -> usize {
    let mut symbols = BTreeSet::new();
    for evidence in &role.evidence {
        if evidence.tier != "crypto-or-verify-symbol"
            || (evidence.kind != "import" && evidence.kind != "export")
        {
            continue;
        }
        let symbol = evidence
            .detail
            .rsplit_once(": ")
            .map(|(_, symbol)| symbol.trim())
            .unwrap_or(evidence.detail.trim());
        if is_update_specific_symbol(symbol) {
            symbols.insert(symbol);
        }
    }
    symbols.len()
}

fn rank_update_candidate(role: &BinaryRole) -> UpdateCandidateRank {
    let tier_counts = count_tiers(role);
    let update_specific_symbols = update_specific_symbol_count(role);
    UpdateCandidateRank {
        has_update_specific_symbol: update_specific_symbols > 0,
        is_executable: !is_shared_library_path(&role.path),
        has_executed_entrypoint: tier_counts.executed_entrypoint > 0,
        update_specific_symbols,
        crypto_or_verify_symbols: tier_counts.crypto_or_verify_symbol,
    }
}

fn compare_update_candidates(left: &BinaryRole, right: &BinaryRole) -> Ordering {
    rank_update_candidate(left)
        .cmp(&rank_update_candidate(right))
        .then_with(|| raw_score_role(left).total_cmp(&raw_score_role(right)))
        .then_with(|| right.path.cmp(&left.path))
}

fn governing_update_candidate(update_binaries: &[BinaryRole]) -> Option<&BinaryRole> {
    update_binaries
        .iter()
        .max_by(|left, right| compare_update_candidates(left, right))
}

pub(crate) fn build_trust_map_json_report(report: &TrustBoundaryReport) -> TrustMapJsonReport {
    let governing = governing_update_candidate(&report.update_binaries);
    let governing_path = governing.map(|role| role.path.clone());
    let governing_libs = governing
        .map(|role| role.linked_libraries.clone())
        .unwrap_or_default();
    let merged = merge_roles(report);

    let mut candidates = merged
        .into_iter()
        .map(|binary| {
            let source_role = report
                .update_binaries
                .iter()
                .chain(report.auth_binaries.iter())
                .chain(report.crypto_binaries.iter())
                .find(|role| role.path == binary.path);
            let candidate_role = binary
                .labels
                .first()
                .cloned()
                .unwrap_or_else(|| "unknown".into());
            let on_governing_path = governing_path
                .as_ref()
                .is_some_and(|path| *path == binary.path);
            let linked_from_governing_path = source_role
                .map(|_| {
                    linked_from_governing_path(
                        &binary.path,
                        governing_path.as_deref(),
                        &governing_libs,
                        &report.dependency_chains,
                    )
                })
                .unwrap_or(false);
            let summary = source_role
                .map(|role| {
                    summarize_candidate(role, on_governing_path, linked_from_governing_path)
                })
                .unwrap_or_else(|| TrustCandidateSummary {
                    candidate_classification: "out-of-path".into(),
                    score: 0.0,
                    path_confidence: "low".into(),
                    tier_counts: TrustTierCounts::default(),
                    negative_evidence: vec!["artifact present without trust evidence".into()],
                    why: Vec::new(),
                });
            let why = binary
                .evidence
                .iter()
                .take(3)
                .map(|evidence| evidence.detail.clone())
                .collect();
            TrustMapCandidateJson {
                path: binary.path.clone(),
                candidate_role,
                candidate_classification: summary.candidate_classification,
                score: summary.score,
                update_path_score: summary.score,
                path_confidence: summary.path_confidence,
                tier_counts: summary.tier_counts,
                negative_evidence: summary.negative_evidence,
                why: if summary.why.is_empty() {
                    why
                } else {
                    summary.why
                },
                on_governing_path,
                linked_libraries: binary.linked_libraries.clone(),
                evidence: binary.evidence.clone(),
            }
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        stable_score_bucket(&left.candidate_classification)
            .cmp(&stable_score_bucket(&right.candidate_classification))
            .then_with(|| right.score.total_cmp(&left.score))
            .then_with(|| left.path.cmp(&right.path))
    });

    let governing_update_path = governing.map(|role| {
        let summary = summarize_candidate(role, true, false);
        TrustMapCandidateJson {
            path: role.path.clone(),
            candidate_role: role_label(role),
            candidate_classification: summary.candidate_classification,
            score: summary.score,
            update_path_score: summary.score,
            path_confidence: summary.path_confidence,
            tier_counts: summary.tier_counts,
            negative_evidence: summary.negative_evidence,
            why: summary.why,
            on_governing_path: true,
            linked_libraries: role.linked_libraries.clone(),
            evidence: role.evidence.clone(),
        }
    });
    let (classification, confidence, reason, evidence) =
        summarize_trust_map_contract(&governing_update_path, &candidates);

    TrustMapJsonReport {
        schema_version: schema_versions::TRUST_PATH_ANALYSIS_V1,
        rootfs_path: report.rootfs_path.clone(),
        binaries_scanned: report.binaries_scanned,
        classification,
        confidence,
        reason,
        evidence,
        governing_update_path,
        candidates,
        dependency_chains: report.dependency_chains.clone(),
    }
}

pub(crate) fn summarize_candidate(
    role: &BinaryRole,
    on_governing_path: bool,
    linked_from_governing_path: bool,
) -> TrustCandidateSummary {
    let tier_counts = count_tiers(role);
    let candidate_classification = candidate_classification(
        role,
        on_governing_path,
        linked_from_governing_path,
        &tier_counts,
    );
    let score = trust_score(
        role,
        on_governing_path,
        linked_from_governing_path,
        &tier_counts,
        &candidate_classification,
    );
    let path_confidence = path_confidence_for(&candidate_classification, &tier_counts);
    let negative_evidence = build_negative_evidence(
        role,
        on_governing_path,
        linked_from_governing_path,
        &candidate_classification,
        &tier_counts,
    );
    let why = role
        .evidence
        .iter()
        .take(3)
        .map(|evidence| evidence.detail.clone())
        .collect();

    TrustCandidateSummary {
        candidate_classification,
        score,
        path_confidence,
        tier_counts,
        negative_evidence,
        why,
    }
}

fn summarize_trust_map_contract(
    governing_update_path: &Option<TrustMapCandidateJson>,
    candidates: &[TrustMapCandidateJson],
) -> (String, String, String, Vec<String>) {
    if let Some(governing) = governing_update_path {
        let evidence = governing.why.clone();
        return (
            governing.candidate_classification.clone(),
            governing.path_confidence.clone(),
            governing
                .why
                .first()
                .cloned()
                .unwrap_or_else(|| "governing updater path identified".into()),
            evidence,
        );
    }

    if let Some(candidate) = candidates.first() {
        let evidence = candidate.why.clone();
        return (
            candidate.candidate_classification.clone(),
            candidate.path_confidence.clone(),
            candidate
                .why
                .first()
                .cloned()
                .unwrap_or_else(|| "highest-ranking trust candidate identified".into()),
            evidence,
        );
    }

    (
        "out-of-path".into(),
        "low".into(),
        "no governing updater path was identified".into(),
        Vec::new(),
    )
}

pub(crate) fn count_tiers(role: &BinaryRole) -> TrustTierCounts {
    let mut counts = TrustTierCounts::default();
    for evidence in &role.evidence {
        match evidence.tier.as_str() {
            "executed-entrypoint" => counts.executed_entrypoint += 1,
            "linked-dependency" => counts.linked_dependency += 1,
            "crypto-or-verify-symbol" => counts.crypto_or_verify_symbol += 1,
            "string-hint" => counts.string_hint += 1,
            "artifact-only" => counts.artifact_only += 1,
            _ => {}
        }
    }
    if role.evidence.is_empty() {
        counts.artifact_only = 1;
    }
    counts
}

pub(crate) fn candidate_classification(
    role: &BinaryRole,
    on_governing_path: bool,
    linked_from_governing_path: bool,
    tier_counts: &TrustTierCounts,
) -> String {
    let strong_evidence = tier_counts.executed_entrypoint > 0
        || tier_counts.linked_dependency > 0
        || tier_counts.crypto_or_verify_symbol > 0;
    if on_governing_path {
        "governing-updater".into()
    } else if role.role == "crypto" {
        if linked_from_governing_path && strong_evidence {
            "supporting-crypto-lib".into()
        } else if strong_evidence {
            "helper-only".into()
        } else {
            "out-of-path".into()
        }
    } else if strong_evidence {
        "supporting-boundary".into()
    } else {
        "out-of-path".into()
    }
}

/// Linked-dependency evidence is capped before scoring so long vendor
/// `DT_NEEDED` lists do not drown out execution and symbol evidence.
const MAX_SCORED_LINKED_DEPENDENCIES: usize = 3;

fn trust_score(
    role: &BinaryRole,
    on_governing_path: bool,
    linked_from_governing_path: bool,
    tier_counts: &TrustTierCounts,
    candidate_classification: &str,
) -> f64 {
    raw_trust_score(
        role,
        on_governing_path,
        linked_from_governing_path,
        tier_counts,
        candidate_classification,
    )
    .clamp(0.0, 0.99)
}

fn raw_trust_score(
    role: &BinaryRole,
    on_governing_path: bool,
    linked_from_governing_path: bool,
    tier_counts: &TrustTierCounts,
    candidate_classification: &str,
) -> f64 {
    let mut score = match role.role.as_str() {
        "firmware-update" => 0.55,
        "authentication" => 0.40,
        "crypto" => 0.35,
        _ => 0.20,
    };

    score += tier_counts.executed_entrypoint as f64 * 0.20;
    score += tier_counts
        .linked_dependency
        .min(MAX_SCORED_LINKED_DEPENDENCIES) as f64
        * 0.12;
    score += tier_counts.crypto_or_verify_symbol as f64 * 0.10;
    score += tier_counts.string_hint as f64 * 0.03;

    if on_governing_path {
        score += 0.18;
    }
    if linked_from_governing_path {
        score += 0.10;
    }
    if candidate_classification == "helper-only" {
        score -= 0.05;
    } else if candidate_classification == "out-of-path" {
        score -= 0.08;
    }

    score
}

fn path_confidence_for(candidate_classification: &str, tier_counts: &TrustTierCounts) -> String {
    match candidate_classification {
        "governing-updater" => {
            if tier_counts.executed_entrypoint > 0 && tier_counts.crypto_or_verify_symbol > 0 {
                "high".into()
            } else {
                "medium".into()
            }
        }
        "supporting-crypto-lib" => "medium".into(),
        "supporting-boundary" => {
            if tier_counts.linked_dependency > 0 || tier_counts.crypto_or_verify_symbol > 0 {
                "medium".into()
            } else {
                "low".into()
            }
        }
        _ => "low".into(),
    }
}

fn build_negative_evidence(
    role: &BinaryRole,
    on_governing_path: bool,
    linked_from_governing_path: bool,
    candidate_classification: &str,
    tier_counts: &TrustTierCounts,
) -> Vec<String> {
    let mut negative_evidence = Vec::new();
    if !on_governing_path {
        negative_evidence.push("not on the governing updater path".into());
    }
    if role.role == "crypto" && candidate_classification == "helper-only" {
        negative_evidence.push("helper-only crypto library".into());
    } else if candidate_classification == "supporting-boundary" {
        negative_evidence.push("supporting boundary rather than the governing updater".into());
    } else if candidate_classification == "out-of-path" {
        negative_evidence.push("artifact present without governing-path evidence".into());
    }
    if tier_counts.executed_entrypoint == 0 {
        negative_evidence.push("no executed-entrypoint evidence".into());
    }
    if !on_governing_path
        && !linked_from_governing_path
        && (tier_counts.linked_dependency > 0 || tier_counts.crypto_or_verify_symbol > 0)
    {
        negative_evidence.push("supporting evidence present, but no governing-path linkage".into());
    }
    if tier_counts.artifact_only > 0 && tier_counts.executed_entrypoint == 0 {
        negative_evidence.push("artifact-only evidence is the weakest signal".into());
    }
    if role.role == "crypto" && candidate_classification != "governing-updater" {
        negative_evidence.push("crypto helper does not govern the update path by itself".into());
    }
    negative_evidence
}

pub(crate) fn linked_from_governing_path(
    binary_path: &str,
    governing_path: Option<&str>,
    governing_libs: &[String],
    dependency_chains: &[DependencyChain],
) -> bool {
    let Some(governing_path) = governing_path else {
        return false;
    };
    let basename = Path::new(binary_path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    governing_libs
        .iter()
        .any(|lib| soname_matches(lib, basename))
        || dependency_chains.iter().any(|chain| {
            chain.binary == governing_path
                && chain
                    .imports_from
                    .iter()
                    .any(|imp| soname_matches(&imp.library, basename))
        })
}

/// Match a `DT_NEEDED` SONAME against a library basename while respecting
/// dot-separated version suffixes (for example, `libflash.so.13` matches
/// `libflash.so.13.37.0`, but `libflash.so` does not match `libflash_extra.so`).
fn soname_matches(lib: &str, basename: &str) -> bool {
    if lib.is_empty() || basename.is_empty() {
        return lib == basename;
    }
    lib == basename
        || basename
            .strip_prefix(lib)
            .is_some_and(|rest| rest.starts_with('.'))
        || lib
            .strip_prefix(basename)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn role_label(role: &BinaryRole) -> String {
    match role.role.as_str() {
        "firmware-update" => "firmware updater".into(),
        "authentication" => "authentication boundary".into(),
        "crypto" => {
            if role.path.to_ascii_lowercase().contains("decrypt") {
                "crypto helper".into()
            } else {
                "crypto boundary".into()
            }
        }
        _ => role.role.clone(),
    }
}

fn raw_score_role(role: &BinaryRole) -> f64 {
    let tier_counts = count_tiers(role);
    let candidate_classification = candidate_classification(role, false, false, &tier_counts);
    raw_trust_score(role, false, false, &tier_counts, &candidate_classification)
}

fn score_role(role: &BinaryRole) -> f64 {
    raw_score_role(role).clamp(0.0, 0.99)
}

/// Maximum number of symbol evidence lines to print per binary in text mode.
/// JSON output is not capped.
const MAX_SYMBOL_EVIDENCE: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(tier: &str, kind: &str, detail: &str) -> Evidence {
        Evidence {
            tier: tier.into(),
            kind: kind.into(),
            strength: "strong".into(),
            detail: detail.into(),
        }
    }

    #[test]
    fn authentication_boundary_is_not_labeled_helper_only() {
        let role = BinaryRole {
            path: "/usr/bin/check_auth".into(),
            role: "authentication".into(),
            evidence: vec![
                evidence(
                    "linked-dependency",
                    "import",
                    "imports verify_token from auth helper",
                ),
                evidence(
                    "crypto-or-verify-symbol",
                    "import",
                    "imports SHA256 for session validation",
                ),
            ],
            linked_libraries: vec!["libauth.so".into()],
        };
        let tier_counts = count_tiers(&role);

        let classification = candidate_classification(&role, false, false, &tier_counts);

        assert_ne!(classification, "helper-only");
        assert_eq!(classification, "supporting-boundary");
    }

    #[test]
    fn crypto_role_still_uses_helper_only_for_non_governing_support() {
        let role = BinaryRole {
            path: "/usr/lib/libdecrypter.so".into(),
            role: "crypto".into(),
            evidence: vec![evidence(
                "crypto-or-verify-symbol",
                "import",
                "imports RSA_private_decrypt",
            )],
            linked_libraries: vec!["libcrypto.so".into()],
        };
        let tier_counts = count_tiers(&role);

        let classification = candidate_classification(&role, false, false, &tier_counts);

        assert_eq!(classification, "helper-only");
    }

    #[test]
    fn governing_updater_does_not_emit_no_governing_path_linkage_caveat() {
        let flasher = firmware_update_role(
            "/usr/local/bin/flasher",
            vec![
                update_symbol("VerifyImageSign"),
                init_ref("/etc/init.d/flasher"),
            ],
        );

        let summary = summarize_candidate(&flasher, true, false);

        assert_eq!(summary.candidate_classification, "governing-updater");
        assert!(!summary
            .negative_evidence
            .iter()
            .any(|note| note.contains("no governing-path linkage")));

        let supporting = firmware_update_role(
            "/usr/local/lib/libflash.so.13",
            vec![update_symbol("VerifyImageSign")],
        );
        let supporting_summary = summarize_candidate(&supporting, false, false);
        assert!(supporting_summary
            .negative_evidence
            .iter()
            .any(|note| note == "supporting evidence present, but no governing-path linkage"));
    }

    fn update_symbol(symbol: &str) -> Evidence {
        evidence(
            "crypto-or-verify-symbol",
            "import",
            &format!("Imports firmware-verification symbol: {symbol}"),
        )
    }

    fn init_ref(script: &str) -> Evidence {
        evidence(
            "executed-entrypoint",
            "init-script",
            &format!("Referenced in {script}"),
        )
    }

    fn linked_dependencies(count: usize) -> Vec<Evidence> {
        (0..count)
            .map(|index| {
                evidence(
                    "linked-dependency",
                    "library-link",
                    &format!("Links libvendor{index}.so.1"),
                )
            })
            .collect()
    }

    fn firmware_update_role(path: &str, evidence: Vec<Evidence>) -> BinaryRole {
        BinaryRole {
            path: path.into(),
            role: "firmware-update".into(),
            evidence,
            linked_libraries: Vec::new(),
        }
    }

    fn trust_map_for(update_binaries: Vec<BinaryRole>) -> TrustMapJsonReport {
        let report = TrustBoundaryReport {
            rootfs_path: "/tmp/rootfs".into(),
            binaries_scanned: update_binaries.len(),
            update_binaries,
            auth_binaries: Vec::new(),
            crypto_binaries: Vec::new(),
            dependency_chains: Vec::new(),
        };
        build_trust_map_json_report(&report)
    }

    fn governing_path(update_binaries: Vec<BinaryRole>) -> Option<String> {
        trust_map_for(update_binaries)
            .governing_update_path
            .map(|candidate| candidate.path)
    }

    #[test]
    fn governing_selection_is_walk_order_invariant() {
        let saturated = |path: &str| {
            let mut evidence = vec![update_symbol("VerifyImageSign")];
            evidence.extend(linked_dependencies(47));
            firmware_update_role(path, evidence)
        };
        let roles = vec![
            saturated("/usr/lib/libalpha.so.1.0"),
            saturated("/usr/lib/libbeta.so.2.0"),
            saturated("/usr/lib/libgamma.so.3.0"),
        ];
        let reversed = roles.iter().rev().cloned().collect::<Vec<_>>();

        let forward = trust_map_for(roles);
        let backward = trust_map_for(reversed);

        let forward_path = forward
            .governing_update_path
            .as_ref()
            .map(|candidate| candidate.path.as_str());
        let backward_path = backward
            .governing_update_path
            .as_ref()
            .map(|candidate| candidate.path.as_str());
        assert_eq!(forward_path, Some("/usr/lib/libalpha.so.1.0"));
        assert_eq!(backward_path, forward_path);
        assert_eq!(forward.classification, "governing-updater");
    }

    #[test]
    fn update_specific_updater_beats_generic_ssh_daemons() {
        let flasher = firmware_update_role(
            "/usr/local/bin/flasher",
            vec![
                update_symbol("RSA_public_decrypt"),
                update_symbol("VerifyImageSign"),
                update_symbol("VerifySignatureWithDigest"),
                init_ref("/etc/init.d/flasher"),
            ],
        );
        let sshd = firmware_update_role(
            "/sbin/sshd",
            vec![
                update_symbol("RSA_public_decrypt"),
                init_ref("/etc/init.d/init-sp.sh"),
                init_ref("/etc/init.d/ssh"),
                init_ref("/etc/init.d/ssh-main"),
            ],
        );
        let stunnel4 = firmware_update_role(
            "/bin/stunnel4",
            vec![
                update_symbol("EVP_DecryptInit_ex"),
                init_ref("/etc/init.d/forcekill"),
                init_ref("/etc/init.d/init-sp.sh"),
                init_ref("/etc/init.d/stunnel4"),
            ],
        );
        let ntpd = firmware_update_role(
            "/sbin/ntpd",
            vec![
                update_symbol("EVP_VerifyFinal"),
                init_ref("/etc/init.d/forcekill"),
                init_ref("/etc/init.d/ntp"),
                init_ref("/etc/init.d/setntpdate"),
            ],
        );
        let openssl = firmware_update_role(
            "/bin/openssl",
            vec![
                update_symbol("EVP_DecryptInit_ex"),
                init_ref("/etc/init.d/gen_openssl_trigger.sh"),
            ],
        );

        assert_eq!(
            governing_path(vec![
                sshd.clone(),
                stunnel4.clone(),
                ntpd.clone(),
                openssl.clone(),
                flasher.clone(),
            ]),
            Some("/usr/local/bin/flasher".into())
        );
        assert_eq!(
            governing_path(vec![flasher, openssl, ntpd, stunnel4, sshd]),
            Some("/usr/local/bin/flasher".into())
        );
    }

    #[test]
    fn executable_updater_beats_shared_library_plugin() {
        let flasher = firmware_update_role(
            "/usr/local/bin/flasher",
            vec![
                update_symbol("VerifyImageSign"),
                init_ref("/etc/init.d/flasher"),
            ],
        );
        let libcompcpld = firmware_update_role("/usr/local/lib/libcompcpld.so.13.15.0", {
            let mut evidence = vec![
                update_symbol("VerifyImageSign"),
                update_symbol("start_cpld_firmware_update"),
            ];
            evidence.extend(linked_dependencies(47));
            evidence
        });

        assert_eq!(
            governing_path(vec![libcompcpld.clone(), flasher.clone()]),
            Some("/usr/local/bin/flasher".into())
        );
        assert_eq!(
            governing_path(vec![flasher, libcompcpld]),
            Some("/usr/local/bin/flasher".into())
        );

        let only_library = firmware_update_role(
            "/usr/local/lib/libflash.so.13.37.0",
            vec![update_symbol("VerifyFirmwareImage")],
        );
        assert_eq!(
            governing_path(vec![only_library]),
            Some("/usr/local/lib/libflash.so.13.37.0".into())
        );
    }

    #[test]
    fn executed_entrypoint_breaks_ties_between_update_executables() {
        let launched = firmware_update_role(
            "/usr/local/bin/flasher",
            vec![
                update_symbol("VerifyImageSign"),
                init_ref("/etc/init.d/flasher"),
            ],
        );
        let unlaunched = firmware_update_role(
            "/usr/local/bin/spx_restservice",
            vec![
                update_symbol("VerifyImageSign"),
                update_symbol("VerifyFirmwareImage"),
                update_symbol("VerifySignatureWithDigest"),
            ],
        );

        assert_eq!(
            governing_path(vec![unlaunched.clone(), launched.clone()]),
            Some("/usr/local/bin/flasher".into())
        );
        assert_eq!(
            governing_path(vec![launched, unlaunched]),
            Some("/usr/local/bin/flasher".into())
        );
    }

    #[test]
    fn linked_dependency_score_contribution_is_capped() {
        let many = firmware_update_role("/usr/lib/libmany.so", linked_dependencies(47));
        let capped = firmware_update_role("/usr/lib/libtriple.so", linked_dependencies(3));

        assert!(score_role(&many) < 0.99);
        assert!((score_role(&many) - score_role(&capped)).abs() < f64::EPSILON);
    }

    #[test]
    fn linked_from_governing_path_matches_versioned_soname() {
        use fat_taint::recon::trust_boundary::ImportFrom;

        let versioned = "/usr/local/lib/libflash.so.13.37.0";
        let governing = Some("/usr/local/bin/flasher");
        let governing_libs = vec!["libflash.so.13".to_string()];
        let chains = vec![DependencyChain {
            binary: "/usr/local/bin/flasher".into(),
            links: vec!["libflash.so.13".into()],
            imports_from: vec![ImportFrom {
                library: "libflash.so.13".into(),
                symbols: vec!["VerifyImageSign".into()],
            }],
        }];

        assert!(linked_from_governing_path(
            versioned,
            governing,
            &governing_libs,
            &[]
        ));
        assert!(linked_from_governing_path(
            versioned,
            governing,
            &[],
            &chains
        ));
        assert!(linked_from_governing_path(
            "/usr/local/lib/libflash.so",
            governing,
            &governing_libs,
            &[]
        ));
        assert!(linked_from_governing_path(
            "/usr/lib/libsecurity.so",
            governing,
            &["libsecurity.so".to_string()],
            &[]
        ));
    }

    #[test]
    fn linked_from_governing_path_rejects_prefix_collisions() {
        use fat_taint::recon::trust_boundary::ImportFrom;

        let governing = Some("/usr/local/bin/flasher");
        assert!(!linked_from_governing_path(
            "/usr/local/lib/libflash_extra.so",
            governing,
            &["libflash.so".to_string()],
            &[]
        ));
        assert!(!linked_from_governing_path(
            "/usr/local/lib/libflash_extra.so.13",
            governing,
            &["libflash.so.13".to_string()],
            &[]
        ));
        assert!(!linked_from_governing_path(
            "/usr/local/lib/libflash.so.10",
            governing,
            &["libflash.so.1".to_string()],
            &[]
        ));
        let chains = vec![DependencyChain {
            binary: "/usr/local/bin/flasher".into(),
            links: vec!["libflash.so.13".into()],
            imports_from: vec![ImportFrom {
                library: "libflash.so.13".into(),
                symbols: vec!["VerifyImageSign".into()],
            }],
        }];
        assert!(!linked_from_governing_path(
            "/usr/local/lib/libflash_extra.so.13",
            governing,
            &[],
            &chains
        ));
    }
}
