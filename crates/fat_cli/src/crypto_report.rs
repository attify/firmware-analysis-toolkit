//! Styled terminal presentation for `fat crypto` and `fat crypto-extract`.
//!
//! Built on [`crate::report::Report`] so crypto reports share FAT's width-aware
//! sections, aligned key/value rows, responsive tables, and `FindingEntry`
//! presentation. Plain and piped output stays in `crypto_cmd::render_report_plain`.

use fat_core::finding::FindingSeverity;

use crate::crypto_cmd::{CryptoReport, CryptoTrustContext, EmbeddedKey, WrittenKeyArtifacts};
use crate::report::{FindingEntry, Report};
use crate::style::Palette;
use crate::terminal_text::{key_value, prefixed};

const DEFAULT_CAP: usize = 12;
const EVIDENCE_CAP: usize = 6;
const MAX_REPORT_WIDTH: usize = 120;
const FINGERPRINT_PREFIX: usize = 16;

/// Render the enhanced `Report`-based terminal presentation for TTY stdout.
pub(crate) fn render_report_pretty(
    command_label: &str,
    report: &CryptoReport,
    written_artifacts: Option<&WrittenKeyArtifacts>,
    full: bool,
    can_export: bool,
) -> String {
    render_report_pretty_with_layout(
        command_label,
        report,
        written_artifacts,
        full,
        can_export,
        Palette::stdout(),
        crate::report::terminal_width(),
    )
}

/// Layout- and palette-explicit form used by deterministic renderer tests.
pub(crate) fn render_report_pretty_with_layout(
    command_label: &str,
    report: &CryptoReport,
    written_artifacts: Option<&WrittenKeyArtifacts>,
    full: bool,
    can_export: bool,
    palette: Palette,
    width: usize,
) -> String {
    let layout_width = width.clamp(1, MAX_REPORT_WIDTH);
    let title = format!("{command_label} · {}", report.binary);
    let mut view = Report::with_layout(&title, palette, layout_width);

    view.kv("confidence", palette.status_word(&report.confidence));
    view.kv("crypto role", palette.info(&report.classification.role));
    if let Some(library) = &report.external_crypto_library {
        view.kv("crypto library", palette.good(library));
    }
    view.kv("reason", &report.reason);
    view.kv("findings", findings_strip(report, palette));

    let has_keys = !report.embedded_keys.is_empty();
    let has_weaknesses = !report.weaknesses.is_empty();
    let has_surface = !report.crypto_imports.is_empty() || !report.crypto_exports.is_empty();
    let has_trust = report.trust_context.is_some();

    if !has_surface && !has_weaknesses && !has_keys && !has_trust {
        view.empty("No crypto symbols, weaknesses, or embedded keys detected.");
    }

    if has_keys {
        render_embedded_keys(&mut view, report, full, palette, layout_width);
    }
    if let Some(written) = written_artifacts {
        render_key_artifact_export(&mut view, written, palette);
    }
    if has_weaknesses {
        render_weaknesses(&mut view, report, full, palette);
    }
    if let Some(context) = &report.trust_context {
        render_trust_context(&mut view, report, context, full, palette, layout_width);
    }
    if has_surface {
        render_crypto_surface(&mut view, report, full, palette);
    }

    if can_export
        && written_artifacts.is_none()
        && let exportable = report
            .embedded_keys
            .iter()
            .filter(|key| key.pem_data.is_some() || key.artifact_data.is_some())
            .count()
        && exportable > 0
    {
        view.raw_line(String::new());
        view.text(palette.next_hint(&format!(
            "pass --output-dir <dir> to export {exportable} embedded key(s)"
        )));
    }

    view.finish()
}

fn findings_strip(report: &CryptoReport, palette: Palette) -> String {
    let mut parts = Vec::new();
    let import_count = report.crypto_imports.len();
    let export_count = report.crypto_exports.len();
    if import_count > 0 {
        parts.push(palette.info(format!(
            "{import_count} import{}",
            if import_count == 1 { "" } else { "s" }
        )));
    }
    if export_count > 0 {
        parts.push(palette.info(format!(
            "{export_count} export{}",
            if export_count == 1 { "" } else { "s" }
        )));
    }
    if import_count == 0 && export_count == 0 {
        parts.push(palette.muted("0 crypto symbols"));
    }
    let weakness_count = report.weaknesses.len();
    if weakness_count == 0 {
        parts.push(palette.muted("0 weaknesses"));
    } else {
        parts.push(palette.warn(format!(
            "{weakness_count} {}",
            if weakness_count == 1 {
                "weakness"
            } else {
                "weaknesses"
            }
        )));
    }
    let key_count = report.embedded_keys.len();
    if key_count == 0 {
        parts.push(palette.muted("0 embedded keys"));
    } else {
        let validated_count = report
            .embedded_keys
            .iter()
            .filter(|key| key.validated)
            .count();
        let mut key_part = palette.accent(format!(
            "{key_count} embedded key{}",
            if key_count == 1 { "" } else { "s" }
        ));
        key_part.push(' ');
        if validated_count > 0 {
            key_part.push_str(&palette.good(format!("({validated_count} validated)")));
        } else {
            key_part.push_str(&palette.warn("(0 validated)"));
        }
        parts.push(key_part);
    }
    parts.join(&palette.muted(" · "))
}

fn render_embedded_keys(
    view: &mut Report,
    report: &CryptoReport,
    full: bool,
    palette: Palette,
    layout_width: usize,
) {
    view.section(&format!("Embedded keys ({})", report.embedded_keys.len()));
    let shown_len = if full {
        report.embedded_keys.len()
    } else {
        report.embedded_keys.len().min(DEFAULT_CAP)
    };
    let shown = &report.embedded_keys[..shown_len];
    let overflow = report.embedded_keys.len() - shown_len;

    let rows = shown
        .iter()
        .map(|key| {
            vec![
                palette.code(&key.key_type),
                palette.info(&key.offset),
                key.bit_length
                    .map(|bits| bits.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                if key.validated {
                    palette.good("yes")
                } else {
                    palette.warn("no")
                },
                palette.status_word(&key.confidence),
                key_context_cell(key, palette),
            ]
        })
        .collect::<Vec<_>>();
    view.table(
        &["Type", "Offset", "Bits", "Valid", "Confidence", "Context"],
        &rows,
    );
    if overflow > 0 {
        view.text(palette.muted(format!(
            "… {overflow} more key{} — rerun with --full to expand",
            if overflow == 1 { "" } else { "s" }
        )));
    }

    for (index, key) in shown.iter().enumerate() {
        let details = key_details(key, &report.reason, full);
        if details.is_empty() {
            continue;
        }
        view.raw_line(String::new());
        view.text(palette.muted(format!(
            "key {} · {} at {}",
            index + 1,
            key.key_type,
            key.offset
        )));
        for (label, value) in details {
            push_indented_kv(view, label, &value, palette, layout_width);
        }
    }
}

fn key_details(key: &EmbeddedKey, report_reason: &str, full: bool) -> Vec<(&'static str, String)> {
    let mut details = Vec::new();
    if let Some(reference) = &key.referenced_by {
        details.push(("referenced_by", reference.clone()));
    }
    if let Some(fingerprint) = &key.fingerprint {
        let value = if full {
            fingerprint.clone()
        } else {
            short_fingerprint(fingerprint)
        };
        details.push(("fingerprint", value));
    }
    if let Some(public_exponent) = key.public_exponent {
        details.push(("public_exponent", public_exponent.to_string()));
    }
    if let Some(modulus_bytes) = key.modulus_bytes {
        details.push(("modulus_bytes", modulus_bytes.to_string()));
    }
    for path in &key.also_seen_in {
        details.push(("also_seen_in", path.clone()));
    }
    if let Some(reason) = &key.reason {
        if !reason_redundant(reason, report_reason) {
            details.push(("reason", reason.clone()));
        }
    }
    details
}

fn reason_redundant(candidate: &str, report_reason: &str) -> bool {
    report_reason == candidate
        || report_reason
            .strip_prefix(candidate)
            .is_some_and(|rest| rest.starts_with(';') || rest.starts_with(' '))
}

fn short_fingerprint(fingerprint: &str) -> String {
    if fingerprint.chars().count() > FINGERPRINT_PREFIX {
        let mut short: String = fingerprint.chars().take(FINGERPRINT_PREFIX).collect();
        short.push('…');
        short
    } else {
        fingerprint.to_string()
    }
}

fn key_context_cell(key: &EmbeddedKey, palette: Palette) -> String {
    let mut parts = Vec::new();
    if let Some(relevance) = &key.trust_path_relevance {
        parts.push(trust_relevance_label(palette, relevance));
    }
    if !key.also_seen_in.is_empty() {
        let count = key.also_seen_in.len();
        parts.push(palette.info(format!(
            "reused in {count} other {}",
            if count == 1 { "binary" } else { "binaries" }
        )));
    }
    if let Some(blob_format) = &key.blob_format {
        parts.push(palette.code(blob_format));
    }
    if parts.is_empty() {
        palette.muted("—")
    } else {
        parts.join(&palette.muted(" · "))
    }
}

fn push_indented_kv(view: &mut Report, label: &str, value: &str, palette: Palette, width: usize) {
    let inner_width = width.saturating_sub(2).max(1);
    for line in key_value(label, value, inner_width, palette) {
        view.raw_line(format!("  {line}"));
    }
}

fn render_key_artifact_export(view: &mut Report, written: &WrittenKeyArtifacts, palette: Palette) {
    view.section("Key artifact export");
    view.kv("output dir", written.output_dir.display().to_string());
    view.kv("manifest", written.manifest_path.display().to_string());
    view.kv("artifacts", written.artifacts.len().to_string());
    if written.artifacts.is_empty() {
        view.text(palette.muted("no key artifact files written"));
        return;
    }
    let rows = written
        .artifacts
        .iter()
        .map(|artifact| {
            vec![
                palette.code(&artifact.key_type),
                if artifact.validated {
                    palette.good("yes")
                } else {
                    palette.warn("no")
                },
                artifact.path.display().to_string(),
            ]
        })
        .collect::<Vec<_>>();
    view.table(&["Key type", "Validated", "Path"], &rows);
}

fn render_weaknesses(view: &mut Report, report: &CryptoReport, full: bool, palette: Palette) {
    view.section(&format!("Weaknesses ({})", report.weaknesses.len()));
    let shown_len = if full {
        report.weaknesses.len()
    } else {
        report.weaknesses.len().min(DEFAULT_CAP)
    };
    let shown = &report.weaknesses[..shown_len];
    let overflow = report.weaknesses.len() - shown_len;

    for weakness in shown {
        let location = weakness
            .function
            .as_deref()
            .map(display_symbol)
            .unwrap_or_else(|| report.binary.clone());
        view.finding(&FindingEntry {
            severity: finding_severity(&weakness.severity),
            location,
            badge: Some(weakness.weakness.clone()),
            summary: weakness.evidence.clone(),
            details: Vec::new(),
            blocks: Vec::new(),
        });
    }
    if overflow > 0 {
        view.raw_line(String::new());
        view.text(palette.muted(format!(
            "… {overflow} more {} — rerun with --full to expand",
            if overflow == 1 {
                "weakness"
            } else {
                "weaknesses"
            }
        )));
    }
}

fn render_trust_context(
    view: &mut Report,
    report: &CryptoReport,
    context: &CryptoTrustContext,
    full: bool,
    palette: Palette,
    layout_width: usize,
) {
    view.section("Trust context");
    view.kv("rootfs", &context.rootfs_path);

    let governing_is_self =
        context.governing_update_binary.as_deref() == Some(context.binary_path.as_str());
    let binary_value = if governing_is_self {
        format!(
            "{} {}",
            context.binary_path,
            palette.good("(governing updater)")
        )
    } else {
        context.binary_path.clone()
    };
    view.kv("binary path", binary_value);
    if let Some(governing) = context.governing_update_binary.as_deref() {
        if !governing_is_self {
            view.kv("governing path", governing);
        }
    }

    match (
        context.candidate_role.as_deref(),
        context.candidate_classification.as_deref(),
    ) {
        (Some(role), Some(classification)) => {
            view.kv("updater role", format!("{role} · {classification}"));
        }
        (Some(role), None) => view.kv("updater role", role),
        (None, Some(classification)) => view.kv("updater role", classification),
        (None, None) => {}
    }

    let mut relevance = trust_relevance_label(palette, &context.trust_path_relevance);
    if let Some(path_confidence) = &context.path_confidence {
        relevance.push_str(" · ");
        relevance.push_str(&palette.muted(format!("path confidence: {path_confidence}")));
    }
    view.kv("relevance", relevance);

    match (context.score, context.update_path_score) {
        (Some(score), Some(update_path_score)) if (score - update_path_score).abs() <= 0.005 => {
            view.kv("score", format!("{score:.2} (update-path)"));
        }
        (Some(score), Some(update_path_score)) => {
            view.kv(
                "score",
                format!("{score:.2} · update-path: {update_path_score:.2}"),
            );
        }
        (Some(score), None) => view.kv("score", format!("{score:.2}")),
        (None, Some(update_path_score)) => {
            view.kv("score", format!("{update_path_score:.2} (update-path)"));
        }
        (None, None) => {}
    }

    if !reason_redundant(&context.reason, &report.reason) {
        view.kv("reason", &context.reason);
    }

    if !context.evidence.is_empty() {
        let shown_len = if full {
            context.evidence.len()
        } else {
            context.evidence.len().min(EVIDENCE_CAP)
        };
        let shown = &context.evidence[..shown_len];
        let overflow = context.evidence.len() - shown_len;
        let rows = shown
            .iter()
            .map(|evidence| vec![palette.code(&evidence.tier), evidence.detail.clone()])
            .collect::<Vec<_>>();
        view.raw_line(String::new());
        view.table(&["Tier", "Evidence"], &rows);
        if overflow > 0 {
            view.text(palette.muted(format!(
                "… {overflow} more evidence {} — rerun with --full to show all",
                if overflow == 1 { "item" } else { "items" }
            )));
        }
    }

    if !context.negative_evidence.is_empty() {
        let shown_len = if full {
            context.negative_evidence.len()
        } else {
            context.negative_evidence.len().min(EVIDENCE_CAP)
        };
        let shown = &context.negative_evidence[..shown_len];
        let overflow = context.negative_evidence.len() - shown_len;
        view.raw_line(String::new());
        let count = context.negative_evidence.len();
        view.kv(
            "caveats",
            format!("{count} item{}", if count == 1 { "" } else { "s" }),
        );
        let first = format!("  {} ", palette.muted("−"));
        for item in shown {
            let lines = prefixed(&first, "    ", &palette.muted(item), layout_width, palette);
            for line in lines {
                view.raw_line(line);
            }
        }
        if overflow > 0 {
            view.text(palette.muted(format!(
                "… {overflow} more {} — rerun with --full to show all",
                if overflow == 1 { "caveat" } else { "caveats" }
            )));
        }
    }
}

fn render_crypto_surface(view: &mut Report, report: &CryptoReport, full: bool, palette: Palette) {
    view.section("Crypto surface");
    let imports_len = if full {
        report.crypto_imports.len()
    } else {
        report.crypto_imports.len().min(DEFAULT_CAP)
    };
    let exports_len = if full {
        report.crypto_exports.len()
    } else {
        report.crypto_exports.len().min(DEFAULT_CAP)
    };
    let import_overflow = report.crypto_imports.len() - imports_len;
    let export_overflow = report.crypto_exports.len() - exports_len;
    let include_size = !report.crypto_exports.is_empty();

    let mut rows = Vec::new();
    for import in &report.crypto_imports[..imports_len] {
        let mut row = vec![
            palette.info("import"),
            palette.muted(&import.category),
            palette.code(display_symbol(&import.name)),
        ];
        if include_size {
            row.push(palette.muted("—"));
        }
        rows.push(row);
    }
    for export in &report.crypto_exports[..exports_len] {
        rows.push(vec![
            palette.info("export"),
            palette.muted(&export.category),
            palette.code(display_symbol(&export.name)),
            export.size.to_string(),
        ]);
    }
    if include_size {
        view.table(&["Dir", "Category", "Symbol", "Size"], &rows);
    } else {
        view.table(&["Dir", "Category", "Symbol"], &rows);
    }

    if let Some(message) = surface_overflow_message(import_overflow, export_overflow) {
        view.text(palette.muted(message));
    }
}

fn surface_overflow_message(import_overflow: usize, export_overflow: usize) -> Option<String> {
    match (import_overflow, export_overflow) {
        (0, 0) => None,
        (imports, 0) => Some(format!(
            "… {imports} more import{} — rerun with --full to expand",
            if imports == 1 { "" } else { "s" }
        )),
        (0, exports) => Some(format!(
            "… {exports} more export{} — rerun with --full to expand",
            if exports == 1 { "" } else { "s" }
        )),
        (imports, exports) => Some(format!(
            "… {imports} more import{}, {exports} more export{} — rerun with --full to expand",
            if imports == 1 { "" } else { "s" },
            if exports == 1 { "" } else { "s" }
        )),
    }
}

fn finding_severity(severity: &str) -> FindingSeverity {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => FindingSeverity::Critical,
        "high" => FindingSeverity::High,
        "medium" => FindingSeverity::Medium,
        "low" => FindingSeverity::Low,
        _ => FindingSeverity::Info,
    }
}

pub(crate) fn trust_relevance_label(palette: Palette, relevance: &str) -> String {
    match relevance.to_ascii_lowercase().as_str() {
        "high" => palette.good(relevance),
        "medium" => palette.warn(relevance),
        "low" => palette.muted(relevance),
        _ => palette.info(relevance),
    }
}

/// Decode rabin2's escaped demangled-Rust form for display: `$LT$`→`<`,
/// `$GT$`→`>`, `$u20$`→space, `$u7b$`/`$u7d$`→braces, `..`→`::`.
fn decode_r2_escapes(name: &str) -> String {
    name.replace("$LT$", "<")
        .replace("$GT$", ">")
        .replace("$u20$", " ")
        .replace("$u7b$", "{")
        .replace("$u7d$", "}")
        .replace("..", "::")
}

/// Demangled, length-limited display form for a (possibly mangled) symbol.
/// Mach-O prefixes one extra underscore (`__ZN...`); legacy Rust hash tails
/// (`::h<16hex>()`) are dropped, and un-demangleable names are truncated.
fn display_symbol(name: &str) -> String {
    const MAX: usize = 72;
    let candidate = name
        .strip_prefix("__Z")
        .map(|rest| format!("_Z{rest}"))
        .unwrap_or_else(|| name.to_string());
    let demangled = crate::r2_triage_cmd::demangle_cpp_symbol(&candidate);
    let mut text = if demangled == candidate {
        name.to_string()
    } else {
        demangled
    };
    if text.contains('$') || text.contains("..") {
        text = decode_r2_escapes(&text);
    }
    if let Some(pos) = text.rfind("::") {
        let after = &text[pos + 2..];
        let tail = after.strip_suffix("()").unwrap_or(after);
        if tail.len() == 17
            && tail.starts_with('h')
            && tail[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            text = format!("{}()", &text[..pos]);
        }
    }
    if text.chars().count() > MAX {
        let truncated: String = text.chars().take(MAX).collect();
        format!("{truncated}…")
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_cmd::{
        CryptoClassification, CryptoExport, CryptoImport, CryptoWeakness, WrittenKeyArtifact,
    };
    use crate::style::{strip_ansi, visible_width};
    use fat_taint::recon::trust_boundary::Evidence;
    use std::path::PathBuf;

    fn evidence(tier: &str, detail: &str) -> Evidence {
        Evidence {
            tier: tier.to_string(),
            kind: "import".to_string(),
            strength: "strong".to_string(),
            detail: detail.to_string(),
        }
    }

    fn empty_report() -> CryptoReport {
        CryptoReport {
            schema_version: "crypto-analysis/v1",
            binary: "libdecrypter.so".to_string(),
            confidence: "confirmed".to_string(),
            reason: "OpenSSL crypto imports detected".to_string(),
            evidence: Vec::new(),
            crypto_imports: Vec::new(),
            crypto_exports: Vec::new(),
            classification: CryptoClassification {
                role: "no-crypto".to_string(),
                evidence: Vec::new(),
            },
            external_crypto_library: None,
            weaknesses: Vec::new(),
            trust_context: None,
            embedded_keys: Vec::new(),
        }
    }

    fn embedded_key(key_type: &str, offset: &str, validated: bool) -> EmbeddedKey {
        EmbeddedKey {
            key_type: key_type.to_string(),
            bit_length: Some(256),
            offset: offset.to_string(),
            confidence: "probable".to_string(),
            fingerprint: None,
            pem_data: None,
            validated,
            blob_format: None,
            public_exponent: None,
            modulus_bytes: None,
            artifact_data: None,
            artifact_extension: None,
            referenced_by: None,
            trust_path_relevance: None,
            reason: None,
            also_seen_in: Vec::new(),
        }
    }

    fn libcompcpld_report() -> CryptoReport {
        let reason = "no crypto symbols detected; rooted in firmware updater path".to_string();
        let binary_path = "usr/local/lib/compmanager/libcompcpld.so.13.15.0".to_string();
        let mut report = empty_report();
        report.binary = "libcompcpld.so.13.15.0".to_string();
        report.reason = reason.clone();
        report.trust_context = Some(CryptoTrustContext {
            rootfs_path: "asus-rootfs/usr/local".to_string(),
            binary_path: binary_path.clone(),
            governing_update_binary: Some(binary_path),
            candidate_role: Some("firmware updater".to_string()),
            candidate_classification: Some("governing-updater".to_string()),
            score: Some(0.99),
            update_path_score: Some(0.99),
            path_confidence: Some("medium".to_string()),
            tier_counts: None,
            negative_evidence: vec![
                "no updater entrypoint symbol".to_string(),
                "not referenced from init scripts".to_string(),
            ],
            why: Vec::new(),
            trust_path_relevance: "high".to_string(),
            reason,
            evidence: vec![
                evidence("linked-dependency", "linked into fwupgrade chain"),
                evidence("executed-entrypoint", "loaded by compmanager"),
                evidence("string-hint", "contains COMPCPLD path hint"),
                evidence("artifact-only", "present under usr/local/lib/compmanager"),
            ],
        });
        report
    }

    fn rich_report() -> CryptoReport {
        let long_fingerprint =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        let mut first_key = embedded_key("RSA private key", "0x1234", true);
        first_key.bit_length = Some(2048);
        first_key.confidence = "confirmed".to_string();
        first_key.fingerprint = Some(long_fingerprint);
        first_key.blob_format = Some("ms-publickeyblob".to_string());
        first_key.public_exponent = Some(65537);
        first_key.modulus_bytes = Some(256);
        first_key.referenced_by = Some("verify_signature".to_string());
        first_key.trust_path_relevance = Some("high".to_string());
        first_key.reason = Some("validated against signature blob".to_string());
        first_key.also_seen_in = vec![
            "usr/lib/libhelper.so".to_string(),
            "usr/bin/fwupdater".to_string(),
        ];

        let mut second_key = embedded_key("AES key", "0x2200", false);
        second_key.fingerprint = Some("fedcba9876543210".to_string());
        second_key.trust_path_relevance = Some("low".to_string());
        second_key.reason = Some("OpenSSL crypto imports detected".to_string());

        let mut report = empty_report();
        report.binary = "libdecrypter.so".to_string();
        report.reason = "OpenSSL crypto imports detected".to_string();
        report.external_crypto_library = Some("OpenSSL".to_string());
        report.crypto_imports = vec![
            CryptoImport {
                name: "RSA_verify".to_string(),
                category: "asymmetric".to_string(),
            },
            CryptoImport {
                name: "AES_set_decrypt_key".to_string(),
                category: "symmetric".to_string(),
            },
            CryptoImport {
                name: "foo$LT$bar$GT$".to_string(),
                category: "hash".to_string(),
            },
        ];
        report.crypto_exports = vec![
            CryptoExport {
                name: "AesDecrypt".to_string(),
                size: 256,
                category: "symmetric".to_string(),
            },
            CryptoExport {
                name: "AesEncrypt".to_string(),
                size: 128,
                category: "symmetric".to_string(),
            },
        ];
        report.weaknesses = vec![
            CryptoWeakness {
                weakness: "signature-bypass".to_string(),
                severity: "high".to_string(),
                evidence: "return value of RSA_verify is ignored".to_string(),
                function: Some("verify_signature".to_string()),
            },
            CryptoWeakness {
                weakness: "weak-hash".to_string(),
                severity: "medium".to_string(),
                evidence: "MD5 used for integrity check".to_string(),
                function: None,
            },
        ];
        report.embedded_keys = vec![first_key, second_key];
        report.trust_context = Some(CryptoTrustContext {
            rootfs_path: "rootfs".to_string(),
            binary_path: "usr/lib/libdecrypter.so".to_string(),
            governing_update_binary: Some("usr/bin/fwupdater".to_string()),
            candidate_role: Some("firmware updater".to_string()),
            candidate_classification: Some("update-helper".to_string()),
            score: Some(0.45),
            update_path_score: Some(0.99),
            path_confidence: Some("high".to_string()),
            tier_counts: None,
            negative_evidence: vec!["no direct updater entrypoint".to_string()],
            why: Vec::new(),
            trust_path_relevance: "medium".to_string(),
            reason: "helper linked from updater path".to_string(),
            evidence: vec![
                evidence("executed-entrypoint", "imported by fwupdater"),
                evidence("linked-dependency", "shared library for decryption"),
            ],
        });
        report
    }

    fn sample_artifacts() -> WrittenKeyArtifacts {
        WrittenKeyArtifacts {
            output_dir: PathBuf::from("/tmp/out"),
            manifest_path: PathBuf::from("/tmp/out/crypto_extract_manifest.json"),
            artifacts: vec![
                WrittenKeyArtifact {
                    path: PathBuf::from("/tmp/out/rsa_private_key_1.pem"),
                    key_type: "RSA private key".to_string(),
                    validated: true,
                },
                WrittenKeyArtifact {
                    path: PathBuf::from("/tmp/out/aes_key_1.bin"),
                    key_type: "AES key".to_string(),
                    validated: false,
                },
            ],
        }
    }

    #[test]
    fn no_crypto_governing_updater_report_is_compact_and_non_duplicated() {
        let report = libcompcpld_report();
        let output = render_report_pretty_with_layout(
            "Crypto extract",
            &report,
            None,
            false,
            true,
            Palette::stdout_with_color(Some("never")),
            100,
        );

        assert!(output.starts_with("Crypto extract · libcompcpld.so.13.15.0"));
        assert!(output.contains("crypto role:"));
        assert!(output.contains("no-crypto"));
        assert!(!output.contains("crypto library"));
        assert!(output.contains("findings:"));
        assert!(output.contains("0 crypto symbols · 0 weaknesses · 0 embedded keys"));
        assert!(!output.contains("Crypto surface"));
        assert!(!output.contains("Weaknesses"));
        assert!(!output.contains("Embedded keys"));
        assert!(output.contains("Trust context"));
        assert!(output.contains("rootfs:"));
        assert!(output.contains("asus-rootfs/usr/local"));
        assert!(output.contains("binary path:"));
        assert!(output.contains("(governing updater)"));
        assert!(!output.contains("governing path"));
        assert!(output.contains("updater role:"));
        assert!(output.contains("firmware updater · governing-updater"));
        assert!(output.contains("high · path confidence: medium"));
        assert!(output.contains("0.99 (update-path)"));
        assert_eq!(output.matches("0.99").count(), 1);
        assert!(!output.contains("update-path score"));
        assert_eq!(output.matches(&report.reason).count(), 1);
        assert!(output.contains("caveats:"));
        assert!(output.contains("2 items"));
        assert!(output.contains("− no updater entrypoint symbol"));
        assert!(output.contains("− not referenced from init scripts"));
        for evidence in &report.trust_context.as_ref().unwrap().evidence {
            assert!(output.contains(&evidence.tier));
            assert!(output.contains(&evidence.detail));
        }
        assert!(!output.contains("next:"));
        for line in output.lines() {
            assert!(visible_width(line) <= 100, "line too wide: {line:?}");
        }
    }

    #[test]
    fn rich_report_orders_sections_and_renders_details_and_export() {
        let report = rich_report();
        let artifacts = sample_artifacts();
        let output = render_report_pretty_with_layout(
            "Crypto extract",
            &report,
            Some(&artifacts),
            false,
            true,
            Palette::stdout_with_color(Some("never")),
            120,
        );

        let expected_order = [
            "Embedded keys (2)",
            "Key artifact export",
            "Weaknesses (2)",
            "Trust context",
            "Crypto surface",
        ];
        let mut last = 0;
        for marker in expected_order {
            let pos = output
                .find(marker)
                .unwrap_or_else(|| panic!("missing {marker:?} in:\n{output}"));
            assert!(pos >= last, "section {marker:?} out of order");
            last = pos;
        }

        assert!(output.contains("crypto library:"));
        assert!(output.contains("OpenSSL"));
        assert!(
            output.contains("3 imports · 2 exports · 2 weaknesses · 2 embedded keys (1 validated)")
        );
        assert!(output.contains("referenced_by:"));
        assert!(output.contains("public_exponent:"));
        assert!(output.contains("65537"));
        assert!(output.contains("modulus_bytes:"));
        assert!(output.contains("also_seen_in:"));
        assert!(output.contains("usr/lib/libhelper.so"));
        assert!(output.contains("usr/bin/fwupdater"));
        assert!(output.contains("validated against signature blob"));
        assert!(output.contains("0123456789abcdef…"));
        assert!(
            !output.contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(output.matches(&report.reason).count(), 1);
        assert_eq!(
            output.matches("helper linked from updater path").count(),
            1,
            "distinct trust reason must still be shown once"
        );
        assert!(output.contains("output dir:"));
        assert!(output.contains("/tmp/out"));
        assert!(output.contains("manifest:"));
        assert!(output.contains("crypto_extract_manifest.json"));
        assert!(output.contains("/tmp/out/rsa_private_key_1.pem"));
        assert!(output.contains("/tmp/out/aes_key_1.bin"));
        assert!(output.contains("HIGH"));
        assert!(output.contains("verify_signature"));
        assert!(output.contains("[signature-bypass]"));
        assert!(output.contains("MD5 used for integrity check"));
        assert!(output.contains("MED"));
        assert!(output.contains("governing path:"));
        assert!(output.contains("usr/bin/fwupdater"));
        assert!(output.contains("0.45 · update-path: 0.99"));
        assert!(output.contains("medium · path confidence: high"));
        assert!(output.contains("foo<bar>"));
        assert!(output.contains("AesDecrypt"));
        assert!(output.contains("Size"));
        assert!(output.contains("− no direct updater entrypoint"));
        assert!(!output.contains("next:"));

        let full_output = render_report_pretty_with_layout(
            "Crypto extract",
            &report,
            Some(&artifacts),
            true,
            true,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert!(full_output
            .contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
        assert!(!full_output.contains("0123456789abcdef…"));
        assert!(full_output.contains("Key artifact export"));
        assert!(!full_output.contains("more keys"));
    }

    #[test]
    fn widths_and_color_preserve_visible_text() {
        let report = rich_report();
        let artifacts = sample_artifacts();
        for width in [60, 100, 120] {
            let plain = render_report_pretty_with_layout(
                "Crypto extract",
                &report,
                Some(&artifacts),
                false,
                true,
                Palette::stdout_with_color(Some("never")),
                width,
            );
            let colored = render_report_pretty_with_layout(
                "Crypto extract",
                &report,
                Some(&artifacts),
                false,
                true,
                Palette::stdout_with_color(Some("always")),
                width,
            );
            assert!(!plain.contains('\u{1b}'));
            assert!(colored.contains('\u{1b}'));
            assert_eq!(
                strip_ansi(&colored),
                plain,
                "color changed layout at width {width}"
            );
            for line in plain.lines() {
                assert!(
                    visible_width(line) <= width,
                    "line wider than {width}: {line:?}"
                );
            }
            assert!(plain.contains("RSA private key"));
            assert!(plain.contains("AES key"));
            assert!(plain.contains("RSA_verify"));
            assert!(plain.contains("AesDecrypt"));
            assert!(plain.contains("linked-dependency"));
            assert!(plain.contains("no direct updater entrypoint"));
            assert!(plain.contains("rsa_private_key_1.pem"));
            assert!(plain.contains("verify_signature"));
            assert!(plain.contains("foo<bar>"));
        }
    }

    #[test]
    fn cap_overflow_is_explicit_and_full_expands() {
        let mut report = empty_report();
        report.crypto_imports = (0..15)
            .map(|index| CryptoImport {
                name: format!("imp_{index:02}"),
                category: "symmetric".to_string(),
            })
            .collect();
        report.trust_context = Some(CryptoTrustContext {
            rootfs_path: "rootfs".to_string(),
            binary_path: "usr/lib/libfoo.so".to_string(),
            governing_update_binary: None,
            candidate_role: None,
            candidate_classification: None,
            score: None,
            update_path_score: None,
            path_confidence: None,
            tier_counts: None,
            negative_evidence: (0..8).map(|i| format!("caveat {i:02}")).collect(),
            why: Vec::new(),
            trust_path_relevance: "medium".to_string(),
            reason: report.reason.clone(),
            evidence: (0..8)
                .map(|i| evidence("linked-dependency", &format!("evidence item {i:02}")))
                .collect(),
        });

        let output = render_report_pretty_with_layout(
            "Crypto analysis",
            &report,
            None,
            false,
            false,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert!(output.contains("imp_11"));
        assert!(!output.contains("imp_12"));
        assert!(!output.contains("imp_14"));
        assert!(output.contains("… 3 more imports — rerun with --full to expand"));
        assert!(output.contains("evidence item 05"));
        assert!(!output.contains("evidence item 06"));
        assert!(output.contains("… 2 more evidence items — rerun with --full to show all"));
        assert!(output.contains("caveat 05"));
        assert!(!output.contains("caveat 06"));
        assert!(output.contains("… 2 more caveats — rerun with --full to show all"));
        assert!(output.contains("Dir"));
        assert!(output.contains("Category"));
        assert!(output.contains("Symbol"));
        assert!(!output.contains("Size"));
        assert!(!output.contains("next:"));

        let full = render_report_pretty_with_layout(
            "Crypto analysis",
            &report,
            None,
            true,
            false,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert!(full.contains("imp_14"));
        assert!(!full.contains("more imports"));
        assert!(full.contains("evidence item 07"));
        assert!(!full.contains("more evidence"));
        assert!(full.contains("caveat 07"));
        assert!(!full.contains("more caveats"));
        assert!(!full.contains("next:"));
    }

    #[test]
    fn empty_report_omits_empty_sections() {
        let report = empty_report();
        let output = render_report_pretty_with_layout(
            "Crypto analysis",
            &report,
            None,
            false,
            false,
            Palette::stdout_with_color(Some("never")),
            100,
        );
        assert!(output.starts_with("Crypto analysis · libdecrypter.so"));
        assert!(output.contains("No crypto symbols, weaknesses, or embedded keys detected."));
        assert!(output.contains("0 crypto symbols · 0 weaknesses · 0 embedded keys"));
        for heading in [
            "Crypto surface",
            "Weaknesses",
            "Embedded keys",
            "Trust context",
            "Key artifact export",
        ] {
            assert!(!output.contains(heading), "unexpected heading {heading:?}");
        }
        assert!(!output.contains("crypto library"));
        assert!(!output.contains("next:"));
    }

    #[test]
    fn next_hint_prefers_output_dir_when_keys_exist_without_export() {
        let mut report = empty_report();
        let mut key = embedded_key("AES key", "0x1000", true);
        key.pem_data = Some("-----BEGIN PRIVATE KEY-----".to_string());
        report.embedded_keys = vec![key];
        let output = render_report_pretty_with_layout(
            "Crypto extract",
            &report,
            None,
            false,
            true,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert!(output.contains("next: pass --output-dir <dir> to export 1 embedded key(s)"));
        assert!(!output.contains("--full"));
    }

    #[test]
    fn next_hint_omits_output_dir_when_export_not_allowed() {
        let mut report = empty_report();
        let mut key = embedded_key("RSA private key", "0x1000", true);
        key.pem_data = Some("-----BEGIN PRIVATE KEY-----".to_string());
        report.embedded_keys = vec![key];
        let output = render_report_pretty_with_layout(
            "Crypto analysis",
            &report,
            None,
            false,
            false,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert!(!output.contains("--output-dir"));
        assert!(!output.contains("next:"));
    }

    #[test]
    fn next_hint_omits_output_dir_for_non_exportable_keys() {
        let mut report = empty_report();
        report.embedded_keys = vec![embedded_key("AES key", "0x1000", true)];
        let output = render_report_pretty_with_layout(
            "Crypto extract",
            &report,
            None,
            false,
            true,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert!(!output.contains("--output-dir"));
        assert!(!output.contains("next:"));
    }

    #[test]
    fn synthesized_report_reason_is_not_repeated_in_trust_context_or_key_details() {
        let mut report = empty_report();
        report.reason =
            "binary is linked from the governing updater path; 1 embedded artifact(s) observed"
                .to_string();
        let mut key = embedded_key("RSA private key", "0x1000", true);
        key.reason = Some("binary is linked from the governing updater path".to_string());
        key.pem_data = Some("-----BEGIN PRIVATE KEY-----".to_string());
        report.embedded_keys = vec![key];
        report.trust_context = Some(CryptoTrustContext {
            rootfs_path: "rootfs".to_string(),
            binary_path: "usr/lib/libfoo.so".to_string(),
            governing_update_binary: None,
            candidate_role: None,
            candidate_classification: None,
            score: None,
            update_path_score: None,
            path_confidence: None,
            tier_counts: None,
            negative_evidence: Vec::new(),
            why: Vec::new(),
            trust_path_relevance: "high".to_string(),
            reason: "binary is linked from the governing updater path".to_string(),
            evidence: vec![evidence("linked-dependency", "linked from updater")],
        });
        let output = render_report_pretty_with_layout(
            "Crypto analysis",
            &report,
            None,
            false,
            false,
            Palette::stdout_with_color(Some("never")),
            120,
        );
        assert_eq!(
            output
                .matches("binary is linked from the governing updater path")
                .count(),
            1,
            "synthesized reason prefix repeated in:\n{output}"
        );
    }

    #[test]
    fn display_symbol_decodes_escapes_and_truncates_long_names() {
        assert_eq!(display_symbol("foo$LT$bar$GT$"), "foo<bar>");
        assert_eq!(display_symbol("plain_symbol"), "plain_symbol");
        let long = "a".repeat(80);
        let rendered = display_symbol(&long);
        assert_eq!(rendered.chars().count(), 73);
        assert!(rendered.ends_with('…'));
    }
}
