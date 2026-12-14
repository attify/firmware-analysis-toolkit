//! One-shot shell audit: profile-driven sink hits with provenance attached.
//!
//! `fat audit shell` runs [`crate::shell_scan::scan_rootfs`] and
//! [`crate::shell_taint::analyze_rootfs`] over the same tree with the same
//! shell-target sink profiles, then joins each sink hit with the flows that
//! end on its `(file, line, family)`. Hits without a flow remain in the
//! report as sink-only findings.
//!
//! The audit is target-agnostic by design: it always uses the embedded
//! `shell-base` source profile, which declares only POSIX and RFC 3875
//! sources. A device-specific writable mount is a fact about that target, so
//! it stays in an operator-supplied `--source-profile` overlay passed to
//! `fat taint --lang shell`, not in this command.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::shell_profile::ShellTaintProfile;
use crate::shell_scan::{scan_rootfs, ShellScanReport};
use crate::shell_taint::{analyze_rootfs, ShellFlow, ShellTaintReport};
use crate::sink_discovery::{Severity, SinkProfile};

/// JSON schema version for `fat audit shell --json`.
pub const SHELL_AUDIT_SCHEMA_VERSION: &str = "fat.shell-audit.v1";

/// Combined sink-and-provenance report for one rootfs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShellAuditReport {
    pub schema_version: String,
    pub root: String,
    #[serde(default)]
    pub sink_profiles: Vec<String>,
    pub taint_profile: String,
    pub summary: ShellAuditSummary,
    #[serde(default)]
    pub findings: Vec<ShellAuditFinding>,
}

/// Counts for the audit header and JSON consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ShellAuditSummary {
    pub files_scanned: usize,
    pub findings: usize,
    /// Findings that carry at least one source-to-sink flow.
    pub with_provenance: usize,
    /// Total flows attached across all findings.
    pub flows: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sink_families: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub taint_families: BTreeMap<String, usize>,
}

/// One sink hit, with every flow that ends on the same file, line, and family.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShellAuditFinding {
    pub file: String,
    pub line: u32,
    pub family: String,
    pub severity: Severity,
    pub matched_text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<ShellFlow>,
}

impl ShellAuditReport {
    /// Keep only findings in `family` and recompute every summary count.
    pub fn retain_family(&mut self, family: &str) {
        self.findings.retain(|finding| finding.family == family);
        self.summary = summarize(&self.findings, self.summary.files_scanned);
    }
}

/// Scan every shell script under `root` with `sinks`, run the same tree
/// through the shell taint pass, and join the two by sink location.
pub fn audit_rootfs(
    root: &Path,
    sinks: &[SinkProfile],
    taint_profile: &ShellTaintProfile,
) -> Result<ShellAuditReport, String> {
    if sinks.is_empty() {
        return Err("audit shell requires at least one shell-target sink profile".to_string());
    }
    let sink_refs: Vec<&SinkProfile> = sinks.iter().collect();
    let scan = scan_rootfs(root, &sink_refs)?;
    let taint = analyze_rootfs(root, taint_profile, sinks)?;
    Ok(merge(root, scan, taint))
}

fn merge(root: &Path, scan: ShellScanReport, taint: ShellTaintReport) -> ShellAuditReport {
    let mut flows_by_sink: BTreeMap<(String, u32, String), Vec<ShellFlow>> = BTreeMap::new();
    for flow in taint.flows {
        flows_by_sink
            .entry((
                flow.script.clone(),
                flow.sink.line,
                flow.sink.family.clone(),
            ))
            .or_default()
            .push(flow);
    }

    let mut findings: Vec<ShellAuditFinding> = scan
        .findings
        .into_iter()
        .map(|finding| {
            let flows = flows_by_sink
                .remove(&(finding.file.clone(), finding.line, finding.family.clone()))
                .unwrap_or_default();
            ShellAuditFinding {
                file: finding.file,
                line: finding.line,
                family: finding.family,
                severity: finding.severity,
                matched_text: finding.matched_text,
                flows,
            }
        })
        .collect();

    // High first, then path and line for a stable screen order.
    findings.sort_by(|left, right| {
        left.severity
            .cmp(&right.severity)
            .then_with(|| left.file.cmp(&right.file))
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.family.cmp(&right.family))
    });

    let summary = summarize(&findings, scan.summary.files_scanned);
    ShellAuditReport {
        schema_version: SHELL_AUDIT_SCHEMA_VERSION.to_string(),
        root: root.display().to_string(),
        sink_profiles: scan.profiles,
        taint_profile: taint.profile,
        summary,
        findings,
    }
}

fn summarize(findings: &[ShellAuditFinding], files_scanned: usize) -> ShellAuditSummary {
    let mut sink_families = BTreeMap::new();
    let mut taint_families = BTreeMap::new();
    let mut with_provenance = 0;
    let mut flows = 0;

    for finding in findings {
        *sink_families.entry(finding.family.clone()).or_insert(0) += 1;
        if !finding.flows.is_empty() {
            with_provenance += 1;
        }
        for flow in &finding.flows {
            flows += 1;
            *taint_families.entry(flow.sink.family.clone()).or_insert(0) += 1;
        }
    }

    ShellAuditSummary {
        files_scanned,
        findings: findings.len(),
        with_provenance,
        flows,
        sink_families,
        taint_families,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::shell_profile::{parse_shell_profile, SHELL_BASE_PROFILE_YAML};
    use crate::sink_discovery::{parse_sink_profile, SHELL_COMMAND_EXEC_PROFILE_YAML};

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("init")).expect("mkdir init");
        fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        fs::write(
            dir.path().join("init/rewrite.sh"),
            concat!(
                "#!/bin/sh\n",
                "mode=$1\n",
                "sed -i \"s/x/$mode/g\" /etc/f.conf\n",
            ),
        )
        .expect("write sed script");
        fs::write(
            dir.path().join("init/eval_literal.sh"),
            "#!/bin/sh\neval \"echo ready\"\n",
        )
        .expect("write eval script");
        // Not a script: the sink scan and the taint walk must both skip it.
        fs::write(dir.path().join("etc/version"), "eval $x\n").expect("write non-script");
        dir
    }

    fn run_audit(dir: &tempfile::TempDir) -> ShellAuditReport {
        let sinks =
            vec![parse_sink_profile(SHELL_COMMAND_EXEC_PROFILE_YAML).expect("sink profile")];
        let taint = parse_shell_profile(SHELL_BASE_PROFILE_YAML).expect("shell profile");
        audit_rootfs(dir.path(), &sinks, &taint).expect("audit runs")
    }

    #[test]
    fn joins_flows_to_matching_sink_and_keeps_sink_only_hits() {
        let dir = fixture();
        let report = run_audit(&dir);

        assert_eq!(report.schema_version, SHELL_AUDIT_SCHEMA_VERSION);
        assert_eq!(report.summary.files_scanned, 2);
        assert_eq!(report.summary.findings, 2);
        assert_eq!(report.summary.with_provenance, 1);
        assert_eq!(report.summary.flows, 1);

        let sed = report
            .findings
            .iter()
            .find(|finding| finding.family == "sed-var-injection")
            .expect("sed finding");
        assert_eq!(sed.file, "init/rewrite.sh");
        assert_eq!(sed.line, 3);
        assert_eq!(sed.flows.len(), 1);
        assert_eq!(sed.flows[0].sink.family, "sed-var-injection");
        assert_eq!(sed.flows[0].sink.line, 3);

        let eval = report
            .findings
            .iter()
            .find(|finding| finding.family == "dynamic-eval")
            .expect("eval finding");
        assert!(eval.flows.is_empty());
    }

    #[test]
    fn family_filter_recomputes_summary_counts() {
        let dir = fixture();
        let mut report = run_audit(&dir);
        report.retain_family("dynamic-eval");

        assert_eq!(report.summary.findings, 1);
        assert_eq!(report.summary.with_provenance, 0);
        assert_eq!(report.summary.flows, 0);
        assert_eq!(report.summary.sink_families.len(), 1);
        assert!(report.summary.taint_families.is_empty());
    }
}
