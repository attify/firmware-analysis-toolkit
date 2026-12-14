use std::collections::BTreeSet;
use std::error::Error;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use fat_taint::shell_audit::{audit_rootfs, ShellAuditReport};
use fat_taint::shell_profile::load_shell_profile;
use fat_taint::sink_discovery::SinkProfile;

use crate::report::{FindingEntry, Report};
use crate::sink_discovery_cmd::{ensure_known_family, load_profile_yamls, to_finding_severity};

type DynResult<T> = Result<T, Box<dyn Error>>;

/// `fat audit` — one-shot security sweeps that join sink hits with provenance.
#[derive(Debug, Clone, Subcommand)]
pub enum AuditCommand {
    /// Sweep a rootfs of shell scripts with sink profiles and attach provenance.
    Shell(ShellAuditArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ShellAuditArgs {
    /// Rootfs directory whose `*.sh` / shebang scripts should be audited.
    #[arg(long)]
    pub rootfs: PathBuf,
    /// Shell-target sink profile YAML files or built-in names.
    /// Omit this to use the built-in shell-command-exec profile.
    #[arg(long = "profile")]
    pub profile: Vec<PathBuf>,
    /// Restrict results to one sink family name from the loaded profiles.
    #[arg(long)]
    pub family: Option<String>,
    /// Print one line per finding with its provenance state.
    #[arg(long)]
    pub summary: bool,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

pub fn run(command: AuditCommand) -> DynResult<()> {
    match command {
        AuditCommand::Shell(args) => run_shell(args),
    }
}

fn run_shell(args: ShellAuditArgs) -> DynResult<()> {
    let mut profile_paths = args.profile;
    if profile_paths.is_empty() {
        profile_paths.push(PathBuf::from("shell-command-exec"));
    }
    let profiles = load_shell_profiles(&profile_paths)?;
    ensure_known_family(&profiles, args.family.as_deref())?;

    // No overlay: the audit always uses the embedded shell-base sources, which
    // hold for any POSIX script. Target-specific mounts stay a `fat taint`
    // concern and do not change this report.
    let taint_profile = load_shell_profile(None)?;
    let mut report = audit_rootfs(&args.rootfs, &profiles, &taint_profile)?;
    if let Some(family) = args.family.as_deref() {
        report.retain_family(family);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{}",
            render_report(&report, args.summary, args.family.as_deref())
        );
    }
    Ok(())
}

/// Load sink profiles, keeping only shell-target ones and de-duplicating by
/// name so a repeated `--profile` cannot double every finding.
fn load_shell_profiles(paths: &[PathBuf]) -> DynResult<Vec<SinkProfile>> {
    let mut seen = BTreeSet::new();
    let mut profiles = Vec::new();
    for profile in load_profile_yamls(paths)? {
        if profile.target.as_deref() != Some("shell") {
            continue;
        }
        if seen.insert(profile.name.clone()) {
            profiles.push(profile);
        }
    }
    if profiles.is_empty() {
        return Err(
            "audit shell requires a shell-target sink profile (built-in: shell-command-exec); the loaded profiles only target ELF binaries"
                .into(),
        );
    }
    Ok(profiles)
}

fn render_report(report: &ShellAuditReport, summary: bool, family_filter: Option<&str>) -> String {
    let name = crate::terminal_text::file_label(&report.root);
    let mut view = Report::new(&format!("Shell audit · {name}"));
    let palette = view.palette();

    view.kv("Root", &report.root);
    view.kv("Sink profiles", report.sink_profiles.join(", "));
    view.kv("Taint profile", &report.taint_profile);
    if let Some(family) = family_filter {
        view.kv("Family filter", palette.code(family));
    }
    view.kv(
        "Scanned",
        format!(
            "{} script file(s) · {} finding(s) · {} with provenance",
            report.summary.files_scanned, report.summary.findings, report.summary.with_provenance
        ),
    );

    if report.findings.is_empty() {
        view.empty("No shell sink findings.");
        return view.finish();
    }

    if !report.summary.sink_families.is_empty() && report.summary.sink_families.len() > 1 {
        view.section("Families");
        let family_rows = report
            .summary
            .sink_families
            .iter()
            .map(|(family, count)| {
                let with_prov = report
                    .findings
                    .iter()
                    .filter(|finding| finding.family == *family && !finding.flows.is_empty())
                    .count();
                vec![
                    palette.code(family),
                    count.to_string(),
                    if with_prov > 0 {
                        palette.warn(with_prov.to_string())
                    } else {
                        palette.muted("0")
                    },
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["Family", "Findings", "With provenance"], &family_rows);
    }

    view.section("Findings");
    if summary {
        let rows = report
            .findings
            .iter()
            .map(|finding| {
                let provenance = if finding.flows.is_empty() {
                    palette.muted("sink-only")
                } else {
                    palette.warn("provenance")
                };
                vec![
                    view.severity(to_finding_severity(finding.severity)),
                    palette.info(format!("{}:{}", finding.file, finding.line)),
                    palette.code(&finding.family),
                    provenance,
                    finding.matched_text.clone(),
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["Sev", "Location", "Family", "Source", "Match"], &rows);
    } else {
        for finding in &report.findings {
            let mut details = Vec::new();
            if finding.flows.is_empty() {
                details.push(("Source".into(), palette.muted("sink-only")));
            } else {
                for flow in &finding.flows {
                    details.push(("Provenance".into(), render_chain(flow, palette)));
                }
            }
            view.finding(&FindingEntry {
                severity: to_finding_severity(finding.severity),
                location: format!("{}:{}", finding.file, finding.line),
                badge: Some(finding.family.clone()),
                summary: finding.matched_text.clone(),
                details,
                blocks: Vec::new(),
            });
        }
    }

    view.finish()
}

fn render_chain(
    flow: &fat_taint::shell_taint::ShellFlow,
    palette: crate::style::Palette,
) -> String {
    let mut parts = vec![palette.warn(&flow.source.label)];
    parts.extend(
        flow.hops
            .iter()
            .map(|hop| palette.info(format!("${}", hop.variable))),
    );
    parts.push(format!(
        "{} {}",
        flow.sink.text,
        palette.code(format!("[{}]", flow.sink.family))
    ));
    parts.join(&format!(" {} ", palette.muted("→")))
}
