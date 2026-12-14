use std::collections::BTreeSet;
use std::error::Error;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use fat_taint::shell_audit::{audit_rootfs, ShellAuditReport};
use fat_taint::shell_profile::load_shell_profile;
use fat_taint::sink_discovery::SinkProfile;

use crate::sink_discovery_cmd::{load_profile_yamls, severity_label};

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
        print!("{}", render_report(&report, args.summary));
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

fn render_report(report: &ShellAuditReport, summary: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!("root: {}\n", report.root));
    out.push_str(&format!(
        "sink profiles: {}\n",
        report.sink_profiles.join(", ")
    ));
    out.push_str(&format!("taint profile: {}\n", report.taint_profile));
    out.push_str(&format!(
        "scanned {} script file(s); {} finding(s), {} with provenance\n",
        report.summary.files_scanned, report.summary.findings, report.summary.with_provenance
    ));

    if report.findings.is_empty() {
        out.push_str("\nNo shell sink findings.\n");
        return out;
    }

    for finding in &report.findings {
        let provenance = if finding.flows.is_empty() {
            "sink-only"
        } else {
            "provenance"
        };
        if summary {
            out.push_str(&format!(
                "  {:<6} {}:{} [{}] {} ({provenance})\n",
                severity_label(finding.severity),
                finding.file,
                finding.line,
                finding.family,
                finding.matched_text
            ));
            continue;
        }

        out.push_str(&format!(
            "  {:<6} {}:{} [{}] {}\n",
            severity_label(finding.severity),
            finding.file,
            finding.line,
            finding.family,
            finding.matched_text
        ));
        for flow in &finding.flows {
            out.push_str(&format!("    provenance: {}\n", render_chain(flow)));
        }
    }
    out
}

fn render_chain(flow: &fat_taint::shell_taint::ShellFlow) -> String {
    let mut parts = vec![flow.source.label.clone()];
    parts.extend(flow.hops.iter().map(|hop| format!("${}", hop.variable)));
    parts.push(format!("{} [{}]", flow.sink.text, flow.sink.family));
    parts.join(" → ")
}
