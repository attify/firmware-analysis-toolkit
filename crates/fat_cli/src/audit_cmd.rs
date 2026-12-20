use std::collections::BTreeSet;
use std::error::Error;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use fat_taint::normalizer::clean::clean_source;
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
    /// Build a Joern CPG from C sources and run command-injection proof queries.
    C(CProofArgs),
}

#[derive(Debug, Clone, Args)]
pub struct CProofArgs {
    /// Directory containing C source files (for example normalized decompiler output).
    #[arg(long)]
    pub rootfs: PathBuf,
    /// Input is r2ghidra/Ghidra decompiled C; clean copies before building the CPG.
    #[arg(long)]
    pub decompiled: bool,
    /// Primary source function name to ask Joern about (repeatable).
    #[arg(long = "primary-source")]
    pub primary_source: Vec<String>,
    /// Secondary persisted-state source function name to ask Joern about (repeatable).
    #[arg(long = "secondary-source")]
    pub secondary_source: Vec<String>,
    /// Keep the generated CPG at this path instead of using a temporary file.
    #[arg(long)]
    pub cpg: Option<PathBuf>,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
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
        AuditCommand::C(args) => run_c(args),
    }
}

fn run_c(args: CProofArgs) -> DynResult<()> {
    if !args.rootfs.is_dir() {
        return Err(format!("C source directory not found: {}", args.rootfs.display()).into());
    }
    let canonical_root = std::fs::canonicalize(&args.rootfs)?;
    let root_is_hidden = canonical_root
        .file_name()
        .map(|name| name.to_string_lossy().starts_with('.'))
        .unwrap_or(false);
    if root_is_hidden && !args.decompiled {
        return Err(format!(
            "C source directory {} starts with '.', which c2cpg skips; pass --decompiled or move the sources to a visible directory",
            args.rootfs.display()
        )
        .into());
    }

    let _cleaned_dir = if args.decompiled {
        Some(prepare_cleaned_c_sources(&args.rootfs)?)
    } else {
        None
    };
    let source_dir = _cleaned_dir
        .as_ref()
        .map(|dir| dir.path())
        .unwrap_or(&args.rootfs);

    let retained_cpg = args.cpg.is_some();
    let (_cpg_temp, cpg_path) = if let Some(path) = &args.cpg {
        (None, path.clone())
    } else {
        let temp = tempfile::Builder::new().prefix("fat-audit-c-").tempdir()?;
        let path = temp.path().join("sources.cpg.bin");
        (Some(temp), path)
    };

    let output = fat_taint::proof::cpg::analyze_command_injection(
        source_dir,
        &cpg_path,
        &args.primary_source,
        &args.secondary_source,
    )?;

    if args.json {
        let cpg_value = if retained_cpg {
            serde_json::json!(cpg_path.display().to_string())
        } else {
            serde_json::Value::Null
        };
        let report = serde_json::json!({
            "schema_version": "fat.c-cpg-audit.v1",
            "rootfs": args.rootfs.display().to_string(),
            "decompiled": args.decompiled,
            "primary_sources": args.primary_source,
            "secondary_sources": args.secondary_source,
            "cpg": cpg_value,
            "cpg_retained": retained_cpg,
            "query_output": output,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if retained_cpg {
            eprintln!("CPG: {}", cpg_path.display());
        } else {
            eprintln!("CPG: temporary (not retained; pass --cpg <path> to keep it)");
        }
        print!("{output}");
        if !output.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

/// Copy `.c` files into a visible temporary tree, applying the decompiled-C
/// cleanup that c2cpg needs (`sym.*`, `_reloc.*`, undefined types). c2cpg
/// ignores dot-prefixed directories, so the temporary directory must not use
/// tempfile's default hidden prefix.
fn prepare_cleaned_c_sources(root: &Path) -> DynResult<tempfile::TempDir> {
    let temp = tempfile::Builder::new()
        .prefix("fat-audit-c-clean-")
        .tempdir()?;
    let mut count = 0usize;
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("c") {
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(path);
        let destination = temp.path().join(relative);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = std::fs::read_to_string(path)?;
        std::fs::write(destination, clean_source(&content))?;
        count += 1;
    }
    if count == 0 {
        return Err(format!("no .c files found under {}", root.display()).into());
    }
    Ok(temp)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_cleaned_c_sources_copies_and_rewrites_r2_symbols() {
        let source = tempfile::Builder::new()
            .prefix("fat-c-src-")
            .tempdir()
            .unwrap();
        let raw = "int sym.vuln(int32_t arg1) { return (*_reloc.system)(arg1); }\n";
        std::fs::write(source.path().join("sample.c"), raw).unwrap();
        std::fs::write(source.path().join("notes.txt"), "ignored").unwrap();

        let cleaned = prepare_cleaned_c_sources(source.path()).unwrap();
        assert!(
            !cleaned
                .path()
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .starts_with('.'),
            "c2cpg skips dot-prefixed directories: {}",
            cleaned.path().display()
        );
        assert!(!cleaned.path().join("notes.txt").exists());
        let output = std::fs::read_to_string(cleaned.path().join("sample.c")).unwrap();
        assert!(output.contains("int sym_vuln("), "{output}");
        assert!(output.contains("system(arg1)"), "{output}");
        assert!(!output.contains("_reloc"), "{output}");
        // The input tree is never mutated.
        assert_eq!(
            std::fs::read_to_string(source.path().join("sample.c")).unwrap(),
            raw
        );
    }
}
