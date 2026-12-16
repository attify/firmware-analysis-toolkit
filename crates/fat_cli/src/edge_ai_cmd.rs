use crate::{
    report::Report,
    terminal_text::{escape_controls, file_label},
    DynResult,
};
use clap::{Args, Subcommand, ValueEnum};
use fat_analyze::edge_ai::{self, Artifact, EdgeAiFormat, Input, Inventory, Kind};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Subcommand)]
pub enum EdgeAiCommand {
    /// Inventory models, companions, references and coverage.
    Scan(EdgeAiScanArgs),
    /// Compare model and descriptor contents by logical path.
    Diff {
        /// Earlier file, directory or FAT project.
        before: PathBuf,
        /// Later file, directory or FAT project.
        after: PathBuf,
        #[arg(long)]
        json: bool,
        /// Include unchanged rows and individual changed values in text output.
        #[arg(long)]
        details: bool,
    },
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Schema {
    V1,
    V2,
}
#[derive(Debug, Clone, Args)]
#[command(group(clap::ArgGroup::new("input").args(["file","rootfs","project"]).required(true)))]
pub struct EdgeAiScanArgs {
    /// Extracted filesystem or model corpus.
    #[arg(long)]
    rootfs: Option<PathBuf>,
    /// Standalone model, raw firmware or ELF.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Read the original and all saved extractions without changing the project.
    #[arg(long)]
    project: Option<PathBuf>,
    #[arg(long,value_delimiter=',',value_name="FORMAT",help=format!("Filter formats: {}",EdgeAiFormat::names()))]
    format: Vec<EdgeAiFormat>,
    /// Additional vendor library filename hints.
    #[arg(long,value_parser=["novatek","hikvision"])]
    profile: Option<String>,
    /// Show individual locations, linked files and tensor details.
    #[arg(long)]
    details: bool,
    /// Emit the legacy finding list or typed v2 inventory.
    #[arg(long)]
    json: bool,
    /// JSON schema. Use v2 for tensor arrays, locations and member evidence.
    #[arg(long, value_enum, default_value = "v1")]
    schema: Schema,
}

fn auto(path: &Path) -> Input<'_> {
    if path.is_file() {
        Input::File(path)
    } else if path.join("project.json").is_file() && path.join("input").is_dir() {
        Input::Project(path)
    } else {
        Input::Directory(path)
    }
}

pub fn run(cmd: EdgeAiCommand) -> DynResult<()> {
    match cmd {
        EdgeAiCommand::Scan(args) => {
            let input = match (&args.file, &args.project, &args.rootfs) {
                (Some(p), _, _) => Input::File(p),
                (_, Some(p), _) => Input::Project(p),
                (_, _, Some(p)) => Input::Directory(p),
                _ => return Err("specify one input".into()),
            };
            let inventory =
                edge_ai::scan_with_profile(input, &args.format, args.profile.as_deref())?;
            if args.json {
                let data = match args.schema {
                    Schema::V1 => serde_json::to_string_pretty(&inventory.legacy())?,
                    Schema::V2 => serde_json::to_string_pretty(&inventory)?,
                };
                println!("{data}");
            } else {
                println!("{}", render(&inventory, args.details));
            }
        }
        EdgeAiCommand::Diff {
            before,
            after,
            json,
            details,
        } => {
            let left = edge_ai::scan(auto(&before), &[])?;
            let right = edge_ai::scan(auto(&after), &[])?;
            let changes = edge_ai::compare::changes(&left, &right);
            if json {
                return crate::print_json(
                    &serde_json::json!({"schema_version":"edge-ai-diff/v1","before":left.root,"after":right.root,
                    "before_coverage":left.coverage,"after_coverage":right.coverage,"changes":changes}),
                );
            }
            let mut report = Report::new("Edge AI comparison");
            report.kv("Before", left.root);
            report.kv("After", right.root);
            if left.coverage.incomplete || right.coverage.incomplete {
                report.text("Partial coverage. An unmatched path may be uninspected.")
            }
            let label = |v| {
                match v {
                    Some(true) => "changed",
                    Some(false) => "same",
                    None => "—",
                }
                .to_string()
            };
            let rows = changes
                .iter()
                .filter(|c| details || c.status != "unchanged")
                .map(|c| {
                    vec![
                        c.path.clone(),
                        c.status.into(),
                        label(c.content_changed),
                        label(c.descriptor_changed),
                        label(c.io_changed),
                    ]
                })
                .collect::<Vec<_>>();
            if rows.is_empty() {
                report.empty("No differences among compared artifacts")
            } else {
                report.table(&["Path", "Result", "Bytes", "Companion", "I/O"], &rows)
            }
            if details {
                for change in changes.iter().filter(|c| c.status == "changed") {
                    render_change(&mut report, change);
                }
            }
            println!("{}", report.finish());
        }
    }
    Ok(())
}

fn render_change(r: &mut Report, c: &edge_ai::compare::Change) {
    let (Some(before), Some(after)) = (&c.before, &c.after) else {
        return;
    };
    let (a, b) = (&before[0], &after[0]);
    r.section(&c.path);
    let mut field = |name: &str, x: &serde_json::Value, y: &serde_json::Value| {
        if x != y {
            r.kv(name, format!("{x} → {y}"))
        }
    };
    for key in ["bytes", "mcif_records", "descriptor"] {
        field(key, &a[key], &b[key]);
    }
    for key in ["input_width", "input_height", "class_ids", "class_labels"] {
        field(key, &a["declared"][key], &b["declared"][key]);
    }
    for side in ["inputs", "outputs"] {
        let old = &a["io"][side];
        let new = &b["io"][side];
        let len = |v: &serde_json::Value| v.as_array().map_or(0, Vec::len);
        for i in 0..len(old).max(len(new)) {
            for key in ["name", "shape", "dtype", "type_code", "scale", "zero_point"] {
                field(&format!("{side}[{i}] {key}"), &old[i][key], &new[i][key]);
            }
        }
    }
    field("SHA-256", &a["sha256"], &b["sha256"]);
}

fn render(inv: &Inventory, details: bool) -> String {
    let mut r = Report::new("Edge AI inventory");
    r.kv("Input", escape_controls(&inv.root));
    r.kv(
        "Formats",
        inv.formats
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    r.kv(
        "Scanned",
        format!(
            "{} file{} · {} bytes",
            inv.coverage.files,
            if inv.coverage.files == 1 { "" } else { "s" },
            inv.coverage.bytes
        ),
    );
    r.kv(
        "Models",
        format!(
            "{} · {} location{}",
            inv.model_count,
            inv.model_occurrences,
            if inv.model_occurrences == 1 { "" } else { "s" }
        ),
    );
    for (kind, n) in &inv.counts {
        match kind.as_str() {
            "model" => continue,
            "reference" => {
                let mut parts = vec![format!("{n} total")];
                for (status, label) in [
                    ("linked", "linked"),
                    ("linked-elsewhere", "linked in another tree"),
                    ("file-present", "file only"),
                    ("unresolved", "unresolved"),
                ] {
                    let count = inv
                        .artifacts
                        .iter()
                        .filter(|a| {
                            a.kind == Kind::Reference
                                && a.metadata.get("status").is_some_and(|s| s == status)
                        })
                        .count();
                    if count > 0 {
                        parts.push(format!("{count} {label}"));
                    }
                }
                r.kv("References", parts.join(" · "));
            }
            "blocked" => r.kv(
                "Blocked",
                format!(
                    "{n} encrypted ZIP member{} · contents unknown",
                    if *n == 1 { "" } else { "s" }
                ),
            ),
            _ => r.kv(kind, n.to_string()),
        }
    }
    if inv.coverage.incomplete {
        r.kv("Coverage", "Incomplete");
        for issue in inv
            .coverage
            .issues
            .iter()
            .take(if details { 128 } else { 3 })
        {
            let path = if details {
                &issue.path
            } else {
                file_label(&issue.path)
            };
            r.text(format!(
                "{} · {}",
                escape_controls(path),
                escape_controls(&issue.reason)
            ))
        }
    } else if inv.artifacts.is_empty() {
        r.empty("No supported model structure matched the inspected bytes");
    }
    let rows = inv
        .artifacts
        .iter()
        .filter(|a| details || !matches!(a.kind, Kind::ArchiveMember | Kind::Descriptor))
        .map(|a| {
            let p = &a.locations[0];
            let mut name = display_path(p.member.as_deref().unwrap_or(&p.logical_path));
            if inv.coverage.files == 1 && p.member.is_none() && p.offset != 0 {
                name = format!("{:#x}", p.offset);
            } else if p.offset != 0 {
                name.push_str(&format!(" @ {:#x}", p.offset))
            }
            if a.locations.len() > 1 {
                name.push_str(&format!(" ({} copies)", a.locations.len()))
            }
            vec![
                a.kind_name(),
                a.format.map(|f| f.to_string()).unwrap_or_default(),
                name,
                summary(a),
            ]
        })
        .collect::<Vec<_>>();
    if !rows.is_empty() {
        r.section("Artifacts");
        r.table(&["Kind", "Format", "Location", "Evidence"], &rows)
    }
    if details {
        for a in &inv.artifacts {
            r.section(&format!(
                "{} · {}",
                a.label(),
                escape_controls(&a.locations[0].logical_path)
            ));
            for l in &a.locations {
                r.kv(
                    "Source",
                    format!(
                        "{} @ {:#x} ({})",
                        escape_controls(&l.path),
                        l.offset,
                        escape_controls(l.extent.as_deref().unwrap_or(&l.basis))
                    ),
                )
            }
            if let Some(hash) = &a.sha256 {
                r.kv("SHA-256", hash)
            }
            if let Some(size) = a.size_bytes {
                r.kv("Bytes", size.to_string())
            }
            if a.kind == Kind::Reference {
                for (key, label) in [
                    ("reference", "Reference"),
                    ("status", "Status"),
                    ("linked_path", "Linked path"),
                    ("linked_sha256", "Linked SHA-256"),
                    ("match", "Match"),
                    ("matched_path", "Matched path"),
                    ("matched_count", "Matched files"),
                ] {
                    if let Some(value) = a.metadata.get(key) {
                        r.kv(label, escape_controls(value))
                    }
                }
                if let Some(n) = a.metadata.get("ambiguous") {
                    r.kv("Ambiguous", format!("{n} candidates"))
                }
            }
            render_details(&mut r, a);
        }
    }
    r.finish()
}

fn display_path(path: &str) -> String {
    let path = escape_controls(path);
    // Keep the filename intact when the path wraps in a narrow table cell.
    if path.len() > 24
        && let Some((dir, name)) = path.rsplit_once('/')
    {
        return format!("{dir}/\n{name}");
    }
    path
}

fn summary(a: &Artifact) -> String {
    if a.kind == Kind::Reference
        && let Some(path) = a.metadata.get("reference")
    {
        let status = match a.metadata.get("status").map(String::as_str) {
            Some("file-present") if a.metadata.get("match").is_some_and(|v| v == "filename") => {
                "filename only"
            }
            Some(s) => s,
            None => "unresolved",
        };
        return format!("{} · {}", display_path(path), escape_controls(status));
    }
    if a.kind == Kind::Blocked {
        return "Encrypted ZIP member".into();
    }
    let mut fields = Vec::new();
    if let Some(n) = a
        .metadata
        .get("minimum_bytes")
        .filter(|_| a.size_bytes.is_none())
    {
        fields.push(format!("≥ {n} bytes"));
    }
    if let Some(t) = a.metadata.get("input_types") {
        fields.push(t.clone())
    }
    for (key, label) in [
        ("input_shape", "input"),
        ("input_shapes", "input"),
        ("output_types", ""),
        ("output_shapes", "output"),
        ("output_count", "outputs"),
        ("operator_count", "main ops"),
        ("matched_pattern", "name"),
        ("variant", ""),
        ("version", "version"),
        ("companion_status", ""),
    ] {
        if a.format == Some(EdgeAiFormat::Ai3) && key == "input_shapes" {
            let shape = &a.details["inputs"][0]["shape"];
            fields.push(format!("input {} × {}", shape[0], shape[1]));
            continue;
        }
        if a.format == Some(EdgeAiFormat::Ai3)
            && key == "output_count"
            && a.details["outputs"]
                .as_array()
                .is_some_and(|v| v.len() == 1)
        {
            let dims = &a.details["outputs"][0]["shape"];
            if dims[0] == 1 && dims[1] == 1 && dims[3] == 1 && dims[4] == 1 {
                fields.push(format!("{} output values", dims[2]));
                continue;
            }
        }
        if let Some(s) = a.metadata.get(key) {
            fields.push(format!("{label} {s}").trim().to_owned())
        }
    }
    if let Some(role) = a.details["role"].as_str() {
        fields.push(role.into())
    }
    if fields.is_empty()
        && let Some(n) = a.size_bytes
    {
        fields.push(format!("{n} bytes"))
    }
    escape_controls(&fields.join(" · "))
}

fn render_details(r: &mut Report, a: &Artifact) {
    let m = &a.details;
    if let Some(links) = m["links"].as_array() {
        for link in links {
            r.kv(
                &escape_controls(link["file"].as_str().unwrap_or("file")),
                link["status"].as_str().unwrap_or("unknown"),
            )
        }
    }
    if let Some(groups) = m["subgraphs"].as_array() {
        for g in groups {
            r.kv(
                "Subgraph",
                format!(
                    "{} · {} operators · {} tensors",
                    g["name"].as_str().unwrap_or(""),
                    g["operator_count"],
                    g["tensor_count"]
                ),
            );
            render_tensors(r, g);
            if let Some(ops) = g["operations"].as_object() {
                r.kv(
                    "Operations",
                    ops.iter()
                        .map(|(k, v)| format!("{k} × {v}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
            }
        }
    } else {
        render_tensors(r, m)
    }
    for (name, v) in m.as_object().into_iter().flatten() {
        if matches!(
            name.as_str(),
            "inputs" | "outputs" | "subgraphs" | "links" | "files"
        ) || v.is_null()
            || v.as_array().is_some_and(Vec::is_empty)
        {
            continue;
        }
        if let Some(fields) = v.as_object() {
            for (label, x) in fields {
                if x.is_string() || x.is_number() || x.is_boolean() {
                    r.kv(
                        label,
                        x.as_str().map_or_else(|| x.to_string(), str::to_string),
                    );
                }
            }
        } else {
            r.kv(
                name,
                v.as_str().map_or_else(|| v.to_string(), str::to_string),
            );
        }
    }
}

fn render_tensors(r: &mut Report, graph: &serde_json::Value) {
    let mut rows = Vec::new();
    for (k, label) in [("inputs", "In"), ("outputs", "Out")] {
        for t in graph[k].as_array().into_iter().flatten() {
            let mut values = Vec::new();
            for (key, name) in [
                ("scale", "scale"),
                ("zero_point", "zero"),
                ("planes", "planes"),
            ] {
                let v = &t[key];
                if !v.is_null() && !v.as_array().is_some_and(Vec::is_empty) {
                    values.push(format!(
                        "{name} {}",
                        v.as_str().map_or_else(|| v.to_string(), str::to_string)
                    ));
                }
            }
            let dtype = t["dtype"]
                .as_str()
                .map(str::to_string)
                .or_else(|| t["type_code"].as_u64().map(|v| format!("code {v}")))
                .unwrap_or_default();
            rows.push(vec![
                label.to_string(),
                t["name"].as_str().unwrap_or_default().into(),
                dtype,
                t["shape"].to_string(),
                values.join(" · "),
            ]);
        }
    }
    if !rows.is_empty() {
        r.table(&["I/O", "Name", "Type", "Shape", "Parameters"], &rows)
    }
}

pub fn project_inventory(project: &Path) -> DynResult<Inventory> {
    let inventory = edge_ai::scan(Input::Project(project), &[])?;
    let dir = project.join("analysis");
    std::fs::create_dir_all(&dir)?;
    let mut output = tempfile::NamedTempFile::new_in(&dir)?;
    serde_json::to_writer_pretty(output.as_file_mut(), &inventory)?;
    output.persist(dir.join("edge-ai.json"))?;
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_and_blocked_members_have_one_summary_each() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lib.so"),
            b"\x7fELF\0/etc/plugins/face_recognition.bin\0",
        )
        .unwrap();
        let mut inv = edge_ai::scan(Input::Directory(dir.path()), &[]).unwrap();
        inv.artifacts.push(Artifact {
            kind: Kind::Blocked,
            format: None,
            locations: vec![edge_ai::Location {
                member: Some("update.img_enc".into()),
                ..Default::default()
            }],
            size_bytes: None,
            sha256: None,
            metadata: Default::default(),
            details: serde_json::Value::Null,
        });
        inv.counts.insert("blocked".into(), 1);
        let text = render(&inv, false);
        assert!(text.contains("1 unresolved"));
        assert!(text.contains("face_recognition.bin"));
        assert!(text.contains("update.img_enc"));
        assert!(text.contains("contents unknown"));
        assert!(!text.contains("reference:"));
        assert!(!text.contains("blocked:"));
        assert_eq!(inv.model_count, 0);
    }

    #[test]
    fn unresolved_project_does_not_recommend_rescanning_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("input")).unwrap();
        std::fs::write(dir.path().join("project.json"), b"{}").unwrap();
        std::fs::write(dir.path().join("input/update.bin"), b"unknown").unwrap();
        let inv = edge_ai::scan(Input::Project(dir.path()), &[]).unwrap();
        let text = render(&inv, false);
        assert!(text.contains("Incomplete"));
        assert!(!text.contains("--file"));
        assert_eq!(inv.coverage.files, 1);
    }
}
