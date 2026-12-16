use super::*;
use anyhow::{bail, Context, Result};
use fat_extract::{pipeline::ArtifactStatus, ExtractionManifest};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use walkdir::WalkDir;

const FILE_LIMIT: u64 = 256 * 1024 * 1024;
const TOTAL_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const FILES: usize = 100_000;
const ARTIFACTS: usize = 8192;

#[derive(Clone, Copy)]
pub enum Input<'a> {
    File(&'a Path),
    Directory(&'a Path),
    Project(&'a Path),
}

pub fn scan(input: Input<'_>, formats: &[EdgeAiFormat]) -> Result<Inventory> {
    scan_with_profile(input, formats, None)
}

pub fn scan_with_profile(
    input: Input<'_>,
    formats: &[EdgeAiFormat],
    profile: Option<&str>,
) -> Result<Inventory> {
    let path = match input {
        Input::File(p) | Input::Directory(p) | Input::Project(p) => p,
    };
    let root = path
        .canonicalize()
        .with_context(|| format!("cannot open {}", path.display()))?;
    let mut report = empty_inventory(path, formats);
    let mut parents = BTreeMap::new();
    let mut outputs_by_path = BTreeMap::new();
    let mut archives = ArchiveCoverage::default();
    let mut trees = Vec::new();
    let mut roots = Vec::new();
    let mut base = root.clone();
    match input {
        Input::File(_) => {
            if !root.is_file() {
                bail!("expected a regular file: {}", path.display())
            }
            base.pop();
            roots.push(root.clone());
        }
        Input::Directory(_) => {
            if !root.is_dir() {
                bail!("rootfs path is not a directory: {}", path.display())
            }
            roots.push(root.clone());
        }
        Input::Project(_) => {
            let original = root.join("input");
            if !original.is_dir() || !root.join("project.json").is_file() {
                bail!("expected a FAT project: {}", path.display())
            }
            roots.push(original);
            let outputs = root.join("work/extractions");
            let manifest_path = root.join("work/extraction-manifest.json");
            if root.join("work").is_symlink() || manifest_path.is_symlink() {
                bail!("project work path must not be a symbolic link")
            }
            if manifest_path.is_file() {
                let m: ExtractionManifest =
                    serde_json::from_reader(File::open(&manifest_path)?.take(32 << 20))?;
                if m.recovery_status.as_deref() == Some("partial") {
                    report
                        .coverage
                        .issue("work/extractions", "partial firmware recovery");
                }
                for record in &m.artifacts {
                    parents.insert(record.id, record.parent);
                    if let Some(output) = &record.output {
                        outputs_by_path.insert(root.join(output), record.id);
                        if record.status == ArtifactStatus::Recovered
                            && record.offset == 0
                            && matches!(record.format.as_str(), "tar" | "zip")
                        {
                            archives
                                .recovered
                                .insert(root.join(&record.source), root.join(output));
                        }
                    }
                    if record.status != ArtifactStatus::Recovered {
                        report.coverage.issue(
                            &record.source.to_string_lossy(),
                            format!(
                                "{} at {:#x}: {}",
                                record.format,
                                record.offset,
                                record.detail.as_deref().unwrap_or("unresolved")
                            ),
                        );
                    }
                }
                for (p, role) in m
                    .filesystem_trees
                    .into_iter()
                    .map(|t| (t.path, t.role))
                    .chain(m.rootfs_path.into_iter().map(|p| (p, "rootfs".to_string())))
                {
                    let resolved = root.join(p);
                    if !resolved.starts_with(&outputs)
                        || resolved
                            .components()
                            .any(|x| x == std::path::Component::ParentDir)
                    {
                        report
                            .coverage
                            .issue("work/extractions", "unusable manifest tree path");
                    } else {
                        trees.push((resolved, role));
                    }
                }
                trees.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
            } else {
                report.coverage.issue(
                    "work/extraction-manifest.json",
                    "no saved extraction manifest",
                );
            }
            if outputs.is_dir() {
                roots.push(outputs)
            } else if !trees.is_empty() {
                report
                    .coverage
                    .issue("work/extractions", "missing extraction directory")
            }
        }
    }
    let mut inspected = links::ObservedFiles::default();
    let mut missing = trees
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<BTreeSet<_>>();
    let mut entries = 0;
    'roots: for candidate in roots {
        if candidate.is_symlink() {
            report.coverage.issue(
                &candidate.display().to_string(),
                "skipped linked project input",
            );
            continue;
        }
        for entry in WalkDir::new(&candidate)
            .follow_links(false)
            .follow_root_links(false)
            .sort_by_file_name()
        {
            entries += 1;
            if entries > FILES || report.artifacts.len() >= ARTIFACTS {
                report
                    .coverage
                    .issue(".", "entry or finding budget exceeded");
                break 'roots;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    report.coverage.issue(".", e.to_string());
                    continue;
                }
            };
            let file = entry.path();
            if entry.file_type().is_symlink() {
                report.coverage.skipped_links += 1;
                continue;
            }
            if entry.file_type().is_dir() {
                missing.remove(file);
                if outputs_by_path.contains_key(file) {
                    archives.visited.insert(file.to_owned());
                }
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = file.strip_prefix(&base)?;
            let path = rel.to_string_lossy().into_owned();
            let tree = trees.iter().find(|(p, _)| file.starts_with(p));
            let logical = tree
                .and_then(|(p, _)| file.strip_prefix(p).ok())
                .unwrap_or(rel);
            let mut location = Location {
                logical_path: logical.to_string_lossy().into_owned(),
                path: path.clone(),
                tree: tree.map(|(_, r)| r.clone()),
                engine: rel
                    .strip_prefix("work/extractions")
                    .ok()
                    .and_then(|s| s.iter().next())
                    .map(|s| s.to_string_lossy().into_owned()),
                basis: "file".into(),
                ..Location::default()
            };
            if let Some(&id) = file.ancestors().find_map(|p| outputs_by_path.get(p)) {
                let mut next = Some(id);
                while let Some(id) = next {
                    if location.extraction_chain.len() >= 64
                        || location.extraction_chain.contains(&id)
                    {
                        report
                            .coverage
                            .issue(&path, "invalid or excessive extraction ancestry");
                        break;
                    }
                    location.extraction_chain.push(id);
                    next = parents.get(&id).copied().flatten();
                }
                location.extraction_chain.reverse();
            }
            let before = report.artifacts.len();
            if let Err(err) = read_input(file, &mut location, &mut report, profile, &mut archives) {
                report.coverage.issue(&path, err.to_string());
            } else {
                inspected.observe(location.path.clone(), location.logical_path.clone());
                if report.artifacts.len() == before {
                    report.coverage.unrecognized_files += 1
                }
            }
            if report.coverage.bytes >= TOTAL_LIMIT {
                report.coverage.issue(".", "aggregate byte budget reached");
                break 'roots;
            }
        }
    }
    if matches!(input, Input::Project(_)) && trees.is_empty() && report.artifacts.is_empty() {
        report
            .coverage
            .issue("input", "no recognized model or recovered filesystem tree");
    }
    for tree in missing {
        report
            .coverage
            .issue(&tree.display().to_string(), "manifest tree not visited");
    }
    archives.finish(&mut report.coverage);
    links::resolve(&mut report, &inspected);
    report.finish();
    Ok(report)
}

// A TAR or ZIP may also occur as an intermediate file in several engine
// outputs. Count it as covered only when an identical source has a recovered
// extraction record and its destination was visited. Do not walk record paths.
#[derive(Default)]
struct ArchiveCoverage {
    recovered: BTreeMap<PathBuf, PathBuf>,
    visited: BTreeSet<PathBuf>,
    sources: BTreeMap<String, Vec<(PathBuf, String)>>,
}
impl ArchiveCoverage {
    fn finish(self, coverage: &mut Coverage) {
        for copies in self.sources.values() {
            if !copies.iter().any(|(src, _)| {
                self.recovered
                    .get(src)
                    .is_some_and(|dst| self.visited.contains(dst))
            }) {
                coverage.issue(&copies[0].1, "archive members require extraction");
            }
        }
    }
}

fn read_input(
    path: &Path,
    location: &mut Location,
    report: &mut Inventory,
    profile: Option<&str>,
    archives: &mut ArchiveCoverage,
) -> Result<()> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    location.carrier_bytes = size;
    report.coverage.files += 1;
    if size > TOTAL_LIMIT - report.coverage.bytes {
        report.coverage.bytes = TOTAL_LIMIT;
        bail!("aggregate byte limit exceeded")
    }
    report.coverage.bytes += size;
    if size > FILE_LIMIT {
        report
            .coverage
            .issue(&location.path, "large carrier: streamed TFLite search only");
        if report.formats.contains(&Tflite) {
            stream(&mut file, location, report)?
        }
        return Ok(());
    }
    let mut data = Vec::new();
    file.take(size + 1).read_to_end(&mut data)?;
    if data.len() as u64 != size {
        bail!("file size changed during scan")
    }
    let tar = fat_extract::is_tar(&data);
    let zip = data.starts_with(b"PK\x03\x04");
    let previous = report.coverage.issues.len() + report.coverage.omitted_issues;
    if !tar {
        inspect::file(report, location, &data, profile);
    }
    if tar || (zip && previous == report.coverage.issues.len() + report.coverage.omitted_issues) {
        archives
            .sources
            .entry(digest(&data))
            .or_default()
            .push((path.to_owned(), location.path.clone()));
    }
    Ok(())
}

fn stream(file: &mut File, loc: &Location, report: &mut Inventory) -> Result<()> {
    const STEP: u64 = 1024 * 1024;
    let mut chunk = vec![0; STEP as usize + 3];
    let mut pos = 0;
    let mut count = 0;
    while pos < loc.carrier_bytes {
        file.seek(SeekFrom::Start(pos))?;
        let n = (loc.carrier_bytes - pos).min(STEP + 3) as usize;
        file.read_exact(&mut chunk[..n])?;
        for hit in memchr::memmem::find_iter(&chunk[..n], b"TFL3") {
            let Some(start) = (pos + hit as u64).checked_sub(4) else {
                continue;
            };
            count += 1;
            if count > 32 {
                bail!("streamed candidate limit reached")
            }
            file.seek(SeekFrom::Start(start))?;
            let mut bytes = Vec::new();
            let allowance = (TOTAL_LIMIT - report.coverage.bytes).min(32 << 20);
            (&mut *file).take(allowance).read_to_end(&mut bytes)?;
            report.coverage.bytes += bytes.len() as u64;
            inspect::graph(report, loc, &bytes, start, None);
        }
        pos += STEP;
    }
    Ok(())
}

fn empty_inventory(path: &Path, formats: &[EdgeAiFormat]) -> Inventory {
    Inventory {
        schema_version: "edge-ai-scan/v2".into(),
        root: path.display().to_string(),
        formats: EdgeAiFormat::all()
            .into_iter()
            .filter(|f| formats.is_empty() || formats.contains(f))
            .collect(),
        model_count: 0,
        model_occurrences: 0,
        counts: BTreeMap::new(),
        coverage: Coverage::default(),
        artifacts: Vec::new(),
    }
}

/// Compact identification is file-local. It never walks a project or reads a
/// manifest and does not claim absence if the inspection limit is exceeded.
pub fn identify_models(path: &Path, bytes: &[u8]) -> Option<String> {
    if bytes.len() > 64 << 20 || fat_extract::is_tar(bytes) {
        return None;
    }
    let mut inventory = empty_inventory(path, &[]);
    let loc = Location {
        path: path.file_name()?.to_string_lossy().into_owned(),
        basis: "file".to_owned(),
        carrier_bytes: bytes.len() as u64,
        ..Location::default()
    };
    inspect::file(&mut inventory, &loc, bytes, None);
    inventory.finish();
    let formats = inventory
        .artifacts
        .iter()
        .filter(|a| a.kind == Kind::Model)
        .map(Artifact::label)
        .collect::<std::collections::BTreeSet<_>>();
    (inventory.model_count > 0).then(|| {
        format!(
            "Edge AI models: {} ({}){}",
            inventory.model_count,
            formats.into_iter().collect::<Vec<_>>().join(", "),
            if inventory.coverage.incomplete {
                " · partial inspection"
            } else {
                ""
            }
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[cfg(unix)]
    #[test]
    fn symlinks_are_counted_but_never_observed_as_files() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("mot.bin"), b"not a model").unwrap();
        symlink("mot.bin", dir.path().join("fac.bin")).unwrap();
        let report = scan(Input::Directory(dir.path()), &[]).unwrap();
        assert_eq!(report.coverage.skipped_links, 1);
        assert!(report.artifacts.is_empty());
        assert_eq!(report.coverage.unrecognized_files, 1);
    }

    #[test]
    fn stream_visits_a_marker_split_across_chunks_once() {
        let mut file = tempfile::tempfile().unwrap();
        let start = 1024 * 1024 - 6;
        file.seek(SeekFrom::Start(start)).unwrap();
        file.write_all(b"\x08\0\0\0TFL3bad").unwrap();
        let location = Location {
            carrier_bytes: file.metadata().unwrap().len(),
            ..Location::default()
        };
        let mut r = empty_inventory(Path::new("stream"), &[]);
        stream(&mut file, &location, &mut r).unwrap();
        assert_eq!(r.coverage.issues.len(), 1);
        assert!(r.coverage.issues[0].reason.contains(&format!("{start:#x}")));
        assert!(r.artifacts.is_empty());
    }
}
