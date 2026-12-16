//! One static inventory for single files, extracted trees and FAT projects.
pub mod compare;
mod discovery;
mod flatbuffer;
mod inspect;
mod links;
mod novatek;
mod tflite;

pub use discovery::{identify_models, scan, scan_with_profile, Input};
use fat_core::finding::{Finding, FindingSeverity, FindingSubject};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, path::Path, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeAiFormat {
    Magik,
    Tflite,
    Onnx,
    Dlc,
    Nvtm,
    Ai3,
    Novatek,
    Hikvision,
}
use EdgeAiFormat::*;
const FORMATS: &[(EdgeAiFormat, &[&str])] = &[
    (Magik, &["magik", "jzdl", "venus"]),
    (Tflite, &["tflite", "tensorflow-lite", "tensorflowlite"]),
    (Onnx, &["onnx"]),
    (Dlc, &["dlc", "snpe", "qnn", "qualcomm-dlc"]),
    (Nvtm, &["nvtm"]),
    (Ai3, &["ai3", "nvt3", "nvt3begi"]),
    (Novatek, &["novatek", "ppvd"]),
    (Hikvision, &["hikvision", "dfr", "fd"]),
];
impl EdgeAiFormat {
    pub fn all() -> Vec<Self> {
        FORMATS.iter().map(|t| t.0).collect()
    }
    pub fn names() -> String {
        FORMATS
            .iter()
            .map(|t| t.1.join("/"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}
impl fmt::Display for EdgeAiFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(FORMATS.iter().find(|t| t.0 == *self).ok_or(fmt::Error)?.1[0])
    }
}
impl FromStr for EdgeAiFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        FORMATS
            .iter()
            .find(|t| t.1.iter().any(|a| s.trim().eq_ignore_ascii_case(a)))
            .map(|t| t.0)
            .ok_or_else(|| {
                format!(
                    "unknown Edge AI format '{s}', expected one of {}",
                    Self::names()
                )
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Model,
    Opaque,
    Component,
    Descriptor,
    Reference,
    FilenameMatch,
    Candidate,
    Archive,
    ArchiveMember,
    Blocked,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Location {
    pub path: String,
    pub logical_path: String,
    pub carrier_bytes: u64,
    pub offset: u64,
    pub basis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// IDs in the project's extraction manifest, outermost container first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extraction_chain: Vec<usize>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub kind: Kind,
    pub format: Option<EdgeAiFormat>,
    pub locations: Vec<Location>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub details: Value,
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
impl Artifact {
    fn new(loc: &Location, kind: Kind, format: Option<EdgeAiFormat>, details: Value) -> Self {
        Self {
            kind,
            format,
            locations: vec![loc.clone()],
            size_bytes: None,
            sha256: None,
            metadata: BTreeMap::new(),
            details,
        }
    }
    fn exact(mut self, bytes: &[u8]) -> Self {
        self.sha256 = Some(digest(bytes));
        self.size_bytes = Some(bytes.len() as u64);
        self
    }
    pub fn label(&self) -> String {
        self.format
            .map(|f| f.to_string())
            .unwrap_or_else(|| "edge-ai".into())
    }
    pub fn kind_name(&self) -> String {
        serde_json::to_value(self.kind)
            .unwrap()
            .as_str()
            .unwrap()
            .into()
    }
    fn finding(&self) -> Finding {
        let loc = &self.locations[0];
        let kind = self.kind_name();
        let plugin = self
            .format
            .map(|f| format!("{f}-model"))
            .unwrap_or_else(|| "edge-ai".to_string());
        let key = digest(
            format!(
                "{kind}\0{}\0{}\0{:?}\0{}",
                loc.path,
                loc.offset,
                loc.member,
                self.metadata.get("reference").map_or("", String::as_str)
            )
            .as_bytes(),
        );
        let mut m = self.metadata.clone();
        m.insert("artifact_kind".into(), kind.clone());
        m.insert("offset".into(), loc.offset.to_string());
        m.insert("offset_basis".into(), loc.basis.clone());
        m.insert("carrier_size_bytes".into(), loc.carrier_bytes.to_string());
        m.insert("occurrences".into(), self.locations.len().to_string());
        if let Some(fmt) = self.format {
            m.insert("format".into(), fmt.to_string());
        }
        if let Some(size) = self.size_bytes {
            m.insert("file_size_bytes".into(), size.to_string());
        }
        if let Some(hash) = &self.sha256 {
            m.insert("sha256".into(), hash.clone());
        }
        if let Some(path) = &loc.member {
            m.insert("member".into(), path.clone());
        }
        let title = if self.kind == Kind::FilenameMatch {
            format!("ELF filename matches {}", m["matched_pattern"])
        } else {
            format!("{} {kind} at {:#x}", self.label(), loc.offset)
        };
        Finding::new(
            format!("{plugin}-{}", &key[..24]),
            title,
            FindingSeverity::Info,
            FindingSubject::File {
                rel_path: loc.path.clone(),
            },
        )
        .with_plugin_id(plugin)
        .with_metadata(m)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub files: usize,
    pub bytes: u64,
    pub skipped_links: usize,
    pub unrecognized_files: usize,
    pub incomplete: bool,
    pub issues: Vec<Issue>,
    pub omitted_issues: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub path: String,
    pub reason: String,
}
impl Coverage {
    fn issue(&mut self, path: &str, reason: impl Into<String>) {
        self.incomplete = true;
        if self.issues.len() < 128 {
            self.issues.push(Issue {
                path: path.into(),
                reason: reason.into(),
            })
        } else {
            self.omitted_issues += 1
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub schema_version: String,
    pub root: String,
    pub formats: Vec<EdgeAiFormat>,
    pub model_count: usize,
    pub model_occurrences: usize,
    pub counts: BTreeMap<String, usize>,
    pub coverage: Coverage,
    pub artifacts: Vec<Artifact>,
}
impl Inventory {
    pub fn findings(&self) -> Vec<Finding> {
        self.artifacts.iter().map(Artifact::finding).collect()
    }
    pub fn legacy(&self) -> EdgeAiScanReport {
        let findings = self.findings();
        EdgeAiScanReport {
            schema_version: "edge-ai-scan/v1".into(),
            root: self.root.clone(),
            formats: self.formats.clone(),
            finding_count: findings.len(),
            findings,
            model_count: self.model_count,
            model_occurrences: self.model_occurrences,
            counts: self.counts.clone(),
            coverage: self.coverage.clone(),
        }
    }
    fn finish(&mut self) {
        // Keep paths, including duplicate engine recoveries. Only exact content
        // with the same interpretation is eligible for merging.
        let mut seen = BTreeMap::<_, usize>::new();
        let mut models = std::collections::BTreeSet::new();
        let mut artifacts = std::mem::take(&mut self.artifacts);
        // A raw graph has a verified prefix, not a known object boundary.
        // Prefer an exact object when its whole hash matches that prefix.
        artifacts.sort_by_key(|a| a.sha256.is_none());
        for mut item in artifacts {
            if item.kind == Kind::Model {
                self.model_occurrences += 1
            }
            if let Some(hash) = item
                .sha256
                .as_ref()
                .or_else(|| item.metadata.get("referenced_sha256"))
            {
                if item.kind == Kind::Model {
                    models.insert((item.label(), hash.clone()));
                }
                let key = (
                    item.kind_name(),
                    item.label(),
                    hash.clone(),
                    item.metadata.get("companion_sha256").cloned(),
                    item.details.get("links").map(Value::to_string),
                    item.metadata.get("status").cloned(),
                    (item.kind == Kind::Reference).then(|| {
                        (
                            item.locations[0].logical_path.clone(),
                            item.metadata.get("linked_sha256").cloned(),
                        )
                    }),
                );
                if let Some(&idx) = seen.get(&key) {
                    self.artifacts[idx].locations.append(&mut item.locations);
                    continue;
                }
                seen.insert(key, self.artifacts.len());
            }
            *self.counts.entry(item.kind_name()).or_default() += 1;
            self.artifacts.push(item);
        }
        self.model_count = models.len();
        if !models.is_empty() {
            self.counts.insert("model".into(), models.len());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeAiScanReport {
    pub schema_version: String,
    pub root: String,
    pub formats: Vec<EdgeAiFormat>,
    pub finding_count: usize,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub model_count: usize,
    #[serde(default)]
    pub model_occurrences: usize,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub coverage: Coverage,
}
pub fn scan_edge_ai_root(
    root: &Path,
    formats: &[EdgeAiFormat],
) -> anyhow::Result<EdgeAiScanReport> {
    Ok(scan(Input::Directory(root), formats)?.legacy())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scan_does_not_identify_runtimes_from_non_elf_filenames() {
        let dir = tempfile::tempdir().unwrap();
        for contents in [b"".as_slice(), b"not an ELF", b"\x7fEL"] {
            for name in [
                "libonnxruntime.so",
                "libSNPE.so",
                "libtflite.so",
                "libncnn.so",
            ] {
                std::fs::write(dir.path().join(name), contents).unwrap();
            }
            let report = scan_edge_ai_root(dir.path(), &[]).unwrap();
            assert!(report.findings.is_empty(), "{report:#?}");
        }
    }

    #[test]
    fn default_scan_labels_elf_library_names_as_filename_evidence_only() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "libonnxruntime.so",
            "libSNPE.so",
            "libtflite.so",
            "libncnn.so",
        ] {
            std::fs::write(dir.path().join(name), b"\x7fELF").unwrap();
        }
        let report = scan_edge_ai_root(dir.path(), &[]).unwrap();
        assert_eq!(report.model_count, 0);
        assert_eq!(report.finding_count, 4);
        assert!(report
            .findings
            .iter()
            .all(|f| f.plugin_id.as_deref() == Some("edge-ai")));
        for finding in &report.findings {
            assert_eq!(
                finding.metadata.get("artifact_kind").map(String::as_str),
                Some("filename-match")
            );
            assert!(
                !finding.metadata.contains_key("format"),
                "filename asserted a format: {finding:?}"
            );
            assert!(
                !finding.metadata.contains_key("runtime"),
                "filename asserted a runtime: {finding:?}"
            );
            assert_eq!(
                finding.metadata.get("evidence").map(String::as_str),
                Some("filename and ELF magic")
            );
            assert!(finding.metadata.contains_key("matched_pattern"));
        }
    }
}
