use super::edge_ai_common;
use super::model_metadata::{metadata, ModelMetadata};
use crate::edge_ai::{scan_edge_ai_root, EdgeAiFormat};
use crate::{Analyzer, NormalizedAnalysisRequest};
use fat_core::finding::Finding;
use fat_plugin_api::{AnalysisResult, PluginDescriptor};
use std::path::Path;
// Known MAGIK magic numbers (little-endian u32 at offset 0)
const MAGIK_MAGICS: &[(u32, &str)] = &[
    (0x08AC, "MAGIK persondet"),
    (0x1D4C, "MAGIK YOLOv5"),
    (0x0428, "MAGIK MNIST"),
];

#[derive(Debug, Clone)]
struct MagikHeader {
    variant: String,
    width: u32,
    height: u32,
    channels: u32,
    num_layers: u32,
    file_size: u64,
}

fn parse_magik_header(data: &[u8]) -> Option<MagikHeader> {
    if data.len() <= 36 {
        return None;
    }

    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let reserved = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if reserved != 0 {
        return None;
    }

    let variant = MAGIK_MAGICS
        .iter()
        .find(|(m, _)| *m == magic)
        .map(|(_, name)| name.to_string())?;

    let _config = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let width = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    let height = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let channels = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let _unknown = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);
    let num_layers = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);
    let header_size = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);

    if !(36..data.len()).contains(&(header_size as usize)) {
        return None;
    }
    if width == 0 || width > 4096 {
        return None;
    }
    if height == 0 || height > 4096 {
        return None;
    }
    if !(1..=4).contains(&channels) {
        return None;
    }
    if num_layers == 0 || num_layers > 1000 {
        return None;
    }

    Some(MagikHeader {
        variant,
        width,
        height,
        channels,
        num_layers,
        file_size: data.len() as u64,
    })
}

pub(crate) fn inspect(data: &[u8]) -> Option<ModelMetadata> {
    let header = parse_magik_header(data)?;
    Some(metadata([
        ("format", "magik".to_string()),
        ("artifact_kind", "model".to_string()),
        ("variant", header.variant),
        (
            "input_shape",
            format!("{}x{}x{}", header.width, header.height, header.channels),
        ),
        ("width", header.width.to_string()),
        ("height", header.height.to_string()),
        ("channels", header.channels.to_string()),
        ("layer_count", header.num_layers.to_string()),
        ("file_size_bytes", header.file_size.to_string()),
    ]))
}

#[derive(Debug, Default)]
pub struct MagikModelAnalyzer;

pub fn scan_rootfs(root: &Path) -> Vec<Finding> {
    scan_edge_ai_root(root, &[EdgeAiFormat::Magik])
        .map(|r| r.findings)
        .unwrap_or_default()
}
impl Analyzer for MagikModelAnalyzer {
    fn descriptor(&self) -> PluginDescriptor {
        edge_ai_common::descriptor("magik-model", "Magik model scanner")
    }
    fn analyze(&self, request: &NormalizedAnalysisRequest) -> AnalysisResult {
        edge_ai_common::project(request, "magik-model")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn elf(extra: &[u8]) -> Vec<u8> {
        let mut bytes = b"\x7fELF".to_vec();
        bytes.extend_from_slice(extra);
        bytes
    }

    fn scan(files: &[(&str, Vec<u8>)]) -> Vec<Finding> {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, bytes) in files {
            fs::write(dir.path().join(name), bytes).expect("write fixture");
        }
        scan_rootfs(dir.path())
    }

    fn library_findings(findings: &[Finding]) -> Vec<&Finding> {
        findings
            .iter()
            .filter(|finding| {
                finding.metadata.get("artifact_kind").map(String::as_str) == Some("filename-match")
            })
            .collect()
    }

    /// The vendor filename table is gone: a file named after one product's AI
    /// library is now just a file, whatever it contains.
    #[test]
    fn a_device_vendor_library_name_produces_no_finding() {
        for name in [
            "libvendoredgeai.so",
            "libvendorAiTxx.so",
            "libjzdl.so",
            "libvenus.so",
        ] {
            let findings = scan(&[(name, elf(&[0u8; 64]))]);
            assert!(
                library_findings(&findings).is_empty(),
                "{name} produced a finding from its name"
            );
        }
    }

    /// The control the review asked for: same name, no content. An empty file
    /// carrying a runtime library's name is not a runtime library.
    #[test]
    fn an_empty_file_with_a_runtime_library_name_produces_no_finding() {
        let findings = scan(&[("libtflite.so", Vec::new())]);
        assert!(library_findings(&findings).is_empty(), "{findings:?}");

        let findings = scan(&[("libtflite.so", b"not an elf at all".to_vec())]);
        assert!(library_findings(&findings).is_empty(), "{findings:?}");
    }

    /// A matching name on a real ELF is reported as what it is — a filename
    /// match — with no format or runtime identity attached.
    #[test]
    fn a_matching_name_on_an_elf_reports_only_the_observation() {
        let findings = scan(&[("libtflite.so", elf(&[0u8; 64]))]);
        let library = library_findings(&findings);
        assert_eq!(library.len(), 1, "{findings:?}");

        let finding = library[0];
        assert_eq!(
            finding.metadata.get("matched_pattern").map(String::as_str),
            Some("libtflite")
        );
        assert!(
            !finding.metadata.contains_key("format"),
            "a filename match claimed a model format: {:?}",
            finding.metadata
        );
        assert!(
            !finding.metadata.contains_key("runtime"),
            "a filename match claimed a runtime identity: {:?}",
            finding.metadata
        );
        assert!(
            finding.title.contains("filename matches"),
            "{}",
            finding.title
        );
    }

    /// Parsed-format detection is untouched: a real MAGIK header still yields
    /// the format claim and its parsed fields.
    #[test]
    fn an_actual_magik_header_still_reports_the_parsed_format() {
        let mut model = Vec::new();
        for word in [0x08ACu32, 0, 0, 320, 240, 3, 0, 6, 36] {
            model.extend_from_slice(&word.to_le_bytes());
        }
        model.extend_from_slice(&[0u8; 64]);

        let findings = scan(&[("persondet.bin", model)]);
        let model_finding = findings
            .iter()
            .find(|finding| {
                finding.metadata.get("artifact_kind").map(String::as_str) == Some("model")
            })
            .expect("parsed MAGIK finding");
        assert_eq!(
            model_finding.metadata.get("format").map(String::as_str),
            Some("magik")
        );
        assert_eq!(
            model_finding
                .metadata
                .get("input_shape")
                .map(String::as_str),
            Some("320x240x3")
        );
    }
}
