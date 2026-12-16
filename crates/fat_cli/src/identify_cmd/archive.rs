//! Content-based archive handling for `identify`. Nothing is written to disk:
//! each member is read into a bounded buffer and passed through the regular
//! layout path. Offsets inside a member stay relative to that member.

use super::*;
use std::io::{Cursor, Read};
use zip::result::ZipError;

const MAX_MEMBERS: usize = 64;
const MAX_DEPTH: u32 = 2;
const MAX_BYTES_PER_MEMBER: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DISPLAY_NAME: usize = 128;

/// A container recognized from its bytes, with bounded member inspection.
#[derive(Debug, Clone, Serialize)]
pub struct ArchiveReport {
    pub format: String,
    pub member_count: usize,
    pub inspected_count: usize,
    pub skipped_count: usize,
    pub limits: ArchiveLimits,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_notice: Option<String>,
    pub members: Vec<ArchiveMember>,
}

/// Budget limits shared by inspection and the serialized report.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ArchiveLimits {
    pub max_members: usize,
    pub max_depth: u32,
    pub max_bytes_per_member: u64,
    pub max_total_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_members: MAX_MEMBERS,
            max_depth: MAX_DEPTH,
            max_bytes_per_member: MAX_BYTES_PER_MEMBER,
            max_total_bytes: MAX_TOTAL_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveMember {
    /// Display-safe rendering of the raw member name; never a filesystem path.
    pub name: String,
    pub size: Option<u64>,
    pub compressed_size: Option<u64>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub likely_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_inspected: Option<u64>,
    /// Layout regions with offsets relative to this member.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<ObjectHit>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nested: Option<Box<ArchiveReport>>,
}

/// Member slots and decompressed bytes are shared by every nesting level.
struct Budget {
    limits: ArchiveLimits,
    consumed: u64,
    members_seen: usize,
}

impl Budget {
    fn new(limits: ArchiveLimits) -> Self {
        Self {
            limits,
            consumed: 0,
            members_seen: 0,
        }
    }

    fn remaining(&self) -> u64 {
        self.limits.max_total_bytes.saturating_sub(self.consumed)
    }

    fn charge(&mut self, bytes: u64) {
        self.consumed = self.consumed.saturating_add(bytes);
    }

    fn take_member_slot(&mut self) -> bool {
        if self.members_seen >= self.limits.max_members {
            return false;
        }
        self.members_seen += 1;
        true
    }

    fn allowance(&self) -> u64 {
        self.limits.max_bytes_per_member.min(self.remaining())
    }

    fn overrun_reason(&self, declared: Option<u64>) -> String {
        if declared.is_some_and(|size| size > self.limits.max_bytes_per_member) {
            format!(
                "member exceeds per-member decompression limit ({})",
                render_byte_size(self.limits.max_bytes_per_member)
            )
        } else {
            format!(
                "aggregate decompression limit reached ({})",
                render_byte_size(self.limits.max_total_bytes)
            )
        }
    }
}

pub(super) fn maybe_report(
    path: &Path,
    path_kind: &str,
    bytes: &[u8],
) -> DynResult<Option<IdentifyReport>> {
    let Some(format) = detect_format(bytes) else {
        return Ok(None);
    };
    let mut budget = Budget::new(ArchiveLimits::default());
    let archive = inspect(bytes, format, 0, &mut budget);
    // The single Archive section carries the archive text; repeating the
    // counts in `summary` would present the same information twice.
    Ok(Some(IdentifyReport {
        schema_version: schema_versions::IDENTIFY_REPORT_V1,
        input_path: render_input_path(path),
        path_kind: path_kind.to_string(),
        likely_class: "archive-container".to_string(),
        confidence: "high".to_string(),
        summary: Vec::new(),
        evidence: Vec::new(),
        envelope_label: None,
        envelope: None,
        structure: None,
        mcu: None,
        mcu_diagnostics: None,
        archive: Some(archive),
    }))
}

pub(super) fn detect_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return Some("zip");
    }
    is_tar_header(bytes).then_some("tar")
}

/// Append the one archive section shared by default and detailed text views.
pub(super) fn append_report(
    view: &mut crate::report::Report,
    archive: &ArchiveReport,
    details: bool,
) {
    view.section("Archive");
    view.kv("Format", archive.format.to_ascii_uppercase());
    view.kv(
        "Members",
        format!(
            "{} listed, {} inspected, {} skipped",
            archive.member_count, archive.inspected_count, archive.skipped_count
        ),
    );
    if let Some(error) = archive.parse_error.as_deref() {
        view.kv("Member listing", error);
    }
    if let Some(notice) = archive.limit_notice.as_deref() {
        view.kv("Limit", notice);
    }

    // Recursive rows keep nested members and their skip reasons visible, with
    // paths that make the containing member explicit.
    let mut member_rows = Vec::new();
    collect_member_rows(archive, "", details, &mut member_rows);
    if !member_rows.is_empty() {
        view.table(&["Member", "Size", "Result"], &member_rows);
    }

    let mut findings = Vec::new();
    collect_findings(archive, "", &mut findings);
    if !findings.is_empty() {
        let rows = findings
            .iter()
            .map(|(path, hit)| {
                let size = hit
                    .size
                    .map(render_byte_size)
                    .unwrap_or_else(|| "—".to_string());
                vec![
                    path.clone(),
                    format_label(&hit.format).to_string(),
                    format!("0x{:08X}", hit.offset),
                    byte_size_for_view(&size, details).to_string(),
                ]
            })
            .collect::<Vec<_>>();
        view.table(&["Member", "Format", "Offset in member", "Size"], &rows);
    }
}

fn collect_member_rows(
    report: &ArchiveReport,
    prefix: &str,
    details: bool,
    out: &mut Vec<Vec<String>>,
) {
    for member in &report.members {
        let path = if prefix.is_empty() {
            member.name.clone()
        } else {
            format!("{prefix}/{}", member.name)
        };
        let size = member
            .size
            .map(render_byte_size)
            .unwrap_or_else(|| "—".to_string());
        let result = if let Some(reason) = member.skip_reason.as_deref() {
            format!("skipped: {reason}")
        } else if let Some(nested) = member.nested.as_deref() {
            format!("nested {} archive", nested.format.to_ascii_uppercase())
        } else if member.findings.is_none() {
            "inspected: no layout regions".to_string()
        } else {
            member
                .likely_class
                .clone()
                .unwrap_or_else(|| "inspected".to_string())
        };
        out.push(vec![
            path.clone(),
            byte_size_for_view(&size, details).to_string(),
            result,
        ]);
        if let Some(nested) = member.nested.as_deref() {
            collect_member_rows(nested, &path, details, out);
        }
    }
}

fn collect_findings<'a>(
    report: &'a ArchiveReport,
    prefix: &str,
    out: &mut Vec<(String, &'a ObjectHit)>,
) {
    for member in &report.members {
        let label = if prefix.is_empty() {
            member.name.clone()
        } else {
            format!("{prefix}/{}", member.name)
        };
        if let Some(findings) = member.findings.as_ref() {
            out.extend(findings.iter().map(|hit| (label.clone(), hit)));
        }
        if let Some(nested) = member.nested.as_deref() {
            collect_findings(nested, &label, out);
        }
    }
}

fn is_tar_header(bytes: &[u8]) -> bool {
    let Some(block) = bytes.get(..512) else {
        return false;
    };
    let header = tar::Header::from_byte_slice(block);
    let Ok(expected) = header.cksum() else {
        return false;
    };
    let computed = block
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                32
            } else {
                u32::from(*byte)
            }
        })
        .sum::<u32>();
    expected == computed && expected != 0
}

fn inspect(bytes: &[u8], format: &str, depth: u32, budget: &mut Budget) -> ArchiveReport {
    let limits = budget.limits;
    let mut report = ArchiveReport {
        format: format.to_string(),
        member_count: 0,
        inspected_count: 0,
        skipped_count: 0,
        limits,
        parse_error: None,
        limit_notice: None,
        members: Vec::new(),
    };
    if format == "zip" {
        inspect_zip(bytes, depth, budget, &mut report);
    } else {
        inspect_tar(bytes, depth, budget, &mut report);
    }
    report.member_count = report.members.len();
    report.inspected_count = report
        .members
        .iter()
        .filter(|member| member.status == "inspected")
        .count();
    report.skipped_count = report.member_count - report.inspected_count;
    report
}

fn inspect_zip(bytes: &[u8], depth: u32, budget: &mut Budget, report: &mut ArchiveReport) {
    let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(error) => {
            report.parse_error = Some(safe_text(error.to_string().as_bytes()));
            return;
        }
    };
    let total = archive.len();
    for index in 0..total {
        if !budget.take_member_slot() {
            let notice = if total > budget.limits.max_members {
                format!(
                    "Member listing truncated at {} of {} entries",
                    budget.limits.max_members, total
                )
            } else {
                format!(
                    "Member listing truncated at {} members (shared limit)",
                    budget.limits.max_members
                )
            };
            report.limit_notice = Some(notice);
            break;
        }
        // Raw metadata stays available for entries that cannot be opened for
        // reading (encryption, unsupported formats), so keep their name and
        // declared sizes instead of collapsing them into an anonymous row.
        let (name, size, compressed_size, encrypted) = match archive.by_index_data(index) {
            Ok(raw) => (
                raw.name_raw().to_vec(),
                Some(raw.size()),
                Some(raw.compressed_size()),
                raw.encrypted(),
            ),
            Err(_) => (format!("member #{index}").into_bytes(), None, None, false),
        };
        if encrypted {
            report.members.push(skipped_member(
                &name,
                size,
                compressed_size,
                "encrypted member; inspection skipped",
            ));
            continue;
        }
        let mut entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(error) => {
                let reason = match error {
                    ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED) => {
                        "encrypted member; inspection skipped".to_string()
                    }
                    ZipError::CompressionMethodNotSupported(_) => {
                        "unsupported compression method; inspection skipped".to_string()
                    }
                    _ => format!(
                        "ZIP entry unreadable: {}",
                        safe_text(error.to_string().as_bytes())
                    ),
                };
                report
                    .members
                    .push(skipped_member(&name, size, compressed_size, &reason));
                continue;
            }
        };
        let member = if entry.is_dir() {
            skipped_member(
                &name,
                size,
                compressed_size,
                "directory member; not inspected",
            )
        } else if entry.is_symlink() {
            skipped_member(&name, size, compressed_size, "symlink member; not followed")
        } else {
            inspect_member(&name, size, compressed_size, &mut entry, depth, budget)
        };
        report.members.push(member);
    }
}

fn inspect_tar(bytes: &[u8], depth: u32, budget: &mut Budget, report: &mut ArchiveReport) {
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(error) => {
            report.parse_error = Some(safe_text(error.to_string().as_bytes()));
            return;
        }
    };
    for (index, entry) in entries.enumerate() {
        if !budget.take_member_slot() {
            report.limit_notice = Some(format!(
                "Member listing truncated at {} members (shared limit)",
                budget.limits.max_members
            ));
            break;
        }
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                report.parse_error = Some(format!(
                    "TAR member {index} unreadable: {}",
                    safe_text(error.to_string().as_bytes())
                ));
                break;
            }
        };
        let name = entry.path_bytes().into_owned();
        let size = entry.header().size().ok();
        let kind = entry.header().entry_type();
        let member = if kind.is_dir() {
            skipped_member(&name, size, None, "directory member; not inspected")
        } else if kind.is_symlink() || kind.is_hard_link() {
            skipped_member(&name, size, None, "symlink member; not followed")
        } else if !kind.is_file() {
            skipped_member(&name, size, None, "non-regular member; not inspected")
        } else {
            inspect_member(&name, size, None, &mut entry, depth, budget)
        };
        report.members.push(member);
    }
}

fn skipped_member(
    raw_name: &[u8],
    size: Option<u64>,
    compressed_size: Option<u64>,
    reason: &str,
) -> ArchiveMember {
    let mut member = new_member(raw_name, size, compressed_size);
    skip(&mut member, reason);
    member
}

fn new_member(name: &[u8], size: Option<u64>, compressed_size: Option<u64>) -> ArchiveMember {
    ArchiveMember {
        name: safe_text(name),
        size,
        compressed_size,
        status: "inspected".to_string(),
        skip_reason: None,
        likely_class: None,
        bytes_inspected: None,
        findings: None,
        nested: None,
    }
}

fn skip(member: &mut ArchiveMember, reason: impl Into<String>) {
    member.status = "skipped".to_string();
    member.skip_reason = Some(reason.into());
    member.findings = None;
    member.bytes_inspected = None;
}

/// Reject declared sizes before reading and charge whatever was actually
/// decompressed, including partial reads and overruns.
fn read_bounded<R: Read>(
    reader: &mut R,
    declared: Option<u64>,
    budget: &mut Budget,
) -> Result<Vec<u8>, String> {
    let allowance = budget.allowance();
    if allowance == 0 || declared.is_some_and(|size| size > allowance) {
        return Err(budget.overrun_reason(declared));
    }
    let mut bytes = Vec::new();
    let read = reader.take(allowance + 1).read_to_end(&mut bytes);
    budget.charge(bytes.len() as u64);
    match read {
        Err(error) => Err(format!(
            "member read failed: {}",
            safe_text(error.to_string().as_bytes())
        )),
        Ok(_) if bytes.len() as u64 > allowance => Err(budget.overrun_reason(declared)),
        Ok(_) => Ok(bytes),
    }
}

fn inspect_member<R: Read>(
    raw_name: &[u8],
    size: Option<u64>,
    compressed_size: Option<u64>,
    reader: &mut R,
    depth: u32,
    budget: &mut Budget,
) -> ArchiveMember {
    let mut member = new_member(raw_name, size, compressed_size);
    if unsafe_name(raw_name) {
        skip(&mut member, "unsafe member path; not used");
        return member;
    }
    if size == Some(0) {
        skip(&mut member, "empty member");
        return member;
    }
    let bytes = match read_bounded(reader, size, budget) {
        Ok(bytes) => bytes,
        Err(reason) => {
            skip(&mut member, reason);
            return member;
        }
    };
    member.bytes_inspected = Some(bytes.len() as u64);
    if let Some(format) = detect_format(&bytes) {
        if depth >= budget.limits.max_depth {
            skip(
                &mut member,
                format!(
                    "nested {format} archive exceeds depth limit ({})",
                    budget.limits.max_depth
                ),
            );
            return member;
        }
        member.nested = Some(Box::new(inspect(&bytes, format, depth + 1, budget)));
        return member;
    }
    let snapshot = match analyze_firmware_bytes(&bytes) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            skip(
                &mut member,
                format!(
                    "member layout analysis failed: {}",
                    safe_text(error.to_string().as_bytes())
                ),
            );
            return member;
        }
    };
    let layout = match build_layout_report_with_bytes(&snapshot, &bytes) {
        Ok(layout) => layout,
        Err(error) => {
            skip(
                &mut member,
                format!(
                    "member layout analysis failed: {}",
                    safe_text(error.to_string().as_bytes())
                ),
            );
            return member;
        }
    };
    let envelope = envelope_cmd::analyze_envelope(&bytes, None);
    member.likely_class = Some(synthesize_likely_class(
        &envelope.classification,
        &layout,
        &snapshot.container_headers,
        None,
    ));
    // No regions is a normal scan result, not a failure to inspect.
    let findings = summarize_all_regions(&layout);
    member.findings = (!findings.is_empty()).then_some(findings);
    member
}

pub(super) fn unsafe_name(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.contains(&0) {
        return true;
    }
    let name = String::from_utf8_lossy(raw).replace('\\', "/");
    name.starts_with('/')
        || name.split('/').any(|part| part == "..")
        || name.chars().nth(1) == Some(':')
}

pub(super) fn safe_text(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let truncated = text.chars().count() > MAX_DISPLAY_NAME;
    let mut output = String::new();
    for character in text.chars().take(MAX_DISPLAY_NAME) {
        if character.is_control() {
            let code = character as u32;
            if code <= 0xff {
                output.push_str(&format!("\\x{code:02x}"));
            } else {
                output.push_str(&format!("\\u{{{code:x}}}"));
            }
        } else {
            output.push(character);
        }
    }
    if truncated {
        output.push('…');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ErrorAfter(Vec<u8>);

    impl Read for ErrorAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("reader failed"));
            }
            let count = buf.len().min(self.0.len());
            buf[..count].copy_from_slice(&self.0[..count]);
            self.0.drain(..count);
            Ok(count)
        }
    }

    fn small_limits() -> ArchiveLimits {
        ArchiveLimits {
            max_members: 2,
            max_depth: 1,
            max_bytes_per_member: 4,
            max_total_bytes: 8,
        }
    }

    #[test]
    fn declared_boundary_is_accepted_and_one_byte_over_is_rejected() {
        let mut budget = Budget::new(ArchiveLimits::default());
        let mut reader = Cursor::new(vec![7; 3]);
        let bytes = read_bounded(&mut reader, Some(MAX_BYTES_PER_MEMBER), &mut budget).unwrap();
        assert_eq!(bytes, vec![7; 3]);
        assert_eq!(budget.consumed, 3);

        let mut budget = Budget::new(ArchiveLimits::default());
        let mut reader = Cursor::new(vec![7; 3]);
        let error =
            read_bounded(&mut reader, Some(MAX_BYTES_PER_MEMBER + 1), &mut budget).unwrap_err();
        assert!(error.contains("per-member"), "{error}");
        assert_eq!(budget.consumed, 0, "declared size rejected before reading");
    }

    #[test]
    fn overrun_charges_decompressed_bytes_and_shares_aggregate_budget() {
        let mut budget = Budget::new(small_limits());
        let mut reader = Cursor::new(vec![1; 5]);
        let error = read_bounded(&mut reader, None, &mut budget).unwrap_err();
        assert!(error.contains("limit"), "{error}");
        assert_eq!(budget.consumed, 5);
        assert_eq!(budget.remaining(), 3);

        let mut reader = Cursor::new(vec![2; 4]);
        let error = read_bounded(&mut reader, Some(4), &mut budget).unwrap_err();
        assert!(error.contains("aggregate"), "{error}");
    }

    #[test]
    fn read_failure_charges_partial_bytes() {
        let mut budget = Budget::new(small_limits());
        let mut reader = ErrorAfter(vec![9, 9]);
        let error = read_bounded(&mut reader, None, &mut budget).unwrap_err();
        assert!(error.contains("read failed"), "{error}");
        assert_eq!(budget.consumed, 2);
    }

    #[test]
    fn member_slots_are_shared_across_nesting() {
        let mut budget = Budget::new(small_limits());
        assert!(budget.take_member_slot());
        assert!(budget.take_member_slot());
        assert!(!budget.take_member_slot());
        assert_eq!(budget.members_seen, 2);
    }

    #[test]
    fn detect_format_uses_content_not_extension() {
        assert_eq!(detect_format(b"PK\x03\x04rest"), Some("zip"));
        assert_eq!(detect_format(b"PK\x05\x06rest"), Some("zip"));
        assert_eq!(detect_format(b"not an archive"), None);
        let mut tar = vec![0u8; 512];
        tar[..5].copy_from_slice(b"image");
        tar[148..156].fill(b' ');
        let sum = tar
            .iter()
            .enumerate()
            .map(|(index, byte)| {
                if (148..156).contains(&index) {
                    32
                } else {
                    u32::from(*byte)
                }
            })
            .sum::<u32>();
        let checksum = format!("{sum:06o}\0 ");
        tar[148..156].copy_from_slice(checksum.as_bytes());
        assert_eq!(detect_format(&tar), Some("tar"));
    }

    #[test]
    fn safe_text_escapes_controls_and_truncates() {
        let rendered = safe_text(b"firm\x1b[31mware\x00name");
        assert!(rendered.contains("\\x1b"), "{rendered}");
        assert!(rendered.contains("\\x00"), "{rendered}");
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
        let long = safe_text(&[b'a'; 200]);
        assert_eq!(long.chars().count(), 129);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn unsafe_names_are_rejected() {
        assert!(unsafe_name(b"../escape.bin"));
        assert!(unsafe_name(b"/etc/passwd"));
        assert!(unsafe_name(b"dir\\..\\file"));
        assert!(!unsafe_name(b"firmware/image.bin"));
    }

    #[test]
    fn encrypted_zip_member_keeps_name_and_sizes() {
        use std::io::Write;

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(
                "firmware.bin",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        writer.write_all(b"payload").unwrap();
        let mut bytes = writer.finish().unwrap().into_inner();

        // Mark the central-directory entry encrypted: by_index fails with
        // PASSWORD_REQUIRED before any entry metadata is reachable.
        let cd = bytes
            .windows(4)
            .position(|window| window == b"PK\x01\x02")
            .expect("central directory header");
        bytes[cd + 8..cd + 10].copy_from_slice(&1u16.to_le_bytes());

        let report = inspect(&bytes, "zip", 0, &mut Budget::new(ArchiveLimits::default()));
        assert_eq!(report.members.len(), 1);
        let member = &report.members[0];
        assert_eq!(member.name, "firmware.bin");
        assert_eq!(member.size, Some(7));
        assert_eq!(member.compressed_size, Some(7));
        assert_eq!(member.status, "skipped");
        let reason = member.skip_reason.as_deref().unwrap_or_default();
        assert!(reason.contains("encrypted"), "{reason}");
        assert!(!reason.contains("header unreadable"), "{reason}");
    }
}
