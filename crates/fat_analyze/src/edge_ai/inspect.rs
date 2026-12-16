use super::*;
use crate::analyzers::{dlc_model, magik_model, onnx_model};
use memchr::memmem;
use serde_json::json;

pub(super) fn file(r: &mut Inventory, loc: &Location, b: &[u8], profile: Option<&str>) {
    let path = Path::new(&loc.path);
    let ext = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if b.starts_with(b"PK\x03\x04") {
        match fat_extract::encrypted_zip_members(b) {
            Ok(names) if !names.is_empty() => {
                r.coverage.issue(
                    &loc.path,
                    format!("ZIP password required for {} members", names.len()),
                );
                for name in names {
                    let mut l = loc.clone();
                    l.member = Some(name);
                    l.basis = "ZIP directory".into();
                    r.artifacts.push(Artifact::new(
                        &l,
                        Kind::Blocked,
                        None,
                        json!({"reason":"encrypted ZIP member"}),
                    ));
                }
                return;
            }
            Err(e) => r.coverage.issue(&loc.path, e.to_string()),
            _ => {}
        }
        if ext != "dlc" {
            return;
        }
    }
    if r.formats.contains(&Hikvision) {
        if b.starts_with(fat_extract::hikvision::MAGIC) {
            pack(r, loc, b);
            return;
        }
        if let Some(a) = wrapper(loc, b) {
            r.artifacts.push(a);
            return;
        }
    }
    if r.formats.contains(&Nvtm) && b.starts_with(b"NVTM") {
        container(r, loc, b, Nvtm, novatek::nvtm(b));
        return;
    }
    if r.formats.contains(&Ai3) && b.starts_with(b"NVT3BEGI") {
        container(r, loc, b, Ai3, novatek::ai3(b));
        return;
    }
    if r.formats.contains(&Novatek)
        && b.starts_with(&0x01010004u32.to_le_bytes())
        && memmem::find(b, b"OINF").is_some()
    {
        container(r, loc, b, Novatek, novatek::legacy(b));
        return;
    }
    if r.formats.contains(&Nvtm)
        && b.len() >= 8
        && matches!(&b[..4], b"LPRS" | b"LPRG" | b"LPRD")
        && b[4..8] == [1, 0, 0, 0]
    {
        let magic = String::from_utf8_lossy(&b[..4]);
        r.artifacts.push(
            Artifact::new(
                loc,
                Kind::Component,
                Some(Nvtm),
                json!({"magic":magic,"version":1}),
            )
            .exact(b),
        );
        return;
    }
    if matches!(ext.as_str(), "dsc" | "json") && links::descriptor(r, loc, b, &ext) {
        return;
    }
    if b.starts_with(b"\x7fELF") {
        links::elf(r, loc, b, profile)
    }
    if r.formats.contains(&Magik)
        && let Some(m) = magik_model::inspect(b)
    {
        let dimensions = ["width", "height", "channels"]
            .map(|key| m[key].parse::<u32>().expect("parsed MAGIK dimension"));
        let mut a = Artifact::new(
            loc,
            Kind::Model,
            Some(Magik),
            json!({"inputs":[{"shape":dimensions,"layout":"WHC"}]}),
        )
        .exact(b);
        a.metadata = m;
        r.artifacts.push(a);
    }
    if r.formats.contains(&Onnx)
        && (ext == "onnx"
            || matches!(b.first(), Some(8 | 18 | 26 | 34 | 40 | 50 | 58 | 66))
                && b.len() <= (32 << 20))
    {
        if let Some(m) = onnx_model::inspect(b) {
            let mut a = Artifact::new(loc, Kind::Model, Some(Onnx), json!({"graph":m})).exact(b);
            a.metadata = m;
            r.artifacts.push(a);
        } else if ext == "onnx" {
            r.coverage
                .issue(&loc.path, "invalid ONNX graph or unsupported IR version")
        }
    }
    if r.formats.contains(&Dlc) && ext == "dlc" {
        let mut a = Artifact::new(
            loc,
            Kind::Candidate,
            Some(Dlc),
            json!({"evidence":"DLC filename, container unverified"}),
        )
        .exact(b);
        a.metadata = dlc_model::inspect(b);
        r.artifacts.push(a);
    }
    if r.formats.contains(&Tflite) {
        if ext == "tflite" && b.get(4..8) != Some(b"TFL3") {
            r.coverage
                .issue(&loc.path, "missing standalone TFLite identifier");
        }
        let mut sizes = None;
        for (i, hit) in memmem::find_iter(b, b"TFL3").enumerate() {
            if i >= 128 {
                r.coverage.issue(&loc.path, "TFLite marker budget reached");
                break;
            }
            let Some(start) = hit.checked_sub(4) else {
                continue;
            };
            let len = if b.starts_with(b"\x7fELF") {
                sizes
                    .get_or_insert_with(|| crate::symbol_elf::object_sizes(b))
                    .get(&start)
                    .copied()
                    .filter(|n| *n > 0)
                    .map(|n| (n, "ELF object"))
            } else if start == 0 && matches!(ext.as_str(), "tflite" | "lite") {
                Some((b.len(), "standalone file"))
            } else {
                None
            };
            graph(r, loc, &b[start..], start as u64, len);
        }
        if matches!(ext.as_str(), "cc" | "c" | "h" | "cpp" | "hpp" | "inc") {
            arrays(r, loc, b);
        }
    }
}
fn container(
    r: &mut Inventory,
    loc: &Location,
    b: &[u8],
    format: EdgeAiFormat,
    details: Option<Value>,
) {
    if let Some(info) = details {
        let mut a = Artifact::new(loc, Kind::Model, Some(format), info).exact(b);
        a.metadata.insert(
            "input_shapes".into(),
            shape(&a.details["inputs"][0]["shape"]),
        );
        a.metadata.insert(
            "output_count".into(),
            a.details["outputs"].as_array().unwrap().len().to_string(),
        );
        r.artifacts.push(a);
    } else {
        r.coverage.issue(
            &loc.path,
            format!("invalid or unsupported {format} structure"),
        );
    }
}
pub(super) fn shape(v: &Value) -> String {
    v.as_array()
        .into_iter()
        .flatten()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("x")
}

pub(super) fn graph(
    r: &mut Inventory,
    loc: &Location,
    b: &[u8],
    offset: u64,
    bound: Option<(usize, &str)>,
) {
    let mut pos = loc.clone();
    pos.offset = offset;
    let data = bound.map_or(b, |(size, _)| &b[..size]);
    let buf = flatbuffer::Buffer::new(data);
    let model = match tflite::parse(&buf) {
        Ok(m) => m,
        Err(why) => {
            if bound.is_some()
                || data
                    .get(..4)
                    .is_some_and(|s| matches!(u32::from_le_bytes(s.try_into().unwrap()), 8..=4096))
            {
                r.coverage
                    .issue(&loc.path, format!("TFLite at {offset:#x}: {why}"))
            }
            return;
        }
    };
    let main = &model.subgraphs[0];
    let mut a = Artifact::new(&pos, Kind::Model, Some(Tflite), json!(model));
    if bound.is_some() {
        a = a.exact(data)
    }
    a.locations[0].extent = Some(bound.map_or("referenced minimum", |(_, s)| s).into());
    a.metadata.insert(
        "referenced_sha256".into(),
        digest(&data[..model.minimum_bytes]),
    );
    let embedding = match bound {
        Some((_, "standalone file")) => "direct-file",
        Some((_, "C initializer")) => "c-array",
        _ => "embedded-binary",
    };
    let m = &mut a.metadata;
    if let Some(t) = main.inputs.first().filter(|t| !t.scale.is_empty()) {
        m.insert("quantization".into(), t.dtype.to_ascii_lowercase());
    }
    m.insert("embedding".into(), embedding.into());
    m.insert(
        "extent".into(),
        bound.map_or("referenced minimum", |(_, s)| s).into(),
    );
    m.insert("minimum_bytes".into(), model.minimum_bytes.to_string());
    m.insert("operator_count".into(), main.operator_count.to_string());
    m.insert("tensor_count".into(), main.tensor_count.to_string());
    m.insert(
        "op_types".into(),
        main.operations
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(","),
    );
    for (label, ts) in [("input", &main.inputs), ("output", &main.outputs)] {
        m.insert(
            format!("{label}_names"),
            ts.iter().map(|t| t.name).collect::<Vec<_>>().join(","),
        );
        m.insert(
            format!("{label}_shapes"),
            ts.iter()
                .map(|t| shape(&json!(t.shape)))
                .collect::<Vec<_>>()
                .join(","),
        );
        m.insert(
            format!("{label}_types"),
            ts.iter().map(|t| t.dtype).collect::<Vec<_>>().join(","),
        );
    }
    r.artifacts.push(a);
}

// A deliberately narrow grammar. No macro expansion, expression evaluation,
// or source execution. Offsets here refer to the initializer in the source.
fn arrays(r: &mut Inventory, loc: &Location, b: &[u8]) {
    use std::sync::LazyLock;
    static ARRAY: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(
        r"(?-u)(?:uint8_t|unsigned\s+char)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[[0-9\s]*\]\s*=\s*\{([^{}]*)\}").unwrap()
    });
    for (i, c) in ARRAY.captures_iter(b).enumerate() {
        if i == 128 {
            r.coverage.issue(&loc.path, "initializer count limit");
            break;
        }
        let init = c.get(2).unwrap();
        if init.len() > 16 << 20 {
            r.coverage.issue(&loc.path, "initializer length limit");
            continue;
        }
        let Ok(body) = std::str::from_utf8(init.as_bytes()) else {
            continue;
        };
        let bytes: Result<Vec<_>, _> = body
            .trim()
            .trim_end_matches(',')
            .split(',')
            .map(|x| {
                let x = x.trim();
                if let Some(h) = x.strip_prefix("0x").or_else(|| x.strip_prefix("0X")) {
                    u8::from_str_radix(h, 16)
                } else {
                    x.parse::<u8>()
                }
            })
            .collect();
        if let Ok(data) = bytes
            && data.get(4..8) == Some(b"TFL3")
        {
            let mut l = loc.clone();
            l.basis = "source initializer".into();
            l.member = Some(String::from_utf8_lossy(&c[1]).into_owned());
            graph(
                r,
                &l,
                &data,
                init.start() as u64,
                Some((data.len(), "C initializer")),
            );
        }
    }
}

// Bounded reader for the opaque Hikvision data-wrapper header. The same
// reader serves standalone files and extracted pack members. It reports only
// declared metadata: wrapped content is never decoded, transformed or run.
const WRAPPER_VARIANTS: &[&[u8]] = &[b"DFR_P4", b"FR_P4", b"FD_P4", b"DFR"];
const WRAPPER_CHECK_CODE: &[u8] = b"check code";
const COMPARE_MARKER: &[u8] = b"FR500000";

fn bounded_text(b: &[u8], start: usize, width: usize) -> Option<String> {
    let field = b.get(start..start.checked_add(width)?)?;
    let end = field.iter().position(|&x| x == 0).unwrap_or(width);
    let s = std::str::from_utf8(&field[..end]).ok()?;
    (!s.is_empty() && s.bytes().all(|c| (0x20..0x7f).contains(&c))).then(|| s.to_owned())
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?) as u64)
}

struct WrapperHeader {
    variant: String,
    version: Option<String>,
    role_tag: Option<String>,
    declared_length: u64,
    leading_bytes: u64,
    remaining_bytes: u64,
    sections_consistent: bool,
}

fn wrapper_header(b: &[u8]) -> Option<WrapperHeader> {
    // Declared total at 0x30; section words at 0x90 and 0x94. Every field is
    // read through bounds-checked helpers, including on truncated members.
    if b.len() < 0x98 {
        return None;
    }
    let variant = b.get(..8)?.split(|x| *x == 0).next()?;
    if !WRAPPER_VARIANTS.contains(&variant) || b.get(0x38..0x42)? != WRAPPER_CHECK_CODE {
        return None;
    }
    let declared_length = le32(b, 0x30)?;
    if declared_length != b.len() as u64 {
        return None;
    }
    let leading_bytes = le32(b, 0x90)?;
    let remaining_bytes = le32(b, 0x94)?;
    let sections_consistent = leading_bytes + remaining_bytes == declared_length;
    Some(WrapperHeader {
        variant: String::from_utf8_lossy(variant).into_owned(),
        version: bounded_text(b, 0x10, 16),
        role_tag: bounded_text(b, 0x60, 16),
        declared_length,
        leading_bytes,
        remaining_bytes,
        sections_consistent,
    })
}

fn wrapper(loc: &Location, b: &[u8]) -> Option<Artifact> {
    // The comparison component has a different leading structure. Keep it a
    // component with its own role, never a wrapper or tracker.
    if b.len() == 8560
        && b.starts_with(&1u32.to_le_bytes())
        && memmem::find(&b[..256], COMPARE_MARKER).is_some()
    {
        let marker = String::from_utf8_lossy(COMPARE_MARKER).into_owned();
        let mut a = Artifact::new(
            loc,
            Kind::Component,
            Some(Hikvision),
            json!({
                "container": "unresolved-comparison-component",
                "role": "unresolved compare artifact",
                "marker": marker,
                "marker_word": 1,
                "payload_decoded": false,
            }),
        )
        .exact(b);
        a.metadata
            .insert("container".into(), "unresolved-comparison-component".into());
        a.metadata
            .insert("role".into(), "unresolved compare artifact".into());
        a.metadata.insert(
            "marker".into(),
            String::from_utf8_lossy(COMPARE_MARKER).into_owned(),
        );
        a.metadata.insert("payload_decoded".into(), "false".into());
        return Some(a);
    }

    let h = wrapper_header(b)?;
    let tracker = h.role_tag.as_deref() == Some("Track");
    let role = if tracker {
        "tracker metadata"
    } else {
        "opaque wrapper"
    };
    let mut details = json!({
        "container": "opaque-data-wrapper",
        "header": h.variant.clone(),
        "variant": h.variant.clone(),
        "role": role,
        "payload_decoded": false,
        "declared_length": h.declared_length,
        "actual_length": b.len(),
        "length_matches": true,
        "check_code_marker": true,
    });
    if let Some(version) = &h.version {
        details["version"] = json!(version);
    }
    if let Some(role_tag) = &h.role_tag {
        details["role_tag"] = json!(role_tag);
    }
    // These words describe lengths. Their sum does not identify the content of either section.
    details["declared_sections"] = json!({
        "leading_bytes": h.leading_bytes,
        "remaining_bytes": h.remaining_bytes,
        "covers_declared_length": h.sections_consistent,
    });
    let kind = if tracker {
        Kind::Component
    } else if b.len() >= 4096 {
        Kind::Opaque
    } else {
        Kind::Candidate
    };
    let mut a = Artifact::new(loc, kind, Some(Hikvision), details).exact(b);
    let m = &mut a.metadata;
    m.insert("container".into(), "opaque-data-wrapper".into());
    m.insert("variant".into(), h.variant);
    if let Some(tag) = h.role_tag {
        m.insert("role_tag".into(), tag);
    }
    m.insert("role".into(), role.into());
    m.insert("declared_length".into(), h.declared_length.to_string());
    m.insert("payload_decoded".into(), "false".into());
    if let Some(version) = h.version {
        m.insert("version".into(), version);
    }
    if h.sections_consistent {
        m.insert("declared_leading_bytes".into(), h.leading_bytes.to_string());
        m.insert(
            "declared_remaining_bytes".into(),
            h.remaining_bytes.to_string(),
        );
    }
    Some(a)
}

fn pack(r: &mut Inventory, loc: &Location, b: &[u8]) {
    match fat_extract::hikvision::members(b) {
        Err(e) => r.coverage.issue(&loc.path, e.to_string()),
        Ok(members) => {
            r.artifacts.push(
                Artifact::new(
                    loc,
                    Kind::Archive,
                    Some(Hikvision),
                    json!({"entries":members.len()}),
                )
                .exact(b),
            );
            for m in members {
                let mut l = loc.clone();
                l.member = Some(m.name.display().to_string());
                l.offset = m.offset as u64;
                l.basis = "pack".into();
                // Same bounded reader as standalone inspection; members carry
                // no decoding or format-specific exceptions.
                r.artifacts.push(wrapper(&l, m.bytes).unwrap_or_else(|| {
                    Artifact::new(
                        &l,
                        Kind::ArchiveMember,
                        Some(Hikvision),
                        json!({"gzip":m.algorithm_archive}),
                    )
                    .exact(m.bytes)
                }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc() -> Location {
        Location {
            path: "sample.bin".into(),
            basis: "file".into(),
            carrier_bytes: 0,
            ..Location::default()
        }
    }

    fn inventory() -> Inventory {
        Inventory {
            schema_version: "edge-ai-scan/v2".into(),
            root: "test".into(),
            formats: vec![Hikvision],
            model_count: 0,
            model_occurrences: 0,
            counts: BTreeMap::new(),
            coverage: Coverage::default(),
            artifacts: Vec::new(),
        }
    }

    // Synthetic wrapper header: only declared metadata fields are populated.
    fn wrapper_bytes(variant: &[u8], version: &[u8], role: &[u8], total: usize) -> Vec<u8> {
        assert!(total >= 0x98);
        let mut b = vec![0xccu8; total];
        b[..8].fill(0);
        b[..variant.len()].copy_from_slice(variant);
        b[0x10..0x20].fill(0);
        b[0x10..0x10 + version.len()].copy_from_slice(version);
        b[0x30..0x34].copy_from_slice(&(total as u32).to_le_bytes());
        b[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
        b[0x38..0x42].copy_from_slice(WRAPPER_CHECK_CODE);
        b[0x60..0x70].fill(0);
        b[0x60..0x60 + role.len()].copy_from_slice(role);
        b[0x90..0x94].copy_from_slice(&160u32.to_le_bytes());
        b[0x94..0x98].copy_from_slice(&((total - 160) as u32).to_le_bytes());
        b
    }

    fn make_pack(member: &[u8]) -> Vec<u8> {
        const START: usize = 0x10000;
        let total = START + member.len();
        let mut b = vec![0u8; total];
        b[..4].copy_from_slice(fat_extract::hikvision::MAGIC);
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8..12].copy_from_slice(&1u32.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // plain member flag
        b[24..26].copy_from_slice(b"./");
        b[148..153].copy_from_slice(b"m.bin");
        b[288..292].copy_from_slice(&(START as u32).to_le_bytes());
        b[292..296].copy_from_slice(&(member.len() as u32).to_le_bytes());
        b[START..].copy_from_slice(member);
        b
    }

    #[test]
    fn wrapper_reports_typed_details_and_projected_ranges() {
        let b = wrapper_bytes(b"DFR_P4", b"5.0.0", b"Bio06", 8192);
        let a = wrapper(&loc(), &b).expect("valid wrapper");
        assert_eq!(a.kind, Kind::Opaque);
        assert_eq!(a.details["container"], "opaque-data-wrapper");
        assert_eq!(a.details["variant"], "DFR_P4");
        assert_eq!(a.details["header"], "DFR_P4");
        assert_eq!(a.details["version"], "5.0.0");
        assert_eq!(a.details["role"], "opaque wrapper");
        assert_eq!(a.details["role_tag"], "Bio06");
        assert_eq!(a.details["declared_length"], 8192);
        assert_eq!(a.details["check_code_marker"], true);
        assert_eq!(a.details["payload_decoded"], false);
        assert_eq!(a.details["declared_sections"]["leading_bytes"], 160);
        assert_eq!(a.details["declared_sections"]["remaining_bytes"], 8032);
        assert_eq!(
            a.details["declared_sections"]["covers_declared_length"],
            true
        );
        assert_eq!(a.metadata["variant"], "DFR_P4");
        assert_eq!(a.metadata["version"], "5.0.0");
        assert_eq!(a.metadata["role"], "opaque wrapper");
        assert_eq!(a.metadata["declared_leading_bytes"], "160");
        assert_eq!(a.metadata["declared_remaining_bytes"], "8032");
    }

    #[test]
    fn tracker_is_a_component_with_a_distinct_role() {
        let b = wrapper_bytes(b"DFR_P4", b"4.6.0", b"Track", 528);
        let a = wrapper(&loc(), &b).expect("tracker wrapper");
        assert_eq!(a.kind, Kind::Component);
        assert_eq!(a.details["role"], "tracker metadata");
        assert_eq!(a.metadata["role"], "tracker metadata");
        assert_ne!(a.details["role"], "opaque wrapper");
    }

    #[test]
    fn compare_component_stays_distinct_from_tracker() {
        let mut b = vec![0u8; 8560];
        b[..4].copy_from_slice(&1u32.to_le_bytes());
        b[12..20].copy_from_slice(COMPARE_MARKER);
        let a = wrapper(&loc(), &b).expect("compare component");
        assert_eq!(a.kind, Kind::Component);
        assert_eq!(a.details["container"], "unresolved-comparison-component");
        assert_eq!(a.details["role"], "unresolved compare artifact");
        assert_eq!(a.details["marker"], "FR500000");
        assert_eq!(a.details["payload_decoded"], false);
        assert_eq!(a.metadata["role"], "unresolved compare artifact");
    }

    #[test]
    fn malformed_wrappers_are_rejected() {
        let good = wrapper_bytes(b"FR_P4", b"5.0.0", b"Bio07", 4096);
        assert!(wrapper(&loc(), &good).is_some());

        let mut bad = good.clone();
        bad[..6].copy_from_slice(b"BOGUS!"); // unknown variant
        assert!(wrapper(&loc(), &bad).is_none());

        let mut bad = good.clone();
        bad[0x38..0x42].fill(0); // missing check-code marker
        assert!(wrapper(&loc(), &bad).is_none());

        let mut bad = good.clone();
        bad[0x30..0x34].copy_from_slice(&(4097u32).to_le_bytes()); // declared length mismatch
        assert!(wrapper(&loc(), &bad).is_none());

        // Truncated input never reads out of bounds.
        assert!(wrapper(&loc(), &good[..0x30]).is_none());
        assert!(wrapper(&loc(), &good[..0x98 - 1]).is_none());
    }

    #[test]
    fn inconsistent_sections_keep_raw_words_without_range_claim() {
        let mut b = wrapper_bytes(b"DFR", b"5.0.0", b"Feature", 4096);
        b[0x94..0x98].copy_from_slice(&99u32.to_le_bytes()); // no longer sums to declared
        let a = wrapper(&loc(), &b).expect("wrapper with raw section words");
        assert_eq!(a.details["declared_sections"]["leading_bytes"], 160);
        assert_eq!(a.details["declared_sections"]["remaining_bytes"], 99);
        assert_eq!(
            a.details["declared_sections"]["covers_declared_length"],
            false
        );
        assert!(!a.metadata.contains_key("declared_leading_bytes"));
        assert!(!a.metadata.contains_key("declared_remaining_bytes"));
    }

    #[test]
    fn pack_members_use_the_same_reader_as_standalone_files() {
        let member = wrapper_bytes(b"FD_P4", b"5.0.0", b"Bio07", 8192);
        let standalone = wrapper(&loc(), &member).expect("standalone wrapper");
        let pack_bytes = make_pack(&member);
        let mut r = inventory();
        pack(&mut r, &loc(), &pack_bytes);
        assert_eq!(r.artifacts.len(), 2);
        assert_eq!(r.artifacts[0].kind, Kind::Archive);
        let m = &r.artifacts[1];
        assert_eq!(m.kind, Kind::Opaque);
        assert_eq!(m.locations[0].member.as_deref(), Some("m.bin"));
        assert_eq!(m.locations[0].offset, 0x10000);
        assert_eq!(m.details, standalone.details);
        assert_eq!(m.sha256, standalone.sha256);
    }
}
