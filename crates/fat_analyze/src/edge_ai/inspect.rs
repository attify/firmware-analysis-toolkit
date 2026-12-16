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

fn wrapper(loc: &Location, b: &[u8]) -> Option<Artifact> {
    if b.len() == 8560
        && b.starts_with(&1u32.to_le_bytes())
        && memmem::find(&b[..256], b"FR500000").is_some()
    {
        return Some(
            Artifact::new(
                loc,
                Kind::Component,
                Some(Hikvision),
                json!({"role":"unresolved compare artifact"}),
            )
            .exact(b),
        );
    }
    let variant = b.get(..8)?.split(|x| *x == 0).next()?;
    if !matches!(variant, b"DFR_P4" | b"FR_P4" | b"FD_P4" | b"DFR")
        || b.get(56..66)? != b"check code"
        || u32::from_le_bytes(b.get(48..52)?.try_into().ok()?) as usize != b.len()
    {
        return None;
    }
    let tracker = b.len() == 528 && memmem::find(&b[..256], b"Track").is_some();
    let kind = if tracker {
        Kind::Component
    } else if b.len() >= 4096 {
        Kind::Opaque
    } else {
        Kind::Candidate
    };
    Some(
        Artifact::new(
            loc,
            kind,
            Some(Hikvision),
            json!({"header":String::from_utf8_lossy(variant),
        "role":if tracker{"tracker metadata"}else{"opaque wrapper"},"payload_decoded":false}),
        )
        .exact(b),
    )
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
