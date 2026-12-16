//! Resolve references only against files already observed in this scan.
use super::*;
use serde_json::json;
use std::{collections::BTreeSet, sync::LazyLock};

pub(super) fn descriptor(r: &mut Inventory, loc: &Location, b: &[u8], ext: &str) -> bool {
    let plugin = ext == "dsc"
        && loc.path.to_ascii_lowercase().ends_with(".bin.dsc")
        && r.formats.contains(&Ai3);
    if plugin && b.len() > 1 << 20 {
        r.coverage.issue(&loc.path, "plugin descriptor size limit")
    }
    if b.len() > 1 << 20 || (!plugin && !r.formats.contains(&Nvtm)) {
        return false;
    }
    let Ok(doc) = serde_json::from_slice::<Value>(b) else {
        if plugin {
            r.coverage.issue(&loc.path, "invalid plugin descriptor")
        }
        return false;
    };
    let (format, files) = if plugin {
        (
            Ai3,
            json!({Path::new(&loc.path).file_stem().unwrap().to_string_lossy().to_string():null}),
        )
    } else {
        let Some(members) = doc["model"]["files"].as_object() else {
            return false;
        };
        if !members
            .keys()
            .any(|k| k.to_ascii_lowercase().ends_with(".nvtm"))
        {
            return false;
        }
        if members.len() > 256 {
            r.coverage.issue(&loc.path, "manifest file limit");
            return false;
        }
        (Nvtm, doc["model"]["files"].clone())
    };
    r.artifacts.push(
        Artifact::new(
            loc,
            Kind::Descriptor,
            Some(format),
            json!({"declared":doc,"files":files}),
        )
        .exact(b),
    );
    true
}
pub(super) fn elf(r: &mut Inventory, loc: &Location, b: &[u8], profile: Option<&str>) {
    let name = Path::new(&loc.path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let mut patterns = Vec::new();
    for (fmt, names) in [
        (Magik, &["libtflite", "libonnxruntime", "libncnn"][..]),
        (
            Tflite,
            &[
                "libtflite",
                "libtensorflowlite",
                "libedgetpu",
                "libcoral",
                "libonnxruntime",
                "libncnn",
                "libmace",
                "libesp-nn",
                "libarmnn",
                "libcmsis-nn",
            ][..],
        ),
        (
            Onnx,
            &[
                "libonnxruntime",
                "libonnx",
                "libopenvino",
                "libvitis_ai",
                "libtensorrt",
            ][..],
        ),
        (
            Dlc,
            &[
                "libsnpe.so",
                "libsnpe-",
                "libqnn",
                "libhta.so",
                "libhexagon",
                "snpe-net-run",
                "snpe-dlc-diff",
            ][..],
        ),
    ] {
        if r.formats.contains(&fmt) {
            patterns.extend(names.iter().copied().filter(|s| name.contains(s)))
        }
    }
    let vendor: &[&str] = match profile {
        Some("novatek") if r.formats.iter().any(|x| matches!(x, Ai3 | Novatek | Nvtm)) => &[
            "libvendor_ai",
            "libprebuilt_ai",
            "libdla.so",
            "kdrv_ai.ko",
            "kflow_ai.ko",
        ],
        Some("hikvision") if r.formats.contains(&Hikvision) => &[
            "libcnrt.so",
            "libhik_mlu",
            "libhik_cnn",
            "cambricon-drv.ko",
            "libaicompent",
        ],
        _ => &[],
    };
    patterns.extend(vendor.iter().copied().filter(|s| name.contains(s)));
    patterns.sort_unstable_by_key(|s| (std::cmp::Reverse(s.len()), *s));
    patterns.dedup();
    if let Some(pattern) = patterns.first() {
        let mut a = Artifact::new(
            loc,
            Kind::FilenameMatch,
            None,
            json!({"patterns":patterns,"profile":profile}),
        );
        a.metadata
            .insert("matched_pattern".into(), pattern.to_string());
        a.metadata
            .insert("evidence".into(), "filename and ELF magic".into());
        r.artifacts.push(a);
    }
    static PATHS: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r"(?i-u)/[a-z0-9_./+-]{1,350}\.(?:tflite|nvtm|onnx|dlc|bin)\x00")
            .unwrap()
    });
    let mut seen = BTreeSet::new();
    for (i, m) in PATHS.find_iter(b).enumerate() {
        if i == 512 {
            r.coverage.issue(&loc.path, "ELF reference budget reached");
            break;
        }
        let s = String::from_utf8_lossy(&m.as_bytes()[..m.len() - 1]).into_owned();
        let lower = s.to_ascii_lowercase();
        let fmt = if lower.ends_with(".tflite") {
            Tflite
        } else if lower.ends_with(".nvtm") {
            Nvtm
        } else if lower.ends_with(".onnx") {
            Onnx
        } else if lower.ends_with(".dlc") {
            Dlc
        } else if lower.contains("/cnnlib/para/") {
            Novatek
        } else if lower.contains("/etc/plugins/") {
            Ai3
        } else {
            continue;
        };
        if !r.formats.contains(&fmt) || !seen.insert(s.clone()) {
            continue;
        }
        let mut l = loc.clone();
        l.offset = m.start() as u64;
        let mut a = Artifact::new(
            &l,
            Kind::Reference,
            None,
            json!({"evidence":"NUL-terminated ELF path literal"}),
        )
        .exact(m.as_bytes());
        a.metadata.insert("reference".into(), s);
        r.artifacts.push(a);
    }
}

fn dimension(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

pub(super) fn resolve(r: &mut Inventory, files: &BTreeSet<String>) {
    let mut index = BTreeMap::new();
    for (i, a) in r.artifacts.iter().enumerate() {
        if matches!(a.kind, Kind::Component | Kind::Model) && a.sha256.is_some() {
            index.insert(a.locations[0].path.clone(), i);
        }
    }
    for i in 0..r.artifacts.len() {
        let a = &r.artifacts[i];
        let loc = &a.locations[0];
        if a.kind == Kind::Reference {
            let root = loc.path.strip_suffix(&loc.logical_path).unwrap_or("");
            let target = format!(
                "{}{}",
                root,
                a.metadata["reference"].trim_start_matches('/')
            );
            let state = if index.contains_key(&target) {
                "linked"
            } else if files.contains(&target) {
                "file-present"
            } else {
                "unresolved"
            };
            r.artifacts[i]
                .metadata
                .insert("status".into(), state.into());
            continue;
        }
        if a.kind != Kind::Descriptor {
            continue;
        }
        let parent = Path::new(&loc.path)
            .parent()
            .unwrap_or(Path::new(""))
            .to_owned();
        let descriptor = loc.path.clone();
        let hash = a.sha256.clone().unwrap();
        let format = a.format;
        let doc = a.details["declared"].clone();
        let mut results = Vec::new();
        let entries = a.details["files"].as_object().unwrap().clone();
        for (name, expected) in entries {
            let mut status = "missing";
            if name.contains(['/', '\\', ':']) || matches!(name.as_str(), "" | ".." | ".") {
                status = "invalid-path";
            } else {
                let path = parent.join(&name).to_string_lossy().into_owned();
                if let Some(&j) = index.get(&path) {
                    let model = &mut r.artifacts[j];
                    status = if model.format != format {
                        "wrong-format"
                    } else if format == Some(Ai3) {
                        let shape = &model.details["inputs"][0]["shape"];
                        if dimension(&doc["input_width"]) == shape[0].as_u64()
                            && dimension(&doc["input_height"]) == shape[1].as_u64()
                        {
                            "dimensions-match"
                        } else {
                            "dimension-conflict"
                        }
                    } else if expected
                        .as_str()
                        .zip(model.sha256.as_deref())
                        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                    {
                        "hash-match"
                    } else {
                        "hash-conflict"
                    };
                    model
                        .metadata
                        .insert("companion_sha256".into(), hash.clone());
                    model
                        .metadata
                        .insert("companion_status".into(), status.into());
                } else if files.contains(&path) {
                    status = "unrecognized"
                }
            }
            results.push(json!({"file":name,"status":status}));
        }
        if results.iter().any(|v| {
            !matches!(
                v["status"].as_str(),
                Some("dimensions-match" | "hash-match")
            )
        }) {
            r.coverage.issue(
                &descriptor,
                "descriptor has unresolved or conflicting members",
            );
        }
        r.artifacts[i].details["links"] = json!(results);
    }
}
