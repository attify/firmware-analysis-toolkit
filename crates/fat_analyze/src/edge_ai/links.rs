//! Resolve references only against files already observed in this scan.
use super::*;
use serde_json::json;
use std::{collections::BTreeSet, sync::LazyLock};

// Status strings stay shared between v1 findings and the typed v2 inventory.
// New cases extend the vocabulary without changing existing values.
const LINKED: &str = "linked";
const LINKED_ELSEWHERE: &str = "linked-elsewhere";
const FILE_PRESENT: &str = "file-present";
const UNRESOLVED: &str = "unresolved";

/// Regular files actually inspected in this scan: in-project path to logical
/// (tree-relative) path. Symlinks are never inserted because the scanner does
/// not follow them, so a linked name cannot masquerade as a recovered file.
#[derive(Default)]
pub(super) struct ObservedFiles {
    paths: BTreeMap<String, String>,
}
impl ObservedFiles {
    pub(super) fn observe(&mut self, path: String, logical: String) {
        self.paths.insert(path, logical);
    }
}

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

pub(super) fn resolve(r: &mut Inventory, files: &ObservedFiles) {
    let mut index = BTreeMap::new();
    // Descriptor siblings include components. A literal can link only to a
    // recognized whole-file model, never a component or an embedded graph.
    let mut models_by_logical: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for (i, a) in r.artifacts.iter().enumerate() {
        if matches!(a.kind, Kind::Component | Kind::Model)
            && let Some(hash) = &a.sha256
        {
            for loc in &a.locations {
                if loc.member.is_some()
                    || loc.offset != 0
                    || a.size_bytes != Some(loc.carrier_bytes)
                {
                    continue;
                }
                index.entry(loc.path.clone()).or_insert(i);
                if a.kind != Kind::Model {
                    continue;
                }
                models_by_logical
                    .entry(loc.logical_path.clone())
                    .or_default()
                    .entry(hash.clone())
                    .or_insert(i);
            }
        }
    }
    // Exact logical paths and exact filenames only. A filename that resolves
    // to more than one logical path stays unknown instead of guessing a use.
    let mut files_by_logical: BTreeMap<&str, usize> = BTreeMap::new();
    let mut files_by_name: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    if r.artifacts.iter().any(|a| a.kind == Kind::Reference) {
        for logical in files.paths.values() {
            *files_by_logical.entry(logical).or_default() += 1;
            if let Some(name) = Path::new(logical).file_name().and_then(|n| n.to_str()) {
                files_by_name.entry(name).or_default().insert(logical);
            }
        }
    }
    for i in 0..r.artifacts.len() {
        let a = &r.artifacts[i];
        let loc = &a.locations[0];
        if a.kind == Kind::Reference {
            let root = loc.path.strip_suffix(&loc.logical_path).unwrap_or("");
            let rel = a.metadata["reference"].trim_start_matches('/');
            let target = format!("{root}{rel}");
            let name = Path::new(rel)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(rel);
            let mut evidence = BTreeMap::new();
            let exact = index
                .get(&target)
                .filter(|&&j| r.artifacts[j].kind == Kind::Model);
            let candidates = models_by_logical.get(rel);
            let unique = candidates
                .filter(|digests| digests.len() == 1)
                .and_then(|digests| digests.values().next());
            let state = if let Some(&j) = exact.or(unique) {
                let matched = &r.artifacts[j];
                let dest = &matched.locations[0];
                evidence.insert("linked_path".into(), dest.path.clone());
                if let Some(hash) = &matched.sha256 {
                    evidence.insert("linked_sha256".into(), hash.clone());
                }
                if let Some(tree) = &dest.tree {
                    evidence.insert("linked_tree".into(), tree.clone());
                }
                if exact.is_some() {
                    LINKED
                } else {
                    evidence.insert("match".into(), "logical-path".into());
                    LINKED_ELSEWHERE
                }
            } else if let Some(digests) = candidates {
                evidence.insert("ambiguous".into(), digests.len().to_string());
                UNRESOLVED
            } else if let Some(count) = files_by_logical.get(rel) {
                evidence.insert("match".into(), "logical-path".into());
                evidence.insert("matched_count".into(), count.to_string());
                FILE_PRESENT
            } else {
                match files_by_name.get(name) {
                    Some(logical_paths) if logical_paths.len() == 1 => {
                        evidence.insert("match".into(), "filename".into());
                        evidence.insert(
                            "matched_path".into(),
                            logical_paths.iter().next().unwrap().to_string(),
                        );
                        FILE_PRESENT
                    }
                    Some(logical_paths) => {
                        evidence.insert("ambiguous".into(), logical_paths.len().to_string());
                        UNRESOLVED
                    }
                    None => UNRESOLVED,
                }
            };
            r.artifacts[i]
                .metadata
                .insert("status".into(), state.into());
            r.artifacts[i].metadata.extend(evidence);
            continue;
        }
        if a.kind != Kind::Descriptor {
            continue;
        }
        let ref_path = loc.path.clone();
        let parent = Path::new(&ref_path)
            .parent()
            .unwrap_or(Path::new(""))
            .to_owned();
        let hash = r.artifacts[i].sha256.clone().unwrap();
        let format = r.artifacts[i].format;
        let doc = r.artifacts[i].details["declared"].clone();
        let mut results = Vec::new();
        let entries = r.artifacts[i].details["files"].as_object().unwrap().clone();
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
                } else if files.paths.contains_key(&path) {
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
                &ref_path,
                "descriptor has unresolved or conflicting members",
            );
        }
        r.artifacts[i].details["links"] = json!(results);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location(path: &str, logical: &str, tree: Option<&str>) -> Location {
        Location {
            path: path.into(),
            logical_path: logical.into(),
            tree: tree.map(str::to_owned),
            basis: "file".into(),
            ..Location::default()
        }
    }

    fn inventory() -> Inventory {
        Inventory {
            schema_version: "test".into(),
            root: "test".into(),
            formats: vec![],
            model_count: 0,
            model_occurrences: 0,
            counts: BTreeMap::new(),
            coverage: Coverage::default(),
            artifacts: vec![],
        }
    }

    fn model(r: &mut Inventory, path: &str, logical: &str, tree: &str, sha: &str) {
        let mut a = Artifact::new(
            &location(path, logical, Some(tree)),
            Kind::Model,
            None,
            json!({}),
        );
        a.sha256 = Some(sha.into());
        a.size_bytes = Some(0);
        r.artifacts.push(a);
    }

    fn reference(r: &mut Inventory, path: &str, logical: &str, tree: &str, rel: &str) -> usize {
        let mut a = Artifact::new(
            &location(path, logical, Some(tree)),
            Kind::Reference,
            None,
            json!({"evidence":"synthetic"}),
        );
        a.metadata.insert("reference".into(), rel.into());
        r.artifacts.push(a);
        r.artifacts.len() - 1
    }

    #[test]
    fn duplicate_engines_distinguish_same_tree_from_elsewhere() {
        let mut r = inventory();
        model(
            &mut r,
            "work/extractions/native/tree/etc/plugins/f.bin",
            "etc/plugins/f.bin",
            "native",
            "aaa",
        );
        model(
            &mut r,
            "work/extractions/binwalk/tree/etc/plugins/f.bin",
            "etc/plugins/f.bin",
            "binwalk",
            "aaa",
        );
        let same = reference(
            &mut r,
            "work/extractions/native/tree/usr/lib/libdla.so",
            "usr/lib/libdla.so",
            "native",
            "/etc/plugins/f.bin",
        );
        let elsewhere = reference(
            &mut r,
            "work/extractions/other/tree/mnt/app/bin",
            "mnt/app/bin",
            "other",
            "/etc/plugins/f.bin",
        );
        let files = ObservedFiles::default();
        resolve(&mut r, &files);
        assert_eq!(r.artifacts[same].metadata["status"], "linked");
        assert_eq!(r.artifacts[same].metadata["linked_tree"], "native");
        assert_eq!(
            r.artifacts[elsewhere].metadata["status"],
            "linked-elsewhere"
        );
        assert_eq!(r.artifacts[elsewhere].metadata["linked_sha256"], "aaa");
    }

    #[test]
    fn same_literal_in_two_trees_retains_different_targets() {
        let mut r = inventory();
        for tree in ["first", "second"] {
            model(&mut r, &format!("{tree}/f.bin"), "f.bin", tree, tree);
            let idx = reference(&mut r, &format!("{tree}/lib.so"), "lib.so", tree, "/f.bin");
            r.artifacts[idx].sha256 = Some("same literal".into());
        }
        resolve(&mut r, &ObservedFiles::default());
        r.finish();
        let targets = r
            .artifacts
            .iter()
            .filter(|a| a.kind == Kind::Reference)
            .map(|a| a.metadata["linked_sha256"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(targets, ["first", "second"]);
    }

    #[test]
    fn a_component_does_not_resolve_a_model_reference() {
        let mut r = inventory();
        model(&mut r, "f.bin", "f.bin", "tree", "hash");
        r.artifacts[0].kind = Kind::Component;
        let idx = reference(&mut r, "lib.so", "lib.so", "tree", "/f.bin");
        let mut files = ObservedFiles::default();
        files.observe("f.bin".into(), "f.bin".into());
        resolve(&mut r, &files);
        assert_eq!(r.artifacts[idx].metadata["status"], "file-present");
    }

    #[test]
    fn conflicting_duplicate_models_stay_unknown() {
        let mut r = inventory();
        model(
            &mut r,
            "work/extractions/native/tree/etc/plugins/f.bin",
            "etc/plugins/f.bin",
            "native",
            "aaa",
        );
        model(
            &mut r,
            "work/extractions/binwalk/tree/etc/plugins/f.bin",
            "etc/plugins/f.bin",
            "binwalk",
            "bbb",
        );
        let idx = reference(
            &mut r,
            "work/extractions/other/tree/mnt/app/bin",
            "mnt/app/bin",
            "other",
            "/etc/plugins/f.bin",
        );
        resolve(&mut r, &ObservedFiles::default());
        assert_eq!(r.artifacts[idx].metadata["status"], "unresolved");
        assert_eq!(r.artifacts[idx].metadata["ambiguous"], "2");
    }

    #[test]
    fn symlinked_target_is_not_observed() {
        let mut r = inventory();
        // The scanner records only regular files. A symlink named mot.bin is
        // skipped, so its path never enters ObservedFiles and cannot satisfy
        // the reference.
        let idx = reference(
            &mut r,
            "work/extractions/binwalk/tree/usr/lib/libdla.so",
            "usr/lib/libdla.so",
            "app",
            "/etc/plugins/mot.bin",
        );
        let mut files = ObservedFiles::default();
        files.observe(
            "work/extractions/binwalk/tree/usr/lib/libdla.so".into(),
            "usr/lib/libdla.so".into(),
        );
        resolve(&mut r, &files);
        assert_eq!(r.artifacts[idx].metadata["status"], "unresolved");
    }

    #[test]
    fn ambiguous_filenames_stay_unknown() {
        let mut r = inventory();
        let idx = reference(
            &mut r,
            "work/extractions/binwalk/tree/usr/lib/libdla.so",
            "usr/lib/libdla.so",
            "app",
            "/etc/plugins/mot.bin",
        );
        let mut files = ObservedFiles::default();
        files.observe(
            "work/extractions/binwalk/tree/opt/a/mot.bin".into(),
            "opt/a/mot.bin".into(),
        );
        files.observe(
            "work/extractions/binwalk/tree/opt/b/mot.bin".into(),
            "opt/b/mot.bin".into(),
        );
        resolve(&mut r, &files);
        assert_eq!(r.artifacts[idx].metadata["status"], "unresolved");
        assert_eq!(r.artifacts[idx].metadata["ambiguous"], "2");
    }

    #[test]
    fn file_without_validated_model_is_file_present() {
        let mut r = inventory();
        let idx = reference(
            &mut r,
            "work/extractions/binwalk/tree/usr/lib/libdla.so",
            "usr/lib/libdla.so",
            "app",
            "/etc/plugins/mot.bin",
        );
        let mut files = ObservedFiles::default();
        files.observe(
            "work/extractions/binwalk/tree/etc/plugins/mot.bin".into(),
            "etc/plugins/mot.bin".into(),
        );
        resolve(&mut r, &files);
        assert_eq!(r.artifacts[idx].metadata["status"], "file-present");
        assert_eq!(r.artifacts[idx].metadata["match"], "logical-path");
    }

    #[test]
    fn no_matches_stay_unresolved() {
        let mut r = inventory();
        let idx = reference(
            &mut r,
            "work/extractions/binwalk/tree/usr/lib/libdla.so",
            "usr/lib/libdla.so",
            "app",
            "/etc/plugins/fas.bin",
        );
        resolve(&mut r, &ObservedFiles::default());
        assert_eq!(r.artifacts[idx].metadata["status"], "unresolved");
        assert!(!r.artifacts[idx].metadata.contains_key("ambiguous"));
    }
}
