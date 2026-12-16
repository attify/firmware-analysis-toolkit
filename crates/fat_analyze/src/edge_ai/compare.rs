//! Compare stable logical paths, keeping byte and interface changes independent.
use super::*;
use serde_json::json;

#[derive(Debug, Serialize)]
pub struct Change {
    pub path: String,
    pub status: &'static str,
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub content_changed: Option<bool>,
    pub descriptor_changed: Option<bool>,
    pub io_changed: Option<bool>,
}
fn by_path(inv: &Inventory) -> BTreeMap<String, Vec<&Artifact>> {
    let mut map = BTreeMap::<String, Vec<&Artifact>>::new();
    for a in &inv.artifacts {
        if !matches!(
            a.kind,
            Kind::Model | Kind::Opaque | Kind::Component | Kind::Descriptor
        ) {
            continue;
        }
        for l in &a.locations {
            let mut key = l.member.clone().unwrap_or_else(|| l.logical_path.clone());
            if l.offset != 0 && l.member.is_none() {
                key.push_str(&format!("@{:#x}", l.offset));
            }
            let entries = map.entry(key).or_default();
            if !entries.iter().any(|v| std::ptr::eq(*v, a)) {
                entries.push(a)
            }
        }
    }
    map
}
fn io(a: &Artifact) -> Value {
    if a.kind != Kind::Model {
        return Value::Null;
    }
    let m = if a.format == Some(Tflite) {
        &a.details["subgraphs"][0]
    } else {
        &a.details
    };
    if m.get("inputs").is_none() {
        return json!([
            a.metadata.get("input_shapes"),
            a.metadata.get("output_shapes")
        ]);
    }
    json!({"inputs":m["inputs"],"outputs":m["outputs"]})
}
fn brief(a: &Artifact) -> Value {
    json!({"sha256":a.sha256,"bytes":a.size_bytes,"descriptor":a.metadata.get("companion_sha256"),
        "format":a.format,"io":io(a),"declared":a.details.get("declared"),
        "mcif_records":a.details.get("mcif_records")})
}
pub fn changes(left: &Inventory, right: &Inventory) -> Vec<Change> {
    let a = by_path(left);
    let b = by_path(right);
    let paths = a
        .keys()
        .chain(b.keys())
        .collect::<std::collections::BTreeSet<_>>();
    let mut result = Vec::new();
    for path in paths {
        let x = a.get(path);
        let y = b.get(path);
        let mut c = Change {
            path: path.clone(),
            status: "ambiguous",
            before: x.map(|v| Value::Array(v.iter().map(|a| brief(a)).collect())),
            after: y.map(|v| Value::Array(v.iter().map(|a| brief(a)).collect())),
            content_changed: None,
            descriptor_changed: None,
            io_changed: None,
        };
        match (x.map(Vec::as_slice), y.map(Vec::as_slice)) {
            (Some([old]), Some([new])) => {
                c.content_changed = old
                    .sha256
                    .as_ref()
                    .zip(new.sha256.as_ref())
                    .map(|(x, y)| x != y);
                c.descriptor_changed = Some(
                    old.metadata.get("companion_sha256") != new.metadata.get("companion_sha256"),
                );
                let old_io = &c.before.as_ref().unwrap()[0]["io"];
                let new_io = &c.after.as_ref().unwrap()[0]["io"];
                if !old_io.is_null() && !new_io.is_null() {
                    c.io_changed = Some(old_io != new_io)
                }
                c.status = if [c.content_changed, c.descriptor_changed, c.io_changed]
                    .contains(&Some(true))
                {
                    "changed"
                } else if c.content_changed.is_none() {
                    "unresolved"
                } else {
                    "unchanged"
                };
            }
            (None, _) => c.status = "only-right",
            (_, None) => c.status = "only-left",
            _ => (),
        }
        result.push(c)
    }
    result
}
