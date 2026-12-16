//! Distinct on-disk layouts. Only NVTM uses the documented DMA arena offsets.
use memchr::memmem::find;
use serde_json::{json, Value};

fn u32_at(b: &[u8], p: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(p..)?.get(..4)?.try_into().ok()?) as usize)
}
fn text(b: &[u8]) -> Option<&str> {
    let s = b.split(|&c| c == 0).next()?;
    s.iter()
        .all(|c| c.is_ascii_graphic() || *c == b' ')
        .then(|| std::str::from_utf8(s).ok())
        .flatten()
}
fn scale(b: &[u8]) -> Option<f32> {
    let f = f32::from_le_bytes(b.get(..4)?.try_into().ok()?);
    f.is_finite().then_some(f)
}
fn half(b: &[u8], p: usize) -> usize {
    u16::from_le_bytes([b[p], b[p + 1]]) as usize
}

pub fn nvtm(b: &[u8]) -> Option<Value> {
    if b.get(..4)? != b"NVTM" || u32_at(b, 4)? != 1 {
        return None;
    }
    let arena = u32_at(b, 8)?;
    let program = u32_at(b, 12)?;
    let size = u32_at(b, 16)?;
    let end = program.checked_add(size)?;
    let nt = u32_at(b, 20)?;
    let nb = u32_at(b, 24)?;
    let nr = u32_at(b, 28)?;
    if end > arena || size == 0 || !(2..=4096).contains(&nt) || nb > 65536 || nr > 2_000_000 {
        return None;
    }
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut pos = 32 + 48 * nt;
    for t in b.get(32..pos)?.chunks_exact(48) {
        let name = text(&t[..32])?;
        let offset = u32_at(t, 32)?;
        let shape = [half(t, 36), half(t, 38), half(t, 40)];
        let bpe = t[42] as usize;
        let flags = t[43];
        let len = shape.iter().try_fold(bpe, |n, &d| n.checked_mul(d))?;
        if len == 0 || !matches!(bpe, 1 | 2 | 4) || offset.checked_add(len)? > arena {
            return None;
        }
        let dtype = format!("{}INT{}", if flags & 2 == 0 { "U" } else { "" }, 8 * bpe);
        let tensor = json!({"name":name,"arena_offset":offset,"shape":shape,"layout":"CHW","flags":flags,
            "bytes_per_element":bpe,"dtype":dtype,"scale":scale(&t[44..])?,
            "planes":match flags {5=>Some("RGB"),11=>Some("YUV"),_=>None}});
        if flags & 1 != 0 {
            inputs.push(tensor)
        } else {
            outputs.push(tensor)
        }
    }
    if inputs.is_empty() || outputs.is_empty() {
        return None;
    }
    let mut file_offset = None;
    for _ in 0..nb {
        let h = b.get(pos..)?.get(..8)?;
        let offset = u32_at(h, 0)?;
        let n = u32_at(h, 4)?;
        let stop = offset.checked_add(n)?;
        if stop > arena {
            return None;
        }
        pos += 8;
        if offset <= program && end <= stop {
            if file_offset.is_some() {
                return None;
            }
            file_offset = Some(pos.checked_add(program - offset)?);
        }
        pos = pos.checked_add(n)?.checked_add(3)? & !3;
    }
    if pos.checked_add(nr * 4)? != b.len() {
        return None;
    }
    for entry in b.get(pos..)?.chunks_exact(4) {
        let raw = u32_at(entry, 0)?;
        let offset = raw & 0x7fffffff;
        let width = if raw >> 31 != 0 { 8 } else { 4 };
        if offset < program || offset.checked_add(width)? > end {
            return None;
        }
    }
    Some(
        json!({"version":1,"arena_size":arena,"program_arena_offset":program,
        "program_file_offset":file_offset?,"program_size":size,"blob_count":nb,
        "relocation_count":nr,"inputs":inputs,"outputs":outputs}),
    )
}

pub fn ai3(b: &[u8]) -> Option<Value> {
    if !b.starts_with(b"NVT3BEGI") || !b.ends_with(b"NVT3ENDF") {
        return None;
    }
    let q = |p: usize| usize::try_from(u64::from_le_bytes(b.get(p..p + 8)?.try_into().ok()?)).ok();
    let start = q(0x50)?;
    let size = q(0x60)?;
    if size == 0 || start.checked_add(size)? != b.len() - 8 {
        return None;
    }
    let head = b.get(..start)?;
    let mut tags = std::collections::BTreeMap::new();
    let mut p = 0;
    for name in ["MCIF", "GFIF", "BFIF", "IMIF", "APIF", "OINF", "ILIF"] {
        let pos = p + find(head.get(p..)?, name.as_bytes())?;
        tags.insert(name, pos);
        p = pos + 4;
    }
    let mc = q(0x40)?;
    let span = tags["GFIF"] - tags["MCIF"];
    if mc == 0
        || mc > 65536
        || !(16 + mc * 156..=20 + mc * 156).contains(&span)
        || tags["ILIF"] + 52 != q(0x58)?
        || q(0x58)? >= start
    {
        return None;
    }
    let rows = head.get(tags["OINF"] + 12..tags["ILIF"].checked_sub(4)?)?;
    if rows.len() % 384 != 0 || !(3..=1024).contains(&(rows.len() / 384)) {
        return None;
    }
    let mut tensors = Vec::new();
    for t in rows.chunks_exact(384).skip(1) {
        let dims = (0..5)
            .map(|i| u32_at(t, 0x128 + 4 * i))
            .collect::<Option<Vec<_>>>()?;
        let name = text(&t[..192])?;
        if name.is_empty() || dims[0] == 0 || dims[1] == 0 {
            return None;
        }
        tensors.push(json!({"name":name,"operator":text(&t[192..288])?,
            "shape":dims,"layout":text(&t[0x16c..0x174]).unwrap_or_default(),
            "type_code":u32_at(t,0x124)?,"scale":scale(&t[0x144..])?}));
    }
    let input = tensors.remove(0);
    Some(
        json!({"toolchain":text(b.get(12..28)?)?,"mcif_records":mc,"sections":tags,
        "payload_start":start,"payload_size":size,"inputs":[input],"outputs":tensors}),
    )
}

// Only the 0x01010004 layout is supported. Require agreement between the
// 16-bit OINF and 32-bit OIN2 interfaces, not a particular filename or task.
pub fn legacy(b: &[u8]) -> Option<Value> {
    if u32_at(b, 0)? != 0x01010004 {
        return None;
    }
    let n = u32_at(b, 8)?;
    let groups = u32_at(b, 12)?;
    if !(1..=65535).contains(&n) || groups == 0 || groups > n || u32_at(b, 28)? != 176 * groups {
        return None;
    }
    let start = 48 + n * 92;
    let tail = b.get(start..)?;
    if !tail.starts_with(b"OINF") {
        return None;
    }
    let il = find(tail, b"ILIF")?;
    let table = tail.get(4..il.checked_sub(4)?)?;
    if table.len() % 336 != 0 || !(3..=1024).contains(&(table.len() / 336)) {
        return None;
    }
    let mut pos = il + 4;
    let mut second = 0;
    for tag in [b"PDEF", b"OIN2", b"ISIF", b"BIH1"] {
        pos += find(tail.get(pos..)?, tag)? + 4;
        if tag == b"OIN2" {
            second = pos
        }
        if tag == b"ISIF" && pos - 4 < second + 36 * (table.len() / 336) {
            return None;
        }
    }
    if tail.len()
        < pos
            .checked_add(u32_at(b, 40)?)?
            .checked_add(groups * 176)?
            .checked_add(u32_at(b, 20)?)?
    {
        return None;
    }
    let mut rows = Vec::new();
    for (i, t) in table.chunks_exact(336).enumerate().skip(1) {
        let mut fields = [0usize; 6];
        for (j, x) in fields.iter_mut().enumerate() {
            *x = half(t, 288 + 2 * j);
            if *x != u32_at(tail, second + i * 36 + 4 * j)? {
                return None;
            }
        }
        if fields[2..].contains(&0) {
            return None;
        }
        rows.push(json!({"name":text(&t[..192])?,"shape":&fields[2..],"layout":"WHCN","record":i}));
    }
    let input = rows.remove(0);
    Some(
        json!({"version":"0x01010004","layer_count":n,"groups":groups,"oinf_offset":start,
        "oin2_offset":start+second-4,"inputs":[input],"outputs":rows}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_ai::{compare, scan, Input};
    fn word(b: &mut [u8], i: usize, v: u32) {
        b[i..i + 4].copy_from_slice(&v.to_le_bytes())
    }
    fn network() -> Vec<u8> {
        let mut b = vec![0; 144];
        b[..4].copy_from_slice(b"NVTM");
        for (i, v) in [1, 8192, 4096, 4, 2, 1, 1].into_iter().enumerate() {
            word(&mut b, 4 + 4 * i, v)
        }
        for (p, f) in [(32, 11), (80, 2)] {
            b[p] = b'x';
            b[p + 36..p + 44].copy_from_slice(&[3, 0, 2, 0, 1, 0, 1, f]);
            word(&mut b, p + 44, 0.125f32.to_bits());
        }
        word(&mut b, 128, 4096);
        word(&mut b, 132, 4);
        word(&mut b, 140, 4096);
        b
    }
    #[test]
    fn nvtm_distinguishes_arena_from_file_and_checks_relocations() {
        let mut b = network();
        let v = nvtm(&b).unwrap();
        assert_eq!(v["program_file_offset"], 136);
        assert_eq!(v["program_arena_offset"], 4096);
        assert_eq!(v["inputs"][0]["planes"], "YUV");
        assert!(nvtm(&b[..143]).is_none());
        word(&mut b, 140, 4097);
        assert!(nvtm(&b).is_none());
        assert!(legacy(b"\x04\x00\x01\x01OINFILIF").is_none());
    }
    #[test]
    fn manifest_hash_conflicts_remain_visible_and_never_follow_paths() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.nvtm"), network()).unwrap();
        let files = json!({"model":{"files":{"a.nvtm":"incorrect","../b.nvtm":"invalid","absent.bin":"missing"}}});
        std::fs::write(dir.path().join("model.json"), files.to_string()).unwrap();
        let r = scan(Input::Directory(dir.path()), &[]).unwrap();
        assert_eq!(r.model_count, 1);
        assert!(r.coverage.incomplete);
        assert_eq!(r.artifacts[0].metadata["companion_status"], "hash-conflict");
        let links = &r.artifacts[1].details["links"];
        for state in ["hash-conflict", "invalid-path", "missing"] {
            assert!(links
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["status"] == state));
        }
    }
    #[test]
    fn ai3_diff_distinguishes_descriptor_and_tensor_changes() {
        let mut b = vec![0; 1616];
        b[..8].copy_from_slice(b"NVT3BEGI");
        b[1608..].copy_from_slice(b"NVT3ENDF");
        for (i, v) in [(64, 1), (80, 1600), (88, 1556), (96, 8)] {
            word(&mut b, i, v)
        }
        for (i, tag) in [
            (128, b"MCIF"),
            (300, b"GFIF"),
            (304, b"BFIF"),
            (308, b"IMIF"),
            (312, b"APIF"),
            (336, b"OINF"),
            (1504, b"ILIF"),
        ] {
            b[i..i + 4].copy_from_slice(tag);
        }
        for p in [348 + 384, 348 + 768] {
            b[p] = b'x';
            word(&mut b, p + 0x128, 112);
            word(&mut b, p + 0x12c, 112);
        }
        assert!(ai3(&b[..1608]).is_none());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("face.bin");
        std::fs::write(&path, &b).unwrap();
        let read = || scan(Input::Directory(dir.path()), &[]).unwrap();
        let first = read();
        assert_eq!(first.model_count, 1);
        let sidecar = dir.path().join("face.bin.dsc");
        std::fs::write(&sidecar, br#"{"input_width":"112","input_height":112}"#).unwrap();
        let next = read();
        assert_eq!(
            next.artifacts[0].metadata["companion_status"],
            "dimensions-match"
        );
        let changes = compare::changes(&first, &next);
        assert_eq!(changes[0].content_changed, Some(false));
        assert_eq!(changes[0].descriptor_changed, Some(true));
        word(&mut b, 348 + 384 + 0x128, 113);
        std::fs::write(&path, b).unwrap();
        let last = read();
        assert_eq!(
            last.artifacts[0].metadata["companion_status"],
            "dimension-conflict"
        );
        assert_eq!(compare::changes(&next, &last)[0].io_changed, Some(true));
    }
}
