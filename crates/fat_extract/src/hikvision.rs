//! Model packs as seen in the DFR and FD application partitions.
//! Validate the complete directory before handing any member to the output tree.
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

pub const MAGIC: &[u8] = b"\xef\xbe\xed\xfe";
const START: usize = 0x10000;
const STRIDE: usize = 0x148;

pub struct Member<'a> {
    pub name: PathBuf,
    pub offset: usize,
    pub bytes: &'a [u8],
    pub algorithm_archive: bool,
}

fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or incomplete Hikvision model pack",
    )
}

fn text(field: &[u8]) -> io::Result<&str> {
    let end = field.iter().position(|&x| x == 0).ok_or_else(bad)?;
    std::str::from_utf8(&field[..end]).map_err(|_| bad())
}

pub fn members(bytes: &[u8]) -> io::Result<Vec<Member<'_>>> {
    if bytes.len() < START || !bytes.starts_with(MAGIC) {
        return Err(bad());
    }
    let word = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
    let count = word(8);
    if word(4) != bytes.len() || count == 0 || count > (START - 20) / STRIDE {
        return Err(bad());
    }
    let mut result = Vec::with_capacity(count);
    let mut names = BTreeSet::new();
    let mut next = START;
    for i in 0..count {
        let row = 20 + i * STRIDE;
        let flag = word(row);
        let dir = text(&bytes[row + 4..row + 128])?
            .strip_prefix("./")
            .ok_or_else(bad)?;
        let name_field = &bytes[row + 128..row + 268];
        let name = text(name_field.strip_prefix(&[0]).unwrap_or(name_field))?;
        let safe = |s: &str| {
            !s.is_empty()
                && !matches!(s, "." | "..")
                && !s.contains(['\\', '/', ':'])
                && !s.chars().any(char::is_control)
        };
        if !safe(name)
            || (!dir.is_empty()
                && !dir
                    .strip_suffix('/')
                    .is_some_and(|d| d.split('/').all(safe)))
        {
            return Err(bad());
        }
        let name = Path::new(dir).join(name);
        let offset = word(row + 268);
        let size = word(row + 272);
        if !names.insert(name.clone()) || offset != next || size == 0 || !matches!(flag, 1 | 2) {
            return Err(bad());
        }
        next = offset.checked_add(size).ok_or_else(bad)?;
        let data = bytes.get(offset..next).ok_or_else(bad)?;
        if flag == 2 && !data.starts_with(b"\x1f\x8b\x08") {
            return Err(bad());
        }
        result.push(Member {
            name,
            offset,
            bytes: data,
            algorithm_archive: flag == 2,
        });
    }
    if next != bytes.len() {
        return Err(bad());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{extract, ArtifactStatus, PipelineOptions};
    #[test]
    fn pack_directory_offsets_and_native_publication() {
        let mut data = vec![0u8; START + 3];
        data[..4].copy_from_slice(MAGIC);
        for (offset, value) in [(4, START + 3), (8, 1), (20, 1), (288, START), (292, 3)] {
            data[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        data[24..32].copy_from_slice(b"./model/");
        data[149..154].copy_from_slice(b"a.bin");
        data[START..].copy_from_slice(b"abc");
        assert_eq!(members(&data).unwrap()[0].name, Path::new("model/a.bin"));
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("sample");
        std::fs::write(&input, &data).unwrap();
        let result = extract(&input, &temp.path().join("out"), PipelineOptions::default()).unwrap();
        let a = &result.artifacts[0];
        assert_eq!(a.status, ArtifactStatus::Recovered);
        assert_eq!(
            std::fs::read(a.output.as_ref().unwrap().join("model/a.bin")).unwrap(),
            b"abc"
        );
        assert!(members(&data[..START + 2]).is_err());
        data[288] = 1;
        assert!(members(&data).is_err());
        data[288] = 0;
        data[149..154].copy_from_slice(b"../ab");
        assert!(members(&data).is_err());
    }
}
