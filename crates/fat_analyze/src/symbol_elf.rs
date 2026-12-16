//! Shared ELF section reader for `fat inspect symbols`.
//!
//! Symbol discovery and enrichment use the same parsed sections. Section
//! membership comes from `st_shndx`, not from matching virtual addresses.

use std::fs;
use std::path::Path;

pub const SHT_SYMTAB: u32 = 2;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_SYMTAB_SHNDX: u32 = 18;
pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHN_UNDEF: u16 = 0;
pub const SHN_LORESERVE: u16 = 0xff00;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;
pub const SHN_XINDEX: u16 = 0xffff;
pub const EM_ARM: u16 = 40;
pub const MAX_PREVIEW_BYTES: usize = 64;

#[derive(Debug, Clone)]
pub struct Section {
    pub name_offset: u32,
    pub section_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entry_size: u64,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct ElfImage {
    pub bytes: Vec<u8>,
    pub sections: Vec<Section>,
    pub is_64: bool,
    pub little: bool,
    pub machine: u16,
}

impl ElfImage {
    pub fn section(&self, index: u32) -> Option<&Section> {
        self.sections.get(index as usize)
    }

    pub fn is_arm(&self) -> bool {
        self.machine == EM_ARM
    }
}

pub fn read(path: &Path) -> Result<ElfImage, String> {
    let bytes = fs::read(path).map_err(|error| format!("cannot read ELF file: {error}"))?;
    parse(bytes)
}

pub fn parse(bytes: Vec<u8>) -> Result<ElfImage, String> {
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" {
        return Err("not an ELF file".into());
    }
    let is_64 = match bytes[4] {
        1 => false,
        2 => true,
        other => return Err(format!("unsupported ELF class: {other}")),
    };
    let little = match bytes[5] {
        1 => true,
        2 => false,
        other => return Err(format!("unsupported ELF endianness: {other}")),
    };
    let machine = read_u16(&bytes, 18, little)?;

    let (section_offset, entry_size, header_count, header_name_index) = if is_64 {
        if bytes.len() < 64 {
            return Err("truncated ELF64 header".into());
        }
        (
            read_u64(&bytes, 40, little)?,
            read_u16(&bytes, 58, little)? as usize,
            read_u16(&bytes, 60, little)? as usize,
            read_u16(&bytes, 62, little)? as usize,
        )
    } else {
        (
            read_u32(&bytes, 32, little)? as u64,
            read_u16(&bytes, 46, little)? as usize,
            read_u16(&bytes, 48, little)? as usize,
            read_u16(&bytes, 50, little)? as usize,
        )
    };
    if entry_size == 0 || section_offset == 0 {
        return Ok(ElfImage {
            bytes,
            sections: Vec::new(),
            is_64,
            little,
            machine,
        });
    }
    let minimum = if is_64 { 64 } else { 40 };
    if entry_size < minimum {
        return Err("invalid ELF section header size".into());
    }

    // Extended numbering: e_shnum == 0 uses shdr[0].sh_size, and
    // e_shstrndx == SHN_XINDEX uses shdr[0].sh_link.
    let first = slice(&bytes, section_offset, entry_size)?;
    let first_size = if is_64 {
        read_u64(first, 32, little)?
    } else {
        read_u32(first, 20, little)? as u64
    };
    let first_link = if is_64 {
        read_u32(first, 40, little)?
    } else {
        read_u32(first, 24, little)?
    };
    let count = if header_count == 0 {
        usize::try_from(first_size).map_err(|_| "too many ELF sections")?
    } else {
        header_count
    };
    let name_index = if header_name_index == SHN_XINDEX as usize {
        first_link as usize
    } else {
        header_name_index
    };
    if count > bytes.len() / entry_size {
        return Err("ELF section count outside file".into());
    }

    let mut sections = Vec::with_capacity(count);
    for index in 0..count {
        let offset = section_offset
            .checked_add((index * entry_size) as u64)
            .ok_or("ELF section offset overflow")?;
        let entry = slice(&bytes, offset, entry_size)?;
        let section = if is_64 {
            Section {
                name_offset: read_u32(entry, 0, little)?,
                section_type: read_u32(entry, 4, little)?,
                flags: read_u64(entry, 8, little)?,
                addr: read_u64(entry, 16, little)?,
                offset: read_u64(entry, 24, little)?,
                size: read_u64(entry, 32, little)?,
                link: read_u32(entry, 40, little)?,
                entry_size: read_u64(entry, 56, little)?,
                name: String::new(),
            }
        } else {
            Section {
                name_offset: read_u32(entry, 0, little)?,
                section_type: read_u32(entry, 4, little)?,
                flags: read_u32(entry, 8, little)? as u64,
                addr: read_u32(entry, 12, little)? as u64,
                offset: read_u32(entry, 16, little)? as u64,
                size: read_u32(entry, 20, little)? as u64,
                link: read_u32(entry, 24, little)?,
                entry_size: read_u32(entry, 36, little)? as u64,
                name: String::new(),
            }
        };
        sections.push(section);
    }

    // e_shstrndx == 0 means "no section name table".
    if name_index != 0
        && let Some(names) = sections.get(name_index)
    {
        let name_len = usize::try_from(names.size).map_err(|_| "ELF string table too large")?;
        let name_bytes = slice(&bytes, names.offset, name_len)?;
        for section in &mut sections {
            section.name = cstr(name_bytes, section.name_offset as u64)?;
        }
    }

    Ok(ElfImage {
        bytes,
        sections,
        is_64,
        little,
        machine,
    })
}

pub fn region_for(flags: u64) -> &'static str {
    if flags & SHF_WRITE != 0 {
        "writable"
    } else if flags & SHF_EXECINSTR != 0 {
        "executable"
    } else if flags & SHF_ALLOC != 0 {
        "read-only"
    } else {
        "unknown"
    }
}

pub fn has_dynsym(path: &Path) -> bool {
    read(path).is_ok_and(|image| {
        image
            .sections
            .iter()
            .any(|section| section.section_type == SHT_DYNSYM)
    })
}

pub fn slice(bytes: &[u8], offset: u64, len: usize) -> Result<&[u8], String> {
    let start = usize::try_from(offset).map_err(|_| "ELF offset out of range")?;
    let end = start.checked_add(len).ok_or("ELF offset overflow")?;
    bytes
        .get(start..end)
        .ok_or_else(|| format!("ELF offset {offset} outside file"))
}

pub fn cstr(bytes: &[u8], offset: u64) -> Result<String, String> {
    let start = usize::try_from(offset).map_err(|_| "ELF string offset out of range")?;
    let tail = bytes
        .get(start..)
        .ok_or("ELF string offset outside table")?;
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("unterminated ELF string")?;
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}

pub fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Result<u16, String> {
    let raw = slice(bytes, offset as u64, 2)?;
    Ok(if little {
        u16::from_le_bytes([raw[0], raw[1]])
    } else {
        u16::from_be_bytes([raw[0], raw[1]])
    })
}

pub fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Result<u32, String> {
    let raw = slice(bytes, offset as u64, 4)?;
    Ok(if little {
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
    } else {
        u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
    })
}

pub fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Result<u64, String> {
    let raw = slice(bytes, offset as u64, 8)?;
    Ok(if little {
        u64::from_le_bytes(raw[..8].try_into().unwrap())
    } else {
        u64::from_be_bytes(raw[..8].try_into().unwrap())
    })
}

/// Bounded, section-indexed STT_OBJECT extents. Two aliases disagreeing about
/// the length leave the extent unknown.
pub(crate) fn object_sizes(bytes: &[u8]) -> std::collections::BTreeMap<usize, usize> {
    let mut result = std::collections::BTreeMap::new();
    let Ok(elf) = parse(bytes.to_vec()) else {
        return result;
    };
    let mut remaining = 500_000;
    for table in elf
        .sections
        .iter()
        .filter(|s| matches!(s.section_type, SHT_SYMTAB | SHT_DYNSYM))
    {
        let Ok(stride) = usize::try_from(table.entry_size) else {
            continue;
        };
        let Ok(len) = usize::try_from(table.size) else {
            continue;
        };
        if stride < if elf.is_64 { 24 } else { 16 } {
            continue;
        }
        let Ok(data) = slice(bytes, table.offset, len) else {
            continue;
        };
        for entry in data.chunks_exact(stride) {
            if remaining == 0 {
                return result;
            }
            remaining -= 1;
            let (info, index, addr, len) = if elf.is_64 {
                (
                    entry[4],
                    read_u16(entry, 6, elf.little).unwrap(),
                    read_u64(entry, 8, elf.little).unwrap(),
                    read_u64(entry, 16, elf.little).unwrap(),
                )
            } else {
                (
                    entry[12],
                    read_u16(entry, 14, elf.little).unwrap(),
                    read_u32(entry, 4, elf.little).unwrap() as u64,
                    read_u32(entry, 8, elf.little).unwrap() as u64,
                )
            };
            if info & 15 != 1 || index == 0 || index >= SHN_LORESERVE || len < 8 {
                continue;
            }
            let Some(section) = elf.section(index as u32) else {
                continue;
            };
            let Some(delta) = addr.checked_sub(section.addr) else {
                continue;
            };
            if section.section_type == SHT_NOBITS
                || delta.checked_add(len).is_none_or(|end| end > section.size)
            {
                continue;
            }
            let Some(start) = section.offset.checked_add(delta) else {
                continue;
            };
            if start
                .checked_add(len)
                .is_some_and(|end| end <= bytes.len() as u64)
                && bytes.get(start as usize + 4..start as usize + 8) == Some(b"TFL3")
            {
                result
                    .entry(start as usize)
                    .and_modify(|old| {
                        if *old != len as usize {
                            *old = 0
                        }
                    })
                    .or_insert(len as usize);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_section_count_and_name_index() {
        let names = ["", ".text", ".shstrtab"];
        let mut shstr = vec![0u8];
        let mut offsets = Vec::new();
        for name in names.iter().skip(1) {
            offsets.push(shstr.len() as u32);
            shstr.extend_from_slice(name.as_bytes());
            shstr.push(0);
        }
        let shstr_off = 64usize;
        let sh_off = shstr_off + shstr.len();
        let mut bytes = vec![0u8; sh_off + 3 * 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes());
        bytes[shstr_off..sh_off].copy_from_slice(&shstr);

        // shdr[0].sh_size supplies the count; shdr[0].sh_link supplies e_shstrndx.
        bytes[sh_off + 32..sh_off + 40].copy_from_slice(&3u64.to_le_bytes());
        bytes[sh_off + 40..sh_off + 44].copy_from_slice(&2u32.to_le_bytes());
        let text = sh_off + 64;
        bytes[text..text + 4].copy_from_slice(&offsets[0].to_le_bytes());
        bytes[text + 4..text + 8].copy_from_slice(&1u32.to_le_bytes());
        bytes[text + 8..text + 16].copy_from_slice(&SHF_ALLOC.to_le_bytes());
        bytes[text + 16..text + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[text + 32..text + 40].copy_from_slice(&4u64.to_le_bytes());
        let strs = sh_off + 128;
        bytes[strs..strs + 4].copy_from_slice(&offsets[1].to_le_bytes());
        bytes[strs + 4..strs + 8].copy_from_slice(&3u32.to_le_bytes());
        bytes[strs + 24..strs + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        bytes[strs + 32..strs + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

        let image = parse(bytes).unwrap();
        assert_eq!(image.sections.len(), 3);
        assert_eq!(image.sections[1].name, ".text");
        assert_eq!(image.sections[2].name, ".shstrtab");
    }
}
