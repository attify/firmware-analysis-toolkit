//! Shared ELF section reader for `fat inspect symbols`.
//!
//! Symbol discovery and enrichment use the same parsed sections. Section
//! membership comes from `st_shndx`, not from matching virtual addresses.

use std::fs;
use std::path::Path;

pub const SHT_SYMTAB: u32 = 2;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_SYMTAB_SHNDX: u32 = 18;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHN_UNDEF: u16 = 0;
pub const SHN_LORESERVE: u16 = 0xff00;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;
pub const SHN_XINDEX: u16 = 0xffff;
pub const EM_MIPS: u16 = 8;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSymbolEntry {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub shndx: u32,
    pub sym_type: u8,
    pub bind: u8,
    pub is_dynsym: bool,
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

    pub fn is_mips(&self) -> bool {
        self.machine == EM_MIPS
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

/// Reads both `.symtab` and `.dynsym`, preserving `SHN_ABS` and `SHN_UNDEF`
/// entries (`_gp_disp` and imports) while skipping `STT_FILE` entries and
/// empty names; named `STT_SECTION` symbols such as `_gp_disp` are preserved.
pub fn read_symbols(image: &ElfImage) -> Vec<ElfSymbolEntry> {
    let mut symbols = Vec::new();
    for (index, section) in image.sections.iter().enumerate() {
        if !matches!(section.section_type, SHT_SYMTAB | SHT_DYNSYM) {
            continue;
        }
        read_symbol_table(
            image,
            index,
            section.section_type == SHT_DYNSYM,
            false,
            &mut symbols,
        );
    }
    symbols
}

/// Reads `.dynsym` keeping one entry per dynamic symbol index (index 0 is the
/// null symbol, index N is `dynsym[N]`) so `DT_MIPS_GOTSYM` arithmetic stays
/// exact.
pub fn read_dynsym_indexed(image: &ElfImage) -> Vec<ElfSymbolEntry> {
    let Some(index) = image
        .sections
        .iter()
        .position(|section| section.section_type == SHT_DYNSYM)
    else {
        return Vec::new();
    };
    let mut symbols = Vec::new();
    read_symbol_table(image, index, true, true, &mut symbols);
    symbols
}

fn read_symbol_table(
    image: &ElfImage,
    table_index: usize,
    is_dynsym: bool,
    preserve_positions: bool,
    out: &mut Vec<ElfSymbolEntry>,
) {
    let Some(table) = image.section(table_index as u32) else {
        return;
    };
    let Some(strtab) = image.section(table.link) else {
        return;
    };
    let Ok(strtab_size) = usize::try_from(strtab.size) else {
        return;
    };
    let Ok(strtab_bytes) = slice(&image.bytes, strtab.offset, strtab_size) else {
        return;
    };
    let native_entry_size = if image.is_64 { 24 } else { 16 };
    let declared_entry_size = if table.entry_size == 0 {
        native_entry_size
    } else {
        match usize::try_from(table.entry_size) {
            Ok(size) if size >= native_entry_size => size,
            _ => return,
        }
    };
    let Ok(table_size) = usize::try_from(table.size) else {
        return;
    };
    let max_entries = image.bytes.len() / declared_entry_size;
    let count = (table_size / declared_entry_size).min(max_entries);

    let extended_indexes = image
        .sections
        .iter()
        .find(|section| {
            section.section_type == SHT_SYMTAB_SHNDX && section.link as usize == table_index
        })
        .and_then(|section| {
            let size = usize::try_from(section.size).ok()?;
            slice(&image.bytes, section.offset, size).ok()
        });

    for index in 0..count {
        let Some(entry_offset) = table
            .offset
            .checked_add((index * declared_entry_size) as u64)
        else {
            break;
        };
        let Ok(entry) = slice(&image.bytes, entry_offset, native_entry_size) else {
            break;
        };
        let Some((name_offset, value, size, info, raw_shndx)) = parse_symbol_entry(image, entry)
        else {
            if preserve_positions {
                out.push(ElfSymbolEntry {
                    name: String::new(),
                    value: 0,
                    size: 0,
                    shndx: SHN_UNDEF as u32,
                    sym_type: 0,
                    bind: 0,
                    is_dynsym,
                });
                continue;
            }
            break;
        };
        let sym_type = info & 0x0f;
        let bind = info >> 4;
        let shndx = if raw_shndx == SHN_XINDEX {
            index
                .checked_mul(4)
                .and_then(|offset| {
                    extended_indexes.and_then(|bytes| read_u32(bytes, offset, image.little).ok())
                })
                .unwrap_or(SHN_XINDEX as u32)
        } else {
            raw_shndx as u32
        };
        let name = cstr(strtab_bytes, name_offset as u64).unwrap_or_default();
        if preserve_positions {
            out.push(ElfSymbolEntry {
                name,
                value,
                size,
                shndx,
                sym_type,
                bind,
                is_dynsym,
            });
            continue;
        }
        if sym_type == 4 || name.is_empty() {
            continue;
        }
        out.push(ElfSymbolEntry {
            name,
            value,
            size,
            shndx,
            sym_type,
            bind,
            is_dynsym,
        });
    }
}

fn parse_symbol_entry(image: &ElfImage, entry: &[u8]) -> Option<(u32, u64, u64, u8, u16)> {
    if image.is_64 {
        Some((
            read_u32(entry, 0, image.little).ok()?,
            read_u64(entry, 8, image.little).ok()?,
            read_u64(entry, 16, image.little).ok()?,
            entry[4],
            read_u16(entry, 6, image.little).ok()?,
        ))
    } else {
        Some((
            read_u32(entry, 0, image.little).ok()?,
            read_u32(entry, 4, image.little).ok()? as u64,
            read_u32(entry, 8, image.little).ok()? as u64,
            entry[12],
            read_u16(entry, 14, image.little).ok()?,
        ))
    }
}

fn strip_symbol_prefix(name: &str) -> &str {
    name.strip_prefix("sym.imp.")
        .or_else(|| name.strip_prefix("sym."))
        .unwrap_or(name)
}

/// Exact symbol lookup accepting `sym.imp.` / `sym.` decorated queries. Prefers
/// defined symbols and `.symtab` entries over undefined / `.dynsym` ones.
pub fn find_symbol_address(image: &ElfImage, name: &str) -> Option<ElfSymbolEntry> {
    let bare = strip_symbol_prefix(name);
    let mut best: Option<(bool, bool, ElfSymbolEntry)> = None;
    for entry in read_symbols(image) {
        if entry.name != name && entry.name != bare {
            continue;
        }
        let defined = entry.shndx != SHN_UNDEF as u32;
        let symtab = !entry.is_dynsym;
        let better = match &best {
            None => true,
            Some((best_defined, best_symtab, _)) => {
                (defined, symtab) > (*best_defined, *best_symtab)
            }
        };
        if better {
            best = Some((defined, symtab, entry));
        }
    }
    best.map(|(_, _, entry)| entry)
}

/// Maps a virtual address to a file offset via `PT_LOAD` program headers,
/// falling back to section headers when program headers are absent.
pub fn vaddr_to_file_offset(image: &ElfImage, vaddr: u64) -> Option<u64> {
    mapped_file_range(image, vaddr).map(|range| range.start as u64)
}

/// Contiguous file bytes from this address to the end of its load mapping.
/// Adjacent file contents can belong to entirely different virtual addresses.
pub fn mapped_file_range(image: &ElfImage, vaddr: u64) -> Option<std::ops::Range<usize>> {
    let range = |offset: u64, delta: u64, size: u64| {
        let start = usize::try_from(offset.checked_add(delta)?).ok()?;
        let end = usize::try_from(offset.checked_add(size)?)
            .ok()?
            .min(image.bytes.len());
        (start < end).then_some(start..end)
    };
    let bytes = &image.bytes;
    let (phoff, phentsize, phnum) = if image.is_64 {
        (
            read_u64(bytes, 32, image.little).ok()?,
            read_u16(bytes, 54, image.little).ok()? as u64,
            read_u16(bytes, 56, image.little).ok()? as u64,
        )
    } else {
        (
            read_u32(bytes, 28, image.little).ok()? as u64,
            read_u16(bytes, 42, image.little).ok()? as u64,
            read_u16(bytes, 44, image.little).ok()? as u64,
        )
    };
    let minimum_ph = if image.is_64 { 56 } else { 32 };
    if phoff != 0 && phnum != 0 && phentsize >= minimum_ph {
        let mut saw_load = false;
        for index in 0..phnum {
            let Some(offset) = index
                .checked_mul(phentsize)
                .and_then(|delta| phoff.checked_add(delta))
            else {
                break;
            };
            let Ok(entry) = slice(bytes, offset, phentsize as usize) else {
                break;
            };
            let Ok(p_type) = read_u32(entry, 0, image.little) else {
                break;
            };
            let (p_offset, p_vaddr, p_filesz) = if image.is_64 {
                (
                    read_u64(entry, 8, image.little).ok()?,
                    read_u64(entry, 16, image.little).ok()?,
                    read_u64(entry, 32, image.little).ok()?,
                )
            } else {
                (
                    read_u32(entry, 4, image.little).ok()? as u64,
                    read_u32(entry, 8, image.little).ok()? as u64,
                    read_u32(entry, 16, image.little).ok()? as u64,
                )
            };
            if p_type != PT_LOAD {
                continue;
            }
            saw_load = true;
            if let Some(delta) = vaddr.checked_sub(p_vaddr)
                && delta < p_filesz
            {
                return range(p_offset, delta, p_filesz);
            }
        }
        if saw_load {
            return None;
        }
    }
    image.sections.iter().find_map(|section| {
        if section.section_type == SHT_NOBITS || section.flags & SHF_ALLOC == 0 {
            return None;
        }
        let delta = vaddr.checked_sub(section.addr)?;
        if delta >= section.size {
            return None;
        }
        range(section.offset, delta, section.size)
    })
}

/// Section containing `vaddr`, skipping sections without a loaded address.
pub fn section_for_vaddr(image: &ElfImage, vaddr: u64) -> Option<&Section> {
    image.sections.iter().find(|section| {
        section.flags & SHF_ALLOC != 0
            && vaddr >= section.addr
            && vaddr - section.addr < section.size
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
