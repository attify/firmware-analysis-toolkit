//! ELF symbol table reader for `fat inspect symbols`.
//!
//! Produces a full, unfiltered table. Section membership and preview offsets
//! come from `st_shndx` via the shared `symbol_elf` reader; selection and
//! presentation live in their own modules.

use crate::symbol_elf::{self, Section, SHT_DYNSYM, SHT_SYMTAB, SHT_SYMTAB_SHNDX};
use crate::symbol_enrich;
use crate::symbol_model::{FullSymbolReport, SymbolRow, SymbolTableInfo};
use std::error::Error;
use std::path::Path;

type DynResult<T> = Result<T, Box<dyn Error>>;

pub fn inspect_symbols(
    path: &Path,
    prefer_dynsym: bool,
    preview_bytes: usize,
) -> DynResult<FullSymbolReport> {
    let image = symbol_elf::read(path)?;

    let symtab_index = image
        .sections
        .iter()
        .position(|section| section.section_type == SHT_SYMTAB);
    let dynsym_index = image
        .sections
        .iter()
        .position(|section| section.section_type == SHT_DYNSYM);
    let table_index = if prefer_dynsym {
        dynsym_index.or(symtab_index)
    } else {
        symtab_index.or(dynsym_index)
    }
    .ok_or("ELF has no symbol table (.symtab or .dynsym)")?;
    let table = &image.sections[table_index];
    let strtab = image
        .section(table.link)
        .ok_or("symbol table links to a missing string table")?;
    let strtab_bytes = symbol_elf::slice(&image.bytes, strtab.offset, strtab.size as usize)?;

    let native_entry_size = if image.is_64 { 24 } else { 16 };
    let declared_entry_size = if table.entry_size == 0 {
        native_entry_size
    } else {
        table.entry_size as usize
    };
    if declared_entry_size < native_entry_size {
        return Err("invalid ELF symbol table entry size".into());
    }

    let extended_indexes = image
        .sections
        .iter()
        .find(|section| {
            section.section_type == SHT_SYMTAB_SHNDX && section.link as usize == table_index
        })
        .and_then(|section| {
            symbol_elf::slice(&image.bytes, section.offset, section.size as usize).ok()
        });

    let mut symbols = Vec::new();
    let count = (table.size as usize) / declared_entry_size;
    for index in 0..count {
        let entry_offset = table
            .offset
            .checked_add((index * declared_entry_size) as u64)
            .ok_or("ELF symbol offset overflow")?;
        let entry = symbol_elf::slice(&image.bytes, entry_offset, native_entry_size)?;

        let (name_offset, value, size, info, raw_shndx) = if image.is_64 {
            (
                symbol_elf::read_u32(entry, 0, image.little)?,
                symbol_elf::read_u64(entry, 8, image.little)?,
                symbol_elf::read_u64(entry, 16, image.little)?,
                entry[4],
                symbol_elf::read_u16(entry, 6, image.little)?,
            )
        } else {
            (
                symbol_elf::read_u32(entry, 0, image.little)?,
                symbol_elf::read_u32(entry, 4, image.little)? as u64,
                symbol_elf::read_u32(entry, 8, image.little)? as u64,
                entry[12],
                symbol_elf::read_u16(entry, 14, image.little)?,
            )
        };

        // STT_SECTION and STT_FILE carry no object to write at. Undefined
        // symbols are kept: --dynsym users need imports and PLT entries.
        if matches!(info & 0x0f, 3 | 4) {
            continue;
        }
        let name = symbol_elf::cstr(strtab_bytes, name_offset as u64)?;
        if name.is_empty() {
            continue;
        }

        let candidate = if raw_shndx == symbol_elf::SHN_XINDEX {
            let offset = index
                .checked_mul(4)
                .ok_or("extended symbol index overflow")?;
            Some(
                extended_indexes
                    .and_then(|bytes| symbol_elf::read_u32(bytes, offset, image.little).ok())
                    .ok_or("missing extended symbol section index")?,
            )
        } else if raw_shndx == symbol_elf::SHN_UNDEF || raw_shndx >= symbol_elf::SHN_LORESERVE {
            None
        } else {
            Some(raw_shndx as u32)
        };
        let section = candidate.and_then(|index| image.section(index));
        let section_index = if section.is_some() { candidate } else { None };
        let kind = symbol_kind(raw_shndx, section, info);
        let region = section
            .map(|part| symbol_elf::region_for(part.flags))
            .unwrap_or_else(|| region_for_reserved(raw_shndx));

        symbols.push(SymbolRow {
            address: value,
            size,
            size_hex: format!("0x{size:x}"),
            kind: kind.into(),
            name,
            section: section.map(|part| part.name.clone()).unwrap_or_default(),
            region: region.into(),
            range: crate::symbol_model::address_range(value, size),
            size_human: crate::symbol_model::human_size(size),
            share_percent: 0.0,
            symbol_type: symbol_type(info).into(),
            preview: None,
            section_index,
            raw_name: String::new(),
        });
    }
    symbols.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));

    symbol_enrich::enrich(&image, &mut symbols, preview_bytes)?;

    Ok(FullSymbolReport {
        schema_version: crate::symbol_model::SCHEMA_VERSION,
        file: path.display().to_string(),
        is_arm: image.is_arm(),
        table: SymbolTableInfo {
            source: if table.section_type == SHT_DYNSYM {
                "dynsym"
            } else {
                "symtab"
            }
            .into(),
            sections: image.sections.len(),
            has_symtab: symtab_index.is_some(),
            has_dynsym: dynsym_index.is_some(),
        },
        symbols,
    })
}

pub fn has_dynsym(path: &Path) -> bool {
    symbol_elf::has_dynsym(path)
}

fn symbol_type(info: u8) -> &'static str {
    match info & 0x0f {
        1 => "object",
        2 => "func",
        3 => "section",
        4 => "file",
        5 => "common",
        6 => "tls",
        10 => "gnu-ifunc",
        _ => "notype",
    }
}

fn region_for_reserved(raw_shndx: u16) -> &'static str {
    match raw_shndx {
        symbol_elf::SHN_UNDEF => "undefined",
        symbol_elf::SHN_ABS => "absolute",
        symbol_elf::SHN_COMMON => "common",
        _ => "unknown",
    }
}

fn symbol_kind(raw_shndx: u16, section: Option<&Section>, info: u8) -> &'static str {
    match raw_shndx {
        symbol_elf::SHN_UNDEF => return "U",
        symbol_elf::SHN_ABS => return "A",
        symbol_elf::SHN_COMMON => return "C",
        symbol_elf::SHN_XINDEX => {}
        value if value >= symbol_elf::SHN_LORESERVE => return "?",
        _ => {}
    }
    let Some(section) = section else {
        return "?";
    };
    if section.section_type == symbol_elf::SHT_NOBITS && section.flags & symbol_elf::SHF_WRITE != 0
    {
        "B"
    } else if section.flags & symbol_elf::SHF_WRITE != 0 {
        "D"
    } else if section.flags & symbol_elf::SHF_EXECINSTR != 0 || info & 0x0f == 2 {
        "T"
    } else {
        "r"
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sample_elf32() -> Vec<u8> {
        let shstr = b"\0.shstrtab\0.strtab\0.symtab\0";
        let strtab = b"\0alpha\0beta\0undef\0";
        let header_len = 52usize;
        let shstr_offset = header_len;
        let strtab_offset = shstr_offset + shstr.len();
        let symtab_offset = strtab_offset + strtab.len();
        let sections_offset = symtab_offset + 4 * 16;

        let mut bytes = vec![0u8; sections_offset + 4 * 40];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&(sections_offset as u32).to_le_bytes());
        bytes[46..48].copy_from_slice(&40u16.to_le_bytes());
        bytes[48..50].copy_from_slice(&4u16.to_le_bytes());
        bytes[50..52].copy_from_slice(&1u16.to_le_bytes());

        bytes[shstr_offset..strtab_offset].copy_from_slice(shstr);
        bytes[strtab_offset..symtab_offset].copy_from_slice(strtab);

        // (name, value, size, st_info, st_shndx)
        let symbols: [(u32, u32, u32, u8, u16); 4] = [
            (0, 0, 0, 0, 0),
            (1, 0x1000, 0x10, 0x11, 1),
            (7, 0x2000, 0x40, 0x12, 1),
            (12, 0, 0, 0x12, 0),
        ];
        for (index, (name, value, size, info, shndx)) in symbols.iter().enumerate() {
            let base = symtab_offset + index * 16;
            bytes[base..base + 4].copy_from_slice(&name.to_le_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&value.to_le_bytes());
            bytes[base + 8..base + 12].copy_from_slice(&size.to_le_bytes());
            bytes[base + 12] = *info;
            bytes[base + 14..base + 16].copy_from_slice(&shndx.to_le_bytes());
        }

        let entries: [(u32, u32, u32, u32, u32, u32, u32); 4] = [
            (0, 0, 0, 0, 0, 0, 0),
            (1, 3, 0, shstr_offset as u32, shstr.len() as u32, 0, 0),
            (11, 3, 0, strtab_offset as u32, strtab.len() as u32, 0, 0),
            (19, 2, 3, symtab_offset as u32, 64, 2, 16),
        ];
        for (index, (name, kind, flags, offset, size, link, entsize)) in entries.iter().enumerate()
        {
            let base = sections_offset + index * 40;
            bytes[base..base + 4].copy_from_slice(&name.to_le_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[base + 8..base + 12].copy_from_slice(&flags.to_le_bytes());
            bytes[base + 16..base + 20].copy_from_slice(&offset.to_le_bytes());
            bytes[base + 20..base + 24].copy_from_slice(&size.to_le_bytes());
            bytes[base + 24..base + 28].copy_from_slice(&link.to_le_bytes());
            bytes[base + 36..base + 40].copy_from_slice(&entsize.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn reads_all_symbols_with_generic_fields() {
        let path = std::env::temp_dir().join(format!("fat-symbols-{}.elf", std::process::id()));
        fs::write(&path, sample_elf32()).unwrap();
        let report = inspect_symbols(&path, false, 0).unwrap();
        assert_eq!(report.symbols.len(), 3);
        let alpha = report
            .symbols
            .iter()
            .find(|row| row.name == "alpha")
            .unwrap();
        assert_eq!(alpha.size, 16);
        assert_eq!(alpha.size_hex, "0x10");
        assert_eq!(alpha.size_human, "16 B");
        assert_eq!(alpha.range, "[0x1000, 0x1010)");
        assert_eq!(alpha.symbol_type, "object");
        assert_eq!(alpha.section_index, Some(1));
        assert_eq!(report.table.source, "symtab");
        assert!(report.table.has_symtab);
        assert!(!report.table.has_dynsym);

        let undefined = report
            .symbols
            .iter()
            .find(|row| row.name == "undef")
            .unwrap();
        assert_eq!(undefined.name, "undef");
        assert_eq!(undefined.kind, "U");
        assert_eq!(undefined.region, "undefined");
        assert!(undefined.section.is_empty());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_non_elf_input() {
        let path = std::env::temp_dir().join(format!("fat-symbols-bad-{}.elf", std::process::id()));
        fs::write(&path, b"not an elf").unwrap();
        assert!(inspect_symbols(&path, false, 0).is_err());
        fs::remove_file(path).unwrap();
    }
}
