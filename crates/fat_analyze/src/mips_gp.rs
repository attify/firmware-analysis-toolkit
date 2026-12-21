//! Pure-Rust MIPS32 `gp` / GOT / dynamic metadata resolution.
//!
//! MIPS PIC code computes `gp` from the GOT base plus the 0x7ff0 bias, or
//! from the linker-defined `_gp_disp` symbol. This module resolves that value
//! from ELF metadata and exposes GOT slot decoding helpers.

use std::path::Path;

use serde::Serialize;

use crate::symbol_elf::{self, ElfImage, ElfSymbolEntry};

const GOT_GP_BIAS: u64 = 0x7ff0;
const DT_NULL: u64 = 0;
const DT_PLTGOT: u64 = 3;
const DT_MIPS_LOCAL_GOTNO: u64 = 0x7000_000a;
const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;
const DT_MIPS_GOTSYM: u64 = 0x7000_0013;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GpSource {
    Explicit,
    SymbolGpDisp,
    SymbolGp,
    DynamicPltGot,
    GotSection,
    PrologueDerived,
}

impl GpSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            GpSource::Explicit => "explicit",
            GpSource::SymbolGpDisp => "symbol_gp_disp",
            GpSource::SymbolGp => "symbol_gp",
            GpSource::DynamicPltGot => "dynamic_plt_got",
            GpSource::GotSection => "got_section",
            GpSource::PrologueDerived => "prologue_derived",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MipsGpInfo {
    pub gp: u64,
    pub source: GpSource,
    pub got_vaddr: Option<u64>,
    pub got_size: Option<u64>,
    pub local_gotno: Option<u32>,
    pub gotsym: Option<u32>,
    pub symtabno: Option<u32>,
    pub verified_by_prologue: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct DynamicInfo {
    pltgot: Option<u64>,
    local_gotno: Option<u32>,
    gotsym: Option<u32>,
    symtabno: Option<u32>,
}

pub fn resolve_mips_gp(image: &ElfImage) -> Option<MipsGpInfo> {
    if !image.is_mips() || image.is_64 {
        return None;
    }
    let dynamic = parse_dynamic(image);
    let symbols = symbol_elf::read_symbols(image);
    let got_section = image
        .sections
        .iter()
        .find(|section| section.name == ".got" && section.addr != 0);

    let pltgot = dynamic.pltgot.filter(|value| *value != 0);
    let got_vaddr = pltgot.or_else(|| got_section.map(|section| section.addr));
    let got_size = got_section
        .filter(|section| Some(section.addr) == got_vaddr)
        .map(|section| section.size);

    let (gp, source, prologue_addr) = if let Some(value) = find_nonzero_symbol(&symbols, "_gp_disp")
    {
        (value, GpSource::SymbolGpDisp, None)
    } else if let Some(value) = find_nonzero_symbol(&symbols, "_gp") {
        (value, GpSource::SymbolGp, None)
    } else if let Some(pltgot) = pltgot {
        (
            pltgot.wrapping_add(GOT_GP_BIAS) & 0xffff_ffff,
            GpSource::DynamicPltGot,
            None,
        )
    } else if let Some(section) = got_section {
        (
            section.addr.wrapping_add(GOT_GP_BIAS) & 0xffff_ffff,
            GpSource::GotSection,
            None,
        )
    } else {
        let (addr, gp) = find_pic_prologue(image, None)?;
        (gp, GpSource::PrologueDerived, Some(addr))
    };

    let verified_by_prologue = match prologue_addr {
        Some(addr) => Some(addr),
        None => find_pic_prologue(image, Some(gp)).map(|(addr, _)| addr),
    };

    Some(MipsGpInfo {
        gp,
        source,
        got_vaddr,
        got_size,
        local_gotno: dynamic.local_gotno,
        gotsym: dynamic.gotsym,
        symtabno: dynamic.symtabno,
        verified_by_prologue,
    })
}

pub fn resolve_mips_gp_file(path: &Path) -> Result<Option<MipsGpInfo>, String> {
    let image = match symbol_elf::read(path) {
        Ok(image) => image,
        Err(error) if error == "not an ELF file" => return Ok(None),
        Err(error) => return Err(error),
    };
    if !image.is_mips() || image.is_64 {
        return Ok(None);
    }
    Ok(resolve_mips_gp(&image))
}

/// Decodes the canonical MIPS PIC prologue at `func_vaddr`:
/// `lui gp, hi; addiu gp, gp, lo; addu gp, gp, t9`.
pub fn verify_gp_from_prologue(image: &ElfImage, func_vaddr: u64) -> Option<u64> {
    if !image.is_mips() || image.is_64 {
        return None;
    }
    let bytes = &image.bytes[symbol_elf::mapped_file_range(image, func_vaddr)?];
    let w0 = symbol_elf::read_u32(bytes, 0, image.little).ok()?;
    let w1 = symbol_elf::read_u32(bytes, 4, image.little).ok()?;
    let w2 = symbol_elf::read_u32(bytes, 8, image.little).ok()?;
    decode_pic_prologue([w0, w1, w2], func_vaddr)
}

fn decode_pic_prologue(words: [u32; 3], func_vaddr: u64) -> Option<u64> {
    let [w0, w1, w2] = words;
    if (w0 >> 16) != 0x3c1c || (w1 >> 16) != 0x279c || w2 != 0x0399_e021 {
        return None;
    }
    let hi = (w0 & 0xffff) << 16;
    let lo = (w1 & 0xffff) as u16 as i16 as i32 as u32;
    Some(hi.wrapping_add(lo).wrapping_add(func_vaddr as u32) as u64)
}

fn find_pic_prologue(image: &ElfImage, expected_gp: Option<u64>) -> Option<(u64, u64)> {
    for section in &image.sections {
        if section.flags & symbol_elf::SHF_EXECINSTR == 0
            || section.section_type == symbol_elf::SHT_NOBITS
        {
            continue;
        }
        let Ok(size) = usize::try_from(section.size) else {
            continue;
        };
        if size < 12 {
            continue;
        }
        let Ok(bytes) = symbol_elf::slice(&image.bytes, section.offset, size) else {
            continue;
        };
        let mut offset = 0usize;
        while offset + 12 <= bytes.len() {
            let (Ok(w0), Ok(w1), Ok(w2)) = (
                symbol_elf::read_u32(bytes, offset, image.little),
                symbol_elf::read_u32(bytes, offset + 4, image.little),
                symbol_elf::read_u32(bytes, offset + 8, image.little),
            ) else {
                break;
            };
            if (w0 >> 16) == 0x3c1c
                && (w1 >> 16) == 0x279c
                && w2 == 0x0399_e021
                && let Some(vaddr) = section.addr.checked_add(offset as u64)
                && let Some(gp) = decode_pic_prologue([w0, w1, w2], vaddr)
                && expected_gp.is_none_or(|expected| expected == gp)
            {
                return Some((vaddr, gp));
            }
            offset += 4;
        }
    }
    None
}

fn find_nonzero_symbol(symbols: &[ElfSymbolEntry], name: &str) -> Option<u64> {
    let mut best = None;
    for entry in symbols {
        if entry.name != name || entry.value == 0 || entry.shndx == u32::from(symbol_elf::SHN_UNDEF)
        {
            continue;
        }
        if !entry.is_dynsym {
            return Some(entry.value);
        }
        best = Some(entry.value);
    }
    best
}

fn dynamic_bytes(image: &ElfImage) -> Option<&[u8]> {
    if let Some(section) = image
        .sections
        .iter()
        .find(|section| section.section_type == symbol_elf::SHT_DYNAMIC)
    {
        let size = usize::try_from(section.size).ok()?;
        if let Ok(bytes) = symbol_elf::slice(&image.bytes, section.offset, size) {
            return Some(bytes);
        }
    }
    let bytes = &image.bytes;
    let (phoff, phentsize, phnum) = if image.is_64 {
        (
            symbol_elf::read_u64(bytes, 32, image.little).ok()?,
            symbol_elf::read_u16(bytes, 54, image.little).ok()? as u64,
            symbol_elf::read_u16(bytes, 56, image.little).ok()? as u64,
        )
    } else {
        (
            symbol_elf::read_u32(bytes, 28, image.little).ok()? as u64,
            symbol_elf::read_u16(bytes, 42, image.little).ok()? as u64,
            symbol_elf::read_u16(bytes, 44, image.little).ok()? as u64,
        )
    };
    let minimum_ph = if image.is_64 { 56 } else { 32 };
    if phoff == 0 || phnum == 0 || phentsize < minimum_ph {
        return None;
    }
    for index in 0..phnum {
        let offset = index
            .checked_mul(phentsize)
            .and_then(|delta| phoff.checked_add(delta))?;
        let entry = symbol_elf::slice(bytes, offset, phentsize as usize).ok()?;
        let p_type = symbol_elf::read_u32(entry, 0, image.little).ok()?;
        if p_type != symbol_elf::PT_DYNAMIC {
            continue;
        }
        let (p_offset, p_filesz) = if image.is_64 {
            (
                symbol_elf::read_u64(entry, 8, image.little).ok()?,
                symbol_elf::read_u64(entry, 32, image.little).ok()?,
            )
        } else {
            (
                symbol_elf::read_u32(entry, 4, image.little).ok()? as u64,
                symbol_elf::read_u32(entry, 16, image.little).ok()? as u64,
            )
        };
        let size = usize::try_from(p_filesz).ok()?;
        return symbol_elf::slice(bytes, p_offset, size).ok();
    }
    None
}

fn parse_dynamic(image: &ElfImage) -> DynamicInfo {
    let mut info = DynamicInfo::default();
    let Some(bytes) = dynamic_bytes(image) else {
        return info;
    };
    let entry_size = if image.is_64 { 16 } else { 8 };
    for entry in bytes.chunks_exact(entry_size) {
        let (tag, value) = if image.is_64 {
            let Ok(tag) = symbol_elf::read_u64(entry, 0, image.little) else {
                break;
            };
            let Ok(value) = symbol_elf::read_u64(entry, 8, image.little) else {
                break;
            };
            (tag, value)
        } else {
            let Ok(tag) = symbol_elf::read_u32(entry, 0, image.little) else {
                break;
            };
            let Ok(value) = symbol_elf::read_u32(entry, 4, image.little) else {
                break;
            };
            (u64::from(tag), u64::from(value))
        };
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_PLTGOT => info.pltgot = Some(value),
            DT_MIPS_LOCAL_GOTNO => info.local_gotno = u32::try_from(value).ok(),
            DT_MIPS_SYMTABNO => info.symtabno = u32::try_from(value).ok(),
            DT_MIPS_GOTSYM => info.gotsym = u32::try_from(value).ok(),
            _ => {}
        }
    }
    info
}

#[derive(Debug, Clone)]
pub struct MipsGotTable {
    gp: u64,
    got_vaddr: u64,
    got_entries: Vec<u32>,
    local_gotno: Option<u32>,
    gotsym: Option<u32>,
    dynsyms: Vec<ElfSymbolEntry>,
}

pub fn build_got_table(image: &ElfImage, info: &MipsGpInfo) -> Option<MipsGotTable> {
    let got_section = image
        .sections
        .iter()
        .find(|section| section.name == ".got" && section.addr != 0);
    let got_vaddr = info
        .got_vaddr
        .or_else(|| got_section.map(|section| section.addr))?;
    let mapped = symbol_elf::mapped_file_range(image, got_vaddr).or_else(|| {
        let section = got_section
            .filter(|s| s.addr == got_vaddr && s.section_type != symbol_elf::SHT_NOBITS)?;
        let start = usize::try_from(section.offset).ok()?;
        let end = start.checked_add(usize::try_from(section.size).ok()?)?;
        (end <= image.bytes.len()).then_some(start..end)
    })?;
    let dynsyms = symbol_elf::read_dynsym_indexed(image);
    let local_gotno = info.local_gotno;
    let gotsym = info.gotsym;

    let size = if let Some(section) = got_section.filter(|section| section.addr == got_vaddr) {
        section.size
    } else if let Some(size) = info.got_size {
        size
    } else {
        let local = u64::from(local_gotno?);
        let got = u64::from(gotsym?);
        let total_dyn = dynsyms.len() as u64;
        local
            .checked_add(total_dyn.saturating_sub(got))?
            .checked_mul(4)?
    };
    let size = usize::try_from(size).ok()?.min(mapped.len());
    let got_entries: Vec<_> = image.bytes[mapped][..size]
        .chunks_exact(4)
        .filter_map(|word| symbol_elf::read_u32(word, 0, image.little).ok())
        .collect();
    if got_entries.is_empty() {
        return None;
    }
    Some(MipsGotTable {
        gp: info.gp,
        got_vaddr,
        got_entries,
        local_gotno,
        gotsym,
        dynsyms,
    })
}

impl MipsGotTable {
    pub fn gp(&self) -> u64 {
        self.gp
    }

    pub fn got_vaddr(&self) -> u64 {
        self.got_vaddr
    }

    pub fn slot_vaddr_from_gp_offset(&self, imm16: u16) -> u64 {
        let delta = (imm16 as i16) as i32 as i64 as u64;
        self.gp.wrapping_add(delta) & 0xffff_ffff
    }

    pub fn read_slot_value(&self, slot_vaddr: u64) -> Option<u32> {
        let delta = slot_vaddr.checked_sub(self.got_vaddr)?;
        if !delta.is_multiple_of(4) {
            return None;
        }
        let index = usize::try_from(delta / 4).ok()?;
        self.got_entries.get(index).copied()
    }

    pub fn slot_symbol(&self, slot_vaddr: u64) -> Option<&ElfSymbolEntry> {
        let delta = slot_vaddr.checked_sub(self.got_vaddr)?;
        if !delta.is_multiple_of(4) {
            return None;
        }
        let got_index = delta / 4;
        if got_index >= self.got_entries.len() as u64 {
            return None;
        }
        let local_gotno = u64::from(self.local_gotno?);
        let gotsym = u64::from(self.gotsym?);
        if got_index < local_gotno {
            return None;
        }
        let dyn_index = gotsym.checked_add(got_index - local_gotno)?;
        let entry = self.dynsyms.get(usize::try_from(dyn_index).ok()?)?;
        if entry.name.is_empty() {
            return None;
        }
        Some(entry)
    }

    pub fn symbol_got_slot(&self, name: &str) -> Option<u64> {
        let bare = name
            .strip_prefix("sym.imp.")
            .or_else(|| name.strip_prefix("sym."))
            .unwrap_or(name);
        let local_gotno = u64::from(self.local_gotno?);
        let gotsym = usize::try_from(self.gotsym?).ok()?;
        for (index, entry) in self.dynsyms.iter().enumerate().skip(gotsym) {
            if entry.name != name && entry.name != bare {
                continue;
            }
            let got_index = local_gotno.checked_add((index - gotsym) as u64)?;
            if got_index >= self.got_entries.len() as u64 {
                continue;
            }
            return self.got_vaddr.checked_add(got_index.checked_mul(4)?);
        }
        None
    }
}
