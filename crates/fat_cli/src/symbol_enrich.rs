//! ELF enrichment for `fat inspect symbols`.
//!
//! Section, region and preview fields are resolved from each symbol's
//! `st_shndx` against sections parsed by `symbol_elf`. Demangling preserves
//! the raw name for selection and drains `c++filt` concurrently.

use crate::symbol_elf::{self, ElfImage, SHT_NOBITS};
use crate::symbol_model;
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

const NOBITS_PREVIEW: &str = "no file bytes (NOBITS)";
const DEMANGLE_ERROR: &str = "c++filt unavailable; install binutils to use --demangle";

/// Add section, region, range, human size and byte preview fields to `rows`.
///
/// Section membership comes from `row.section_index` (resolved `st_shndx`),
/// never from matching virtual addresses. Preview offsets are relative to the
/// section's `sh_addr`; ARM Thumb function bits are ignored for file offsets.
pub fn enrich(
    image: &ElfImage,
    rows: &mut [symbol_model::SymbolRow],
    preview_bytes: usize,
) -> Result<(), String> {
    for row in rows.iter_mut() {
        row.range = symbol_model::address_range(row.address, row.size);
        row.size_human = symbol_model::human_size(row.size);

        if preview_bytes == 0 {
            row.preview = None;
        }

        let section = row.section_index.and_then(|index| image.section(index));
        let Some(section) = section else {
            row.section.clear();
            row.region = match row.kind.as_str() {
                "U" => "undefined",
                "A" => "absolute",
                "C" => "common",
                _ => "unknown",
            }
            .into();
            row.preview = None;
            continue;
        };

        row.section = section.name.clone();
        row.region = symbol_elf::region_for(section.flags).into();

        if preview_bytes > 0 {
            if section.section_type == SHT_NOBITS {
                row.preview = Some(NOBITS_PREVIEW.into());
            } else {
                let mut address = row.address;
                if image.is_arm() && row.symbol_type == "func" && address & 1 != 0 {
                    address &= !1;
                }
                row.preview = file_backed_prefix(&image.bytes, section, address, preview_bytes)
                    .map(|bytes| hex_lower(&bytes));
            }
        }
    }
    Ok(())
}

/// Demangle eligible names through one external `c++filt` process.
///
/// Only mangled rows are fed to the child. Stdin is written on a scoped thread
/// while the parent drains stdout, so large symbol tables cannot deadlock on a
/// full pipe. Raw names are kept in `raw_name` for exact-name selection.
pub fn demangle(rows: &mut [symbol_model::SymbolRow]) -> Result<usize, String> {
    let eligible: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(index, row)| is_mangled(&row.name).then_some(index))
        .collect();
    if eligible.is_empty() {
        return Ok(0);
    }

    let mut input = String::new();
    for &index in &eligible {
        input.push_str(&rows[index].name);
        input.push('\n');
    }

    let mut child = Command::new("c++filt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| demangle_error())?;
    let mut stdin = child.stdin.take().ok_or_else(demangle_error)?;
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().map_err(|_| demangle_error())?;
    writer
        .join()
        .map_err(|_| demangle_error())?
        .map_err(|_| demangle_error())?;
    if !output.status.success() {
        return Err(demangle_error());
    }

    let demangled: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    if demangled.len() != eligible.len() {
        return Err(demangle_error());
    }

    for (&index, name) in eligible.iter().zip(demangled) {
        let row = &mut rows[index];
        row.raw_name = row.name.clone();
        row.name = name;
    }
    Ok(eligible.len())
}

fn demangle_error() -> String {
    DEMANGLE_ERROR.into()
}

fn is_mangled(name: &str) -> bool {
    name.starts_with("_Z") || name.starts_with("__Z")
}

fn file_backed_prefix(
    bytes: &[u8],
    section: &symbol_elf::Section,
    address: u64,
    wanted: usize,
) -> Option<Vec<u8>> {
    let delta = address.checked_sub(section.addr)?;
    if delta >= section.size {
        return None;
    }
    let start_u64 = section.offset.checked_add(delta)?;
    let start = usize::try_from(start_u64).ok()?;
    if start >= bytes.len() {
        return Some(Vec::new());
    }
    let in_section = usize::try_from(section.size - delta).unwrap_or(usize::MAX);
    let in_file = bytes.len() - start;
    let len = wanted.min(in_section).min(in_file);
    Some(bytes[start..start + len].to_vec())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(
        address: u64,
        size: u64,
        name: &str,
        section_index: Option<u32>,
    ) -> symbol_model::SymbolRow {
        symbol_model::SymbolRow {
            address,
            size,
            size_hex: format!("0x{size:x}"),
            kind: "D".into(),
            name: name.into(),
            section: String::new(),
            region: String::new(),
            range: String::new(),
            size_human: String::new(),
            share_percent: 0.0,
            symbol_type: "object".into(),
            preview: None,
            section_index,
            raw_name: String::new(),
        }
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16, little: bool) {
        let encoded = if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        bytes[offset..offset + 2].copy_from_slice(&encoded);
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32, little: bool) {
        let encoded = if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        bytes[offset..offset + 4].copy_from_slice(&encoded);
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64, little: bool) {
        let encoded = if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        bytes[offset..offset + 8].copy_from_slice(&encoded);
    }

    fn name_table(names: &[&str]) -> (Vec<u8>, Vec<u32>) {
        let mut data = vec![0u8];
        let mut offsets = Vec::new();
        for name in names {
            offsets.push(data.len() as u32);
            data.extend_from_slice(name.as_bytes());
            data.push(0);
        }
        (data, offsets)
    }

    // ELF32, little endian: null, .shstrtab, .bss (NOBITS writable),
    // .rodata (PROGBITS allocated read-only with four bytes of file data).
    fn sample_elf32() -> Vec<u8> {
        let (shstr, name_offsets) = name_table(&[".shstrtab", ".bss", ".rodata"]);
        let header_len = 52usize;
        let shstr_offset = header_len;
        let rodata_offset = shstr_offset + shstr.len();
        let sh_offset = rodata_offset + 4;
        let mut bytes = vec![0u8; sh_offset + 4 * 40];

        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        put_u32(&mut bytes, 32, sh_offset as u32, true);
        put_u16(&mut bytes, 46, 40, true);
        put_u16(&mut bytes, 48, 4, true);
        put_u16(&mut bytes, 50, 1, true);

        bytes[shstr_offset..rodata_offset].copy_from_slice(&shstr);
        bytes[rodata_offset..sh_offset].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        // (name offset, type, flags, addr, offset, size)
        let entries: [(u32, u32, u32, u32, u32, u32); 4] = [
            (0, 0, 0, 0, 0, 0),
            (
                name_offsets[0],
                3,
                0,
                0,
                shstr_offset as u32,
                shstr.len() as u32,
            ),
            (
                name_offsets[1],
                symbol_elf::SHT_NOBITS,
                symbol_elf::SHF_WRITE as u32 | symbol_elf::SHF_ALLOC as u32,
                0x2000,
                rodata_offset as u32,
                0x40,
            ),
            (
                name_offsets[2],
                1,
                symbol_elf::SHF_ALLOC as u32,
                0x1000,
                rodata_offset as u32,
                4,
            ),
        ];
        for (index, &(name, kind, flags, addr, offset, size)) in entries.iter().enumerate() {
            let base = sh_offset + index * 40;
            put_u32(&mut bytes, base, name, true);
            put_u32(&mut bytes, base + 4, kind, true);
            put_u32(&mut bytes, base + 8, flags, true);
            put_u32(&mut bytes, base + 12, addr, true);
            put_u32(&mut bytes, base + 16, offset, true);
            put_u32(&mut bytes, base + 20, size, true);
        }
        bytes
    }

    // ELF32, little endian, with one 0x40-byte .text section at address 0.
    fn sample_relocatable() -> Vec<u8> {
        let (shstr, name_offsets) = name_table(&[".shstrtab", ".text"]);
        let header_len = 52usize;
        let shstr_offset = header_len;
        let text_offset = shstr_offset + shstr.len();
        let sh_offset = text_offset + 0x40;
        let mut bytes = vec![0u8; sh_offset + 3 * 40];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        put_u32(&mut bytes, 32, sh_offset as u32, true);
        put_u16(&mut bytes, 46, 40, true);
        put_u16(&mut bytes, 48, 3, true);
        put_u16(&mut bytes, 50, 1, true);
        bytes[shstr_offset..text_offset].copy_from_slice(&shstr);
        for (index, byte) in (0..0x40_u8).enumerate() {
            bytes[text_offset + index] = byte;
        }
        let entries: [(u32, u32, u32, u32, u32, u32); 3] = [
            (0, 0, 0, 0, 0, 0),
            (
                name_offsets[0],
                3,
                0,
                0,
                shstr_offset as u32,
                shstr.len() as u32,
            ),
            (
                name_offsets[1],
                1,
                symbol_elf::SHF_ALLOC as u32 | symbol_elf::SHF_EXECINSTR as u32,
                0,
                text_offset as u32,
                0x40,
            ),
        ];
        for (index, &(name, kind, flags, addr, offset, size)) in entries.iter().enumerate() {
            let base = sh_offset + index * 40;
            put_u32(&mut bytes, base, name, true);
            put_u32(&mut bytes, base + 4, kind, true);
            put_u32(&mut bytes, base + 8, flags, true);
            put_u32(&mut bytes, base + 12, addr, true);
            put_u32(&mut bytes, base + 16, offset, true);
            put_u32(&mut bytes, base + 20, size, true);
        }
        bytes
    }

    // ELF64, big endian: null, .shstrtab, .text (allocated executable).
    fn sample_elf64_be() -> Vec<u8> {
        let (shstr, name_offsets) = name_table(&[".shstrtab", ".text"]);
        let header_len = 64usize;
        let shstr_offset = header_len;
        let code_offset = shstr_offset + shstr.len();
        let sh_offset = code_offset + 4;
        let mut bytes = vec![0u8; sh_offset + 3 * 64];

        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 2;
        put_u64(&mut bytes, 40, sh_offset as u64, false);
        put_u16(&mut bytes, 58, 64, false);
        put_u16(&mut bytes, 60, 3, false);
        put_u16(&mut bytes, 62, 1, false);

        bytes[shstr_offset..code_offset].copy_from_slice(&shstr);
        bytes[code_offset..sh_offset].copy_from_slice(&[0x00, 0x11, 0x22, 0x33]);

        let entries: [(u32, u32, u64, u64, u64, u64); 3] = [
            (0, 0, 0, 0, 0, 0),
            (
                name_offsets[0],
                3,
                0,
                0,
                shstr_offset as u64,
                shstr.len() as u64,
            ),
            (
                name_offsets[1],
                1,
                symbol_elf::SHF_ALLOC | symbol_elf::SHF_EXECINSTR,
                0x40_0000,
                code_offset as u64,
                4,
            ),
        ];
        for (index, &(name, kind, flags, addr, offset, size)) in entries.iter().enumerate() {
            let base = sh_offset + index * 64;
            put_u32(&mut bytes, base, name, false);
            put_u32(&mut bytes, base + 4, kind, false);
            put_u64(&mut bytes, base + 8, flags, false);
            put_u64(&mut bytes, base + 16, addr, false);
            put_u64(&mut bytes, base + 24, offset, false);
            put_u64(&mut bytes, base + 32, size, false);
        }
        bytes
    }

    #[test]
    fn elf32_regions_and_previews() {
        let image = symbol_elf::parse(sample_elf32()).unwrap();
        let mut rows = vec![
            row(0x2000, 8, "counter", Some(2)),
            row(0x1000, 4, "magic", Some(3)),
            row(0x9000, 1, "outside", None),
        ];
        enrich(&image, &mut rows, 4).unwrap();

        assert_eq!(rows[0].section, ".bss");
        assert_eq!(rows[0].region, "writable");
        assert_eq!(rows[0].preview.as_deref(), Some(NOBITS_PREVIEW));

        assert_eq!(rows[1].section, ".rodata");
        assert_eq!(rows[1].region, "read-only");
        assert_eq!(rows[1].preview.as_deref(), Some("deadbeef"));

        assert_eq!(rows[2].section, "");
        assert_eq!(rows[2].region, "unknown");
        assert_eq!(rows[2].preview, None);

        assert_eq!(rows[1].range, "[0x1000, 0x1004)");
        assert_eq!(rows[1].size_human, "4 B");
    }

    #[test]
    fn section_end_symbol_keeps_section_and_drops_preview() {
        let image = symbol_elf::parse(sample_elf32()).unwrap();
        let mut rows = vec![row(0x1004, 4, "_end", Some(3))];
        enrich(&image, &mut rows, 4).unwrap();
        assert_eq!(rows[0].section, ".rodata");
        assert_eq!(rows[0].region, "read-only");
        assert_eq!(rows[0].preview, None);
    }

    #[test]
    fn relocatable_symbol_uses_section_offset() {
        let image = symbol_elf::parse(sample_relocatable()).unwrap();
        let mut rows = vec![row(0x20, 4, "offset_sym", Some(2))];
        enrich(&image, &mut rows, 4).unwrap();
        assert_eq!(rows[0].section, ".text");
        assert_eq!(rows[0].region, "executable");
        assert_eq!(rows[0].preview.as_deref(), Some("20212223"));
    }

    #[test]
    fn arm_thumb_bit_does_not_shift_preview() {
        let mut bytes = sample_elf32();
        put_u16(&mut bytes, 18, symbol_elf::EM_ARM, true);
        let image = symbol_elf::parse(bytes).unwrap();
        let mut rows = vec![row(0x1001, 4, "thumb_func", Some(3))];
        rows[0].symbol_type = "func".into();
        enrich(&image, &mut rows, 4).unwrap();
        assert_eq!(rows[0].address, 0x1001);
        assert_eq!(rows[0].preview.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn elf64_big_endian_parses_without_panic() {
        let image = symbol_elf::parse(sample_elf64_be()).unwrap();
        let mut rows = vec![
            row(0x40_0000, 4, "start", Some(2)),
            row(0x8000, 1, "nowhere", None),
        ];
        enrich(&image, &mut rows, 2).unwrap();

        assert_eq!(rows[0].section, ".text");
        assert_eq!(rows[0].region, "executable");
        assert_eq!(rows[0].preview.as_deref(), Some("0011"));
        assert_eq!(rows[1].region, "unknown");
    }

    #[test]
    fn zero_preview_disables_preview() {
        let image = symbol_elf::parse(sample_elf32()).unwrap();
        let mut rows = vec![row(0x1000, 4, "magic", Some(3))];
        rows[0].preview = Some("stale".into());
        enrich(&image, &mut rows, 0).unwrap();
        assert_eq!(rows[0].preview, None);
        assert_eq!(rows[0].region, "read-only");
    }

    #[test]
    fn preview_is_bounded_by_section_and_file() {
        let image = symbol_elf::parse(sample_elf32()).unwrap();
        let mut rows = vec![row(0x1000, 4, "magic", Some(3))];
        enrich(&image, &mut rows, 64).unwrap();
        assert_eq!(rows[0].preview.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn demangle_is_noop_for_plain_names() {
        let mut rows = vec![
            row(1, 0, "plain", None),
            row(2, 0, "also_plain", None),
            row(3, 0, "_notmangled", None),
        ];
        assert_eq!(demangle(&mut rows).unwrap(), 0);
        assert_eq!(rows[0].name, "plain");
        assert_eq!(rows[1].name, "also_plain");
        assert_eq!(rows[2].name, "_notmangled");

        let mut empty: Vec<symbol_model::SymbolRow> = Vec::new();
        assert_eq!(demangle(&mut empty).unwrap(), 0);
    }
}
