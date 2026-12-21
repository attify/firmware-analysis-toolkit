use fat_analyze::loader::resolve_loader_hints_with_gp;
use fat_analyze::mips_gp::{
    build_got_table, is_gp_alias, matched_pic_prologue, pic_prologue_gp, resolve_mips_gp,
    resolve_mips_gp_file, verify_gp_from_prologue, GpSource,
};
use fat_analyze::symbol_elf::{
    find_symbol_address, parse, read_dynsym_indexed, read_symbols, section_for_vaddr,
    vaddr_to_file_offset, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHN_ABS, SHN_UNDEF, SHT_DYNAMIC,
    SHT_DYNSYM, SHT_SYMTAB,
};

const EM_MIPS: u16 = 8;
const EM_ARM: u16 = 40;

struct StrTab {
    bytes: Vec<u8>,
}

impl StrTab {
    fn new() -> Self {
        Self { bytes: vec![0] }
    }

    fn add(&mut self, text: &str) -> u32 {
        let offset = self.bytes.len() as u32;
        self.bytes.extend_from_slice(text.as_bytes());
        self.bytes.push(0);
        offset
    }
}

struct TestSection {
    name: &'static str,
    section_type: u32,
    flags: u32,
    addr: u32,
    data: Vec<u8>,
    link: u32,
    info: u32,
    entry_size: u32,
}

fn put_u16(buf: &mut [u8], offset: usize, value: u16, little: bool) {
    let bytes = if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    buf[offset..offset + 2].copy_from_slice(&bytes);
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32, little: bool) {
    let bytes = if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    buf[offset..offset + 4].copy_from_slice(&bytes);
}

fn symbol_entry(
    name_offset: u32,
    value: u32,
    size: u32,
    bind: u8,
    sym_type: u8,
    shndx: u16,
    little: bool,
) -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    put_u32(&mut entry, 0, name_offset, little);
    put_u32(&mut entry, 4, value, little);
    put_u32(&mut entry, 8, size, little);
    entry[12] = (bind << 4) | (sym_type & 0x0f);
    put_u16(&mut entry, 14, shndx, little);
    entry
}

fn dynamic_entries(little: bool, entries: &[(u32, u32)]) -> Vec<u8> {
    let mut data = Vec::with_capacity(entries.len() * 8);
    for (tag, value) in entries {
        let mut entry = [0u8; 8];
        put_u32(&mut entry, 0, *tag, little);
        put_u32(&mut entry, 4, *value, little);
        data.extend_from_slice(&entry);
    }
    data
}

fn assemble_elf(little: bool, machine: u16, sections: Vec<TestSection>) -> Vec<u8> {
    let mut shstr = StrTab::new();
    let mut name_offsets = Vec::new();
    for section in &sections {
        name_offsets.push(shstr.add(section.name));
    }
    let shstr_name = shstr.add(".shstrtab");
    let mut all = sections;
    all.push(TestSection {
        name: ".shstrtab",
        section_type: 3,
        flags: 0,
        addr: 0,
        data: shstr.bytes,
        link: 0,
        info: 0,
        entry_size: 0,
    });
    name_offsets.push(shstr_name);

    let section_count = all.len() + 1;
    let shstr_index = all.len();
    let mut offsets = Vec::with_capacity(all.len());
    let mut cursor = 52u32;
    for section in &all {
        cursor = (cursor + 15) & !15;
        offsets.push(cursor);
        cursor = cursor.saturating_add(section.data.len() as u32);
    }
    let shoff = (cursor + 15) & !15;
    let total = shoff as usize + 40 * section_count;
    let mut bytes = vec![0u8; total];

    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = if little { 1 } else { 2 };
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 3, little);
    put_u16(&mut bytes, 18, machine, little);
    put_u32(&mut bytes, 20, 1, little);
    put_u32(&mut bytes, 24, 0, little);
    put_u32(&mut bytes, 28, 0, little);
    put_u32(&mut bytes, 32, shoff, little);
    put_u32(&mut bytes, 36, 0, little);
    put_u16(&mut bytes, 40, 52, little);
    put_u16(&mut bytes, 42, 0, little);
    put_u16(&mut bytes, 44, 0, little);
    put_u16(&mut bytes, 46, 40, little);
    put_u16(&mut bytes, 48, section_count as u16, little);
    put_u16(&mut bytes, 50, shstr_index as u16, little);

    for (index, section) in all.iter().enumerate() {
        let offset = offsets[index] as usize;
        bytes[offset..offset + section.data.len()].copy_from_slice(&section.data);
    }
    for (index, section) in all.iter().enumerate() {
        let sh = shoff as usize + (index + 1) * 40;
        put_u32(&mut bytes, sh, name_offsets[index], little);
        put_u32(&mut bytes, sh + 4, section.section_type, little);
        put_u32(&mut bytes, sh + 8, section.flags, little);
        put_u32(&mut bytes, sh + 12, section.addr, little);
        put_u32(&mut bytes, sh + 16, offsets[index], little);
        put_u32(&mut bytes, sh + 20, section.data.len() as u32, little);
        put_u32(&mut bytes, sh + 24, section.link, little);
        put_u32(&mut bytes, sh + 28, section.info, little);
        put_u32(&mut bytes, sh + 32, 4, little);
        put_u32(&mut bytes, sh + 36, section.entry_size, little);
    }
    bytes
}

struct ElfSpec {
    little: bool,
    machine: u16,
    gp_disp: u32,
    gp: u32,
    pltgot: u32,
    got_addr: u32,
    with_prologue: bool,
}

fn le_spec() -> ElfSpec {
    ElfSpec {
        little: true,
        machine: EM_MIPS,
        gp_disp: 0x1f380,
        gp: 0,
        pltgot: 0x17390,
        got_addr: 0x17390,
        with_prologue: true,
    }
}

fn build_mips_elf(spec: &ElfSpec) -> Vec<u8> {
    let little = spec.little;
    let mut text = vec![0u8; 12];
    if spec.with_prologue {
        put_u32(&mut text, 0, 0x3c1c_0002, little); // lui gp, 2
        put_u32(&mut text, 4, 0x279c_b220, little); // addiu gp, gp, -0x4de0
        put_u32(&mut text, 8, 0x0399_e021, little); // addu gp, gp, t9
    }

    let mut got = Vec::with_capacity(16);
    for value in [0x0000_0000u32, 0x0001_0000, 0x0041_8000, 0x0041_8100] {
        let mut word = [0u8; 4];
        put_u32(&mut word, 0, value, little);
        got.extend_from_slice(&word);
    }

    let dynamic = dynamic_entries(
        little,
        &[
            (3, spec.pltgot),
            (0x7000_000a, 2),
            (0x7000_0013, 1),
            (0x7000_0011, 3),
            (0, 0),
        ],
    );

    let mut dynstr = StrTab::new();
    let paracfg_name = dynstr.add("paracfg_get_ssid");
    let exec_name = dynstr.add("exec_shell_sync");
    let mut dynsym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 16]);
    dynsym.extend_from_slice(&symbol_entry(paracfg_name, 0, 0, 1, 2, SHN_UNDEF, little));
    dynsym.extend_from_slice(&symbol_entry(exec_name, 0, 0, 1, 2, SHN_UNDEF, little));

    let mut strtab = StrTab::new();
    let file_name = strtab.add("test.c");
    let gp_disp_name = strtab.add("_gp_disp");
    let gp_name = strtab.add("_gp");
    let set_ssid_name = strtab.add("set_ssid_and_connect_to_network");
    let sym_paracfg_name = strtab.add("paracfg_get_ssid");
    let mut symtab = Vec::new();
    symtab.extend_from_slice(&[0u8; 16]);
    symtab.extend_from_slice(&symbol_entry(file_name, 0, 0, 0, 4, SHN_ABS, little));
    // Real uClibc/GCC MIPS binaries emit `_gp_disp` as a named `STT_SECTION`
    // symbol (`st_info = 0x13`, `SHN_ABS`).
    symtab.extend_from_slice(&symbol_entry(
        gp_disp_name,
        spec.gp_disp,
        0,
        1,
        3,
        SHN_ABS,
        little,
    ));
    symtab.extend_from_slice(&symbol_entry(gp_name, spec.gp, 0, 1, 0, SHN_ABS, little));
    symtab.extend_from_slice(&symbol_entry(set_ssid_name, 0x4160, 0x40, 1, 2, 1, little));
    symtab.extend_from_slice(&symbol_entry(
        sym_paracfg_name,
        0x4200,
        0x10,
        1,
        2,
        1,
        little,
    ));

    let sections = vec![
        TestSection {
            name: ".text",
            section_type: 1,
            flags: (SHF_ALLOC | SHF_EXECINSTR) as u32,
            addr: 0x4160,
            data: text,
            link: 0,
            info: 0,
            entry_size: 0,
        },
        TestSection {
            name: ".got",
            section_type: 1,
            flags: (SHF_ALLOC | SHF_WRITE) as u32,
            addr: spec.got_addr,
            data: got,
            link: 0,
            info: 0,
            entry_size: 4,
        },
        TestSection {
            name: ".dynamic",
            section_type: SHT_DYNAMIC,
            flags: (SHF_ALLOC | SHF_WRITE) as u32,
            addr: 0x18000,
            data: dynamic,
            link: 5,
            info: 0,
            entry_size: 8,
        },
        TestSection {
            name: ".dynsym",
            section_type: SHT_DYNSYM,
            flags: SHF_ALLOC as u32,
            addr: 0x17400,
            data: dynsym,
            link: 5,
            info: 1,
            entry_size: 16,
        },
        TestSection {
            name: ".dynstr",
            section_type: 3,
            flags: SHF_ALLOC as u32,
            addr: 0x17500,
            data: dynstr.bytes,
            link: 0,
            info: 0,
            entry_size: 0,
        },
        TestSection {
            name: ".symtab",
            section_type: SHT_SYMTAB,
            flags: 0,
            addr: 0,
            data: symtab,
            link: 7,
            info: 4,
            entry_size: 16,
        },
        TestSection {
            name: ".strtab",
            section_type: 3,
            flags: 0,
            addr: 0,
            data: strtab.bytes,
            link: 0,
            info: 0,
            entry_size: 0,
        },
    ];
    assemble_elf(little, spec.machine, sections)
}

#[test]
fn little_endian_mips32_resolves_gp_got_and_symbols() {
    let bytes = build_mips_elf(&le_spec());
    let image = parse(bytes).expect("parse ELF");
    assert!(image.is_mips());
    assert!(!image.is_64);

    let info = resolve_mips_gp(&image).expect("mips gp");
    assert_eq!(info.gp, 0x1f380);
    assert_eq!(info.source, GpSource::SymbolGpDisp);
    assert_eq!(
        find_symbol_address(&image, "_gp_disp").map(|s| s.value),
        Some(0x1f380)
    );
    assert_eq!(info.source.as_str(), "symbol_gp_disp");
    assert_eq!(info.got_vaddr, Some(0x17390));
    assert_eq!(info.got_size, Some(16));
    assert_eq!(info.local_gotno, Some(2));
    assert_eq!(info.gotsym, Some(1));
    assert_eq!(info.symtabno, Some(3));
    assert_eq!(info.verified_by_prologue, Some(0x4160));

    assert_eq!(verify_gp_from_prologue(&image, 0x4160), Some(0x1f380));
    assert_eq!(verify_gp_from_prologue(&image, 0x4164), None);
    assert_eq!(verify_gp_from_prologue(&image, 0x9999), None);

    let text_offset = vaddr_to_file_offset(&image, 0x4160).expect("text offset");
    assert_eq!(vaddr_to_file_offset(&image, 0x4164), Some(text_offset + 4));
    assert_eq!(
        vaddr_to_file_offset(&image, 0x4160 + 12),
        None,
        "past .text filesz"
    );
    assert_eq!(
        section_for_vaddr(&image, 0x4160).map(|section| section.name.as_str()),
        Some(".text")
    );
    assert_eq!(
        section_for_vaddr(&image, 0x17390).map(|section| section.name.as_str()),
        Some(".got")
    );
    assert!(section_for_vaddr(&image, 0x100).is_none());

    let symbols = read_symbols(&image);
    assert!(symbols.iter().any(|symbol| symbol.name == "_gp_disp"
        && symbol.value == 0x1f380
        && symbol.sym_type == 3
        && symbol.shndx == SHN_ABS as u32));
    assert!(symbols
        .iter()
        .any(|symbol| symbol.name == "paracfg_get_ssid"
            && symbol.is_dynsym
            && symbol.shndx == SHN_UNDEF as u32));
    assert!(!symbols.iter().any(|symbol| symbol.name == "test.c"));

    let gp_disp = find_symbol_address(&image, "_gp_disp").expect("_gp_disp");
    assert_eq!(gp_disp.value, 0x1f380);
    assert_eq!(gp_disp.shndx, SHN_ABS as u32);
    let defined_paracfg = find_symbol_address(&image, "paracfg_get_ssid").expect("paracfg");
    assert_eq!(defined_paracfg.value, 0x4200);
    assert!(!defined_paracfg.is_dynsym);
    let decorated = find_symbol_address(&image, "sym.imp.paracfg_get_ssid").expect("decorated");
    assert_eq!(decorated.value, 0x4200);
    let set_ssid =
        find_symbol_address(&image, "set_ssid_and_connect_to_network").expect("set_ssid");
    assert_eq!(set_ssid.value, 0x4160);

    let dynsyms = read_dynsym_indexed(&image);
    assert_eq!(dynsyms.len(), 3);
    assert!(dynsyms[0].name.is_empty());
    assert_eq!(dynsyms[1].name, "paracfg_get_ssid");
    assert_eq!(dynsyms[2].name, "exec_shell_sync");

    let got = build_got_table(&image, &info).expect("got table");
    assert_eq!(got.gp(), 0x1f380);
    assert_eq!(got.got_vaddr(), 0x17390);
    assert_eq!(got.slot_vaddr_from_gp_offset(0x8010), 0x17390);
    let local_slot = got.slot_vaddr_from_gp_offset(0x8014);
    assert_eq!(local_slot, 0x17394);
    assert_eq!(got.slot_vaddr_from_gp_offset(0x8018), 0x17398);
    assert_eq!(got.read_slot_value(local_slot), Some(0x0001_0000));
    assert_eq!(got.read_slot_value(0x17390), Some(0));
    assert_eq!(got.read_slot_value(0x173a0), None);
    assert!(got.slot_symbol(local_slot).is_none());
    assert!(got.slot_symbol(0x17390).is_none());

    let paracfg_slot = got
        .symbol_got_slot("paracfg_get_ssid")
        .expect("paracfg slot");
    assert_eq!(paracfg_slot, 0x17398);
    assert_eq!(
        got.symbol_got_slot("sym.imp.paracfg_get_ssid"),
        Some(0x17398)
    );
    assert_eq!(got.symbol_got_slot("exec_shell_sync"), Some(0x1739c));
    assert_eq!(got.symbol_got_slot("missing_symbol"), None);
    let slot_symbol = got.slot_symbol(paracfg_slot).expect("slot symbol");
    assert_eq!(slot_symbol.name, "paracfg_get_ssid");
    assert!(slot_symbol.is_dynsym);
    assert_eq!(got.read_slot_value(paracfg_slot), Some(0x0041_8000));
    assert_eq!(got.read_slot_value(paracfg_slot + 1), None);
    assert!(got.slot_symbol(paracfg_slot + 1).is_none());

    let json = serde_json::to_string(&info).expect("serialize gp info");
    assert!(json.contains("\"source\":\"symbol_gp_disp\""));
    assert_eq!(
        serde_json::to_string(&GpSource::GotSection).expect("serialize source"),
        "\"got_section\""
    );
}

#[test]
fn big_endian_mips32_skips_zero_gp_disp_and_uses_pltgot() {
    let spec = ElfSpec {
        little: false,
        machine: EM_MIPS,
        gp_disp: 0,
        gp: 0,
        pltgot: 0x1000,
        got_addr: 0x4000,
        with_prologue: false,
    };
    let image = parse(build_mips_elf(&spec)).expect("parse ELF");
    assert!(image.is_mips());
    assert!(!image.little);
    let symbols = read_symbols(&image);
    assert!(symbols.iter().any(|symbol| {
        symbol.name == "_gp_disp" && symbol.value == 0 && symbol.shndx == SHN_ABS as u32
    }));

    let info = resolve_mips_gp(&image).expect("mips gp");
    assert_eq!(info.gp, 0x1000 + 0x7ff0);
    assert_eq!(info.source, GpSource::DynamicPltGot);
    assert_eq!(info.source.as_str(), "dynamic_plt_got");
    assert_eq!(
        serde_json::to_string(&info.source).expect("serialize source"),
        "\"dynamic_plt_got\""
    );
    assert_eq!(info.got_vaddr, Some(0x1000));
    // The section at 0x4000 does not describe the table at DT_PLTGOT.
    assert_eq!(info.got_size, None);
    assert_eq!(info.verified_by_prologue, None);
    assert_eq!(
        find_symbol_address(&image, "_gp_disp").map(|symbol| symbol.value),
        Some(0)
    );
}

#[test]
fn symbol_gp_used_when_gp_disp_is_zero() {
    let spec = ElfSpec {
        gp_disp: 0,
        gp: 0x22000,
        ..le_spec()
    };
    let image = parse(build_mips_elf(&spec)).expect("parse ELF");
    let info = resolve_mips_gp(&image).expect("mips gp");
    assert_eq!(info.gp, 0x22000);
    assert_eq!(info.source, GpSource::SymbolGp);
    assert_eq!(info.source.as_str(), "symbol_gp");
}

#[test]
fn prologue_derived_gp_when_metadata_absent() {
    let spec = ElfSpec {
        gp_disp: 0,
        gp: 0,
        pltgot: 0,
        got_addr: 0,
        with_prologue: true,
        ..le_spec()
    };
    let image = parse(build_mips_elf(&spec)).expect("parse ELF");
    let info = resolve_mips_gp(&image).expect("mips gp");
    assert_eq!(info.gp, 0x1f380);
    assert_eq!(info.source, GpSource::PrologueDerived);
    assert_eq!(info.source.as_str(), "prologue_derived");
    assert_eq!(info.verified_by_prologue, Some(0x4160));
    assert_eq!(info.got_vaddr, None);
    assert!(build_got_table(&image, &info).is_none());
}

#[test]
fn truncated_and_corrupt_elfs_never_panic() {
    let valid = build_mips_elf(&le_spec());
    for length in 0..=valid.len() {
        if let Ok(image) = parse(valid[..length].to_vec()) {
            let _ = resolve_mips_gp(&image);
            let _ = read_symbols(&image);
            let _ = read_dynsym_indexed(&image);
            let _ = find_symbol_address(&image, "_gp_disp");
            let _ = vaddr_to_file_offset(&image, 0x4160);
            let _ = section_for_vaddr(&image, 0x4160);
            let _ = verify_gp_from_prologue(&image, 0x4160);
        }
    }

    let positions = [
        4usize,
        5,
        16,
        18,
        28,
        32,
        42,
        44,
        46,
        48,
        50,
        60,
        100,
        valid.len() - 1,
    ];
    for position in positions {
        let mut mutated = valid.clone();
        mutated[position] ^= 0xff;
        if let Ok(image) = parse(mutated) {
            let _ = resolve_mips_gp(&image);
            let _ = read_symbols(&image);
            let _ = read_dynsym_indexed(&image);
            let _ = verify_gp_from_prologue(&image, 0x4160);
        }
    }
}

#[test]
fn resolve_mips_gp_file_handles_non_elf_missing_and_corrupt_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let not_elf = dir.path().join("text.bin");
    std::fs::write(&not_elf, b"not an elf").expect("write");
    assert!(resolve_mips_gp_file(&not_elf).expect("not elf").is_none());

    let missing = dir.path().join("missing.bin");
    assert!(resolve_mips_gp_file(&missing).is_err());

    let corrupt = dir.path().join("corrupt.elf");
    let mut bytes = build_mips_elf(&le_spec());
    bytes.truncate(120);
    std::fs::write(&corrupt, bytes).expect("write");
    assert!(resolve_mips_gp_file(&corrupt).is_err());

    let valid_path = dir.path().join("libwyze.so");
    std::fs::write(&valid_path, build_mips_elf(&le_spec())).expect("write");
    let info = resolve_mips_gp_file(&valid_path)
        .expect("valid read")
        .expect("mips32");
    assert_eq!(info.gp, 0x1f380);
}

#[test]
fn non_mips_elf_has_no_gp() {
    let spec = ElfSpec {
        machine: EM_ARM,
        ..le_spec()
    };
    let bytes = build_mips_elf(&spec);
    let image = parse(bytes.clone()).expect("parse ELF");
    assert!(!image.is_mips());
    assert!(image.is_arm());
    assert!(resolve_mips_gp(&image).is_none());

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("arm.elf");
    std::fs::write(&path, bytes).expect("write");
    assert!(resolve_mips_gp_file(&path).expect("arm").is_none());
    let hints = resolve_loader_hints_with_gp(&path, None, None, None, true, None).expect("hints");
    assert!(!hints.is_raw_blob);
    assert_eq!(hints.gp, None);
    assert_eq!(hints.gp_source, None);
}

#[test]
fn loader_hints_resolve_gp_with_auto_and_explicit_override() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("lib.so");
    std::fs::write(&path, build_mips_elf(&le_spec())).expect("write");

    let auto = resolve_loader_hints_with_gp(&path, None, None, None, true, None).expect("auto");
    assert!(!auto.is_raw_blob);
    assert_eq!(auto.gp, Some(0x1f380));
    assert_eq!(auto.gp_source.as_deref(), Some("symbol_gp_disp"));

    let off = resolve_loader_hints_with_gp(&path, None, None, None, false, None).expect("off");
    assert_eq!(off.gp, None);
    assert_eq!(off.gp_source, None);

    let explicit = resolve_loader_hints_with_gp(&path, None, None, None, true, Some(0x1234))
        .expect("explicit");
    assert_eq!(explicit.gp, Some(0x1234));
    assert_eq!(explicit.gp_source.as_deref(), Some("explicit"));

    let blob = dir.path().join("raw.bin");
    std::fs::write(&blob, vec![0x41u8; 64]).expect("write");
    let blob_hints =
        resolve_loader_hints_with_gp(&blob, Some("mips"), None, None, true, None).expect("blob");
    assert!(blob_hints.is_raw_blob);
    assert_eq!(blob_hints.gp, None);

    let blob_explicit =
        resolve_loader_hints_with_gp(&blob, Some("mips"), None, None, true, Some(0x55))
            .expect("blob explicit");
    assert!(blob_explicit.is_raw_blob);
    assert_eq!(blob_explicit.gp, Some(0x55));
    assert_eq!(blob_explicit.gp_source.as_deref(), Some("explicit"));
}

fn pic_bytes(words: &[u32], little: bool) -> Vec<u8> {
    let mut bytes = vec![0; words.len() * 4];
    for (i, word) in words.iter().enumerate() {
        put_u32(&mut bytes, i * 4, *word, little);
    }
    bytes
}

#[test]
fn scheduled_pic_setup_requires_live_inputs_and_the_expected_base() {
    for little in [false, true] {
        let mut words = [
            0x3c02_0002, // lui v0, 2
            0x2442_b220, // addiu v0, v0, -0x4de0
            0x27bd_ffe0, // addiu sp, sp, -32
            0xafbf_001c, // sw ra, 28(sp)
            0x0059_0821, // addu at, v0, t9
        ];
        for add in [0x0059_0821, 0x0322_0821] {
            words[4] = add;
            let bytes = pic_bytes(&words, little);
            assert_eq!(pic_prologue_gp(&bytes, little, 0x4160), Some(0x1f380));
            assert_eq!(matched_pic_prologue(&bytes, little, 0x4160, None), None);
            assert_eq!(
                matched_pic_prologue(&bytes, little, 0x4160, Some(0x1f384)),
                None
            );
            assert_eq!(
                matched_pic_prologue(&bytes, little, 0x4160, Some(0x1f380)),
                Some(0x1f380)
            );
            assert!(is_gp_alias(&bytes, little, 0x4160, 0x1f380, 1));
            assert!(!is_gp_alias(&bytes, little, 0x4160, 0x1f384, 1));
            assert!(!is_gp_alias(&bytes, little, 0x4160, 0x1f380, 2));
            for n in 0..bytes.len() {
                assert_eq!(pic_prologue_gp(&bytes[..n], little, 0x4160), None);
            }
        }
        for barrier in [
            0x2402_0001,
            0x2419_0001,
            0x1000_0001,
            0x0320_f809,
            0xffff_ffff,
        ] {
            words[3] = barrier;
            assert_eq!(
                pic_prologue_gp(&pic_bytes(&words, little), little, 0x4160),
                None
            );
        }
    }
}

fn uses_alias(tail: &[u32], reg: u32) -> bool {
    let mut words = vec![
        0x3c02_0002,
        0x2442_b220,
        0x27bd_ffe0, // addiu sp, sp, -32
        0x03a0_f025, // move fp, sp
        0x0059_0821, // addu at, v0, t9
    ];
    words.extend_from_slice(tail);
    is_gp_alias(&pic_bytes(&words, true), true, 0x4160, 0x1f380, reg)
}

#[test]
fn pic_aliases_expire_on_writes_branches_and_budget() {
    assert!(uses_alias(&[0x0020_8025, 0x2401_0000], 16)); // move s0, at
    assert!(uses_alias(&[0x2424_0000], 4)); // addiu a0, at, 0
    assert!(!uses_alias(&[0x2424_0004], 4));
    for barrier in [
        0x2401_0000,
        0x8c21_803c,
        0x1000_0002,
        0x03e0_0008,
        0xffff_ffff,
    ] {
        assert!(!uses_alias(&[barrier], 1));
    }
    assert!(uses_alias(&[0; 31], 1));
    assert!(!uses_alias(&[0; 32], 1));
}

#[test]
fn pic_call_preserves_saved_registers_only_after_its_delay_slot() {
    let call = 0x0320_f809;
    let save = 0x0020_8025;
    assert!(uses_alias(&[call], 1));
    assert!(!uses_alias(&[call, 0], 1));
    assert!(uses_alias(&[call, save], 16));
    assert!(uses_alias(&[save, call, 0], 16));
    assert!(!uses_alias(&[save, call, 0x2410_0000], 16));
}

#[test]
fn pic_spill_needs_an_intact_local_word_in_the_same_frame() {
    let save = 0xafc1_0010; // sw at, 16(fp)
    let restore = 0x8fc1_0010; // lw at, 16(fp)
    let call = 0x0320_f809;
    assert!(uses_alias(&[save, 0xafc0_0014, call, 0, restore], 1));
    for barrier in [
        0xafa0_0010, // sw zero, 16(sp) aliases 16(fp)
        0xa3c0_0011, // sb zero, 17(fp)
        0xac80_0000, // store to unknown address
        0x27bd_ffe0, // new stack frame
        0x241e_0000, // clobber fp
    ] {
        assert!(!uses_alias(&[save, call, 0, barrier, restore], 1));
    }
    for offset in [8, 17, 32] {
        assert!(!uses_alias(
            &[0xafc1_0000 | offset, call, 0, 0x8fc1_0000 | offset],
            1
        ));
    }
}
