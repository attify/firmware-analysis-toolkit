//! Synthetic ELF fixtures and a NUL-framed r2 stub exercise the CLI without
//! depending on a host radare2 or any vendor binaries.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::tempdir;

const TEXT_VADDR: u32 = 0x4160;
const RODATA_VADDR: u32 = 0x6900;
const DATA_LOAD_VADDR: u32 = 0x171c0;
const GP_VALUE: u32 = 0x1f380;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;

fn run_fat(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fat"))
        .args(args)
        .current_dir(dir)
        .env("FAT_COLOR", "never")
        .output()
        .expect("run fat")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_unified_elf(dir: &Path) -> PathBuf {
    let path = dir.join("libunified.so");
    std::fs::write(&path, unified_mips_elf()).unwrap();
    path
}

fn find_step<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == id)
        .unwrap_or_else(|| panic!("missing step {id}: {report}"))
}

fn find_code_hit(target: &Value, instruction_vaddr: u64) -> Option<&Value> {
    target["code_hits"]
        .as_array()?
        .iter()
        .find(|hit| hit["instruction_vaddr"] == json!(instruction_vaddr))
}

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

fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn symbol_entry(name_offset: u32, value: u32, size: u32, info: u8, shndx: u16) -> [u8; 16] {
    let mut entry = [0u8; 16];
    put_u32(&mut entry, 0, name_offset);
    put_u32(&mut entry, 4, value);
    put_u32(&mut entry, 8, size);
    entry[12] = info;
    put_u16(&mut entry, 14, shndx);
    entry
}

struct Section {
    name_offset: u32,
    section_type: u32,
    flags: u32,
    addr: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    align: u32,
    entry_size: u32,
}

/// Synthetic MIPS32 LE PIC ELF:
/// - `.text` at 0x4160 with the canonical `gp` prologue and a `jalr` delay-slot
///   `lw a2, -0x7fd8(gp)` ... `addiu a2, a2, 0x6964` sequence at 0x4470..0x4484.
/// - `.rodata` at 0x6900 with `"/bin/sh"`; `"iwlist wlan0 scan"` at 0x6964.
/// - `.got` at 0x17390: local base slot 0x173a8 = 0, pointer slot
///   0x173b0 = 0x171c0, imported slot 0x173bc -> dynsym `paracfg_get_ssid`.
fn unified_mips_elf() -> Vec<u8> {
    let mut text = vec![0u8; 0x400];
    put_u32(&mut text, 0, 0x3c1c_0002); // lui gp, 2
    put_u32(&mut text, 4, 0x279c_b220); // addiu gp, gp, -0x4de0
    put_u32(&mut text, 8, 0x0399_e021); // addu gp, gp, t9
    let call_offset = (0x4470 - TEXT_VADDR) as usize;
    put_u32(&mut text, call_offset, 0x8f86_8028); // lw a2, -0x7fd8(gp)
    put_u32(&mut text, call_offset + 4, 0x8f99_803c); // lw t9, -0x7fc4(gp)
    put_u32(&mut text, call_offset + 8, 0x2405_03fb); // addiu a1, zero, 0x3fb
    put_u32(&mut text, call_offset + 12, 0x0320_f809); // jalr t9
    put_u32(&mut text, call_offset + 16, 0x24c6_6964); // addiu a2, a2, 0x6964

    let mut rodata = vec![0u8; 0x100];
    rodata[..8].copy_from_slice(b"/bin/sh\0");
    let iwlist_offset = (0x6964 - RODATA_VADDR) as usize;
    rodata[iwlist_offset..iwlist_offset + 18].copy_from_slice(b"iwlist wlan0 scan\0");

    let data = vec![0u8; 0x10];

    let mut got = vec![0u8; 0x30];
    put_u32(&mut got, 8 * 4, 0x0001_71c0); // 0x173b0 -> .data

    let mut dynamic = Vec::with_capacity(5 * 8);
    for (tag, value) in [
        (3u32, 0x17390u32), // DT_PLTGOT
        (0x7000_000a, 11),  // DT_MIPS_LOCAL_GOTNO
        (0x7000_0013, 1),   // DT_MIPS_GOTSYM
        (0x7000_0011, 3),   // DT_MIPS_SYMTABNO
        (0, 0),             // DT_NULL
    ] {
        dynamic.extend_from_slice(&tag.to_le_bytes());
        dynamic.extend_from_slice(&value.to_le_bytes());
    }

    let mut dynstr = StrTab::new();
    let paracfg_name = dynstr.add("paracfg_get_ssid");
    let gp_disp_name = dynstr.add("_gp_disp");
    let mut dynsym = Vec::with_capacity(3 * 16);
    dynsym.extend_from_slice(&[0u8; 16]);
    // GLOBAL FUNC, SHN_UNDEF: GOT index 11 maps to dynsym[1].
    dynsym.extend_from_slice(&symbol_entry(paracfg_name, 0, 0, 0x12, SHN_UNDEF));
    // GLOBAL SECTION (STT_SECTION), SHN_ABS: `_gp_disp = 0x1f380`.
    dynsym.extend_from_slice(&symbol_entry(gp_disp_name, GP_VALUE, 0, 0x13, SHN_ABS));

    let mut strtab = StrTab::new();
    let set_ssid_name = strtab.add("set_ssid_and_connect_to_network");
    let mut symtab = Vec::with_capacity(2 * 16);
    symtab.extend_from_slice(&[0u8; 16]);
    symtab.extend_from_slice(&symbol_entry(set_ssid_name, TEXT_VADDR, 0x40, 0x12, 1));

    let mut shstr = StrTab::new();
    let text_name = shstr.add(".text");
    let rodata_name = shstr.add(".rodata");
    let data_name = shstr.add(".data");
    let got_name = shstr.add(".got");
    let dynamic_name = shstr.add(".dynamic");
    let dynsym_name = shstr.add(".dynsym");
    let dynstr_name = shstr.add(".dynstr");
    let symtab_name = shstr.add(".symtab");
    let strtab_name = shstr.add(".strtab");
    let shstrtab_name = shstr.add(".shstrtab");

    let sections = vec![
        Section {
            name_offset: 0,
            section_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            align: 0,
            entry_size: 0,
        },
        Section {
            name_offset: text_name,
            section_type: 1,
            flags: 0x6, // SHF_ALLOC | SHF_EXECINSTR
            addr: TEXT_VADDR,
            offset: 0x1000,
            size: text.len() as u32,
            link: 0,
            info: 0,
            align: 4,
            entry_size: 0,
        },
        Section {
            name_offset: rodata_name,
            section_type: 1,
            flags: 0x2,
            addr: RODATA_VADDR,
            offset: 0x2000,
            size: rodata.len() as u32,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        },
        Section {
            name_offset: data_name,
            section_type: 1,
            flags: 0x3,
            addr: DATA_LOAD_VADDR,
            offset: 0x3000,
            size: data.len() as u32,
            link: 0,
            info: 0,
            align: 4,
            entry_size: 0,
        },
        Section {
            name_offset: got_name,
            section_type: 1,
            flags: 0x3,
            addr: 0x17390,
            offset: 0x31d0,
            size: got.len() as u32,
            link: 0,
            info: 0,
            align: 4,
            entry_size: 4,
        },
        Section {
            name_offset: dynamic_name,
            section_type: 6, // SHT_DYNAMIC
            flags: 0x3,
            addr: 0x17500,
            offset: 0x3340,
            size: dynamic.len() as u32,
            link: 7,
            info: 0,
            align: 4,
            entry_size: 8,
        },
        Section {
            name_offset: dynsym_name,
            section_type: 11, // SHT_DYNSYM
            flags: 0x2,
            addr: 0x17600,
            offset: 0x3440,
            size: dynsym.len() as u32,
            link: 7,
            info: 1,
            align: 4,
            entry_size: 16,
        },
        Section {
            name_offset: dynstr_name,
            section_type: 3,
            flags: 0x2,
            addr: 0x17700,
            offset: 0x3540,
            size: 0x40,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        },
        Section {
            name_offset: symtab_name,
            section_type: 2, // SHT_SYMTAB
            flags: 0,
            addr: 0,
            offset: 0x4000,
            size: symtab.len() as u32,
            link: 9,
            info: 1,
            align: 4,
            entry_size: 16,
        },
        Section {
            name_offset: strtab_name,
            section_type: 3,
            flags: 0,
            addr: 0,
            offset: 0x4100,
            size: 0x40,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        },
        Section {
            name_offset: shstrtab_name,
            section_type: 3,
            flags: 0,
            addr: 0,
            offset: 0x4200,
            size: 0x100,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        },
    ];

    let shoff: u32 = 0x5000;
    let file_size = shoff as usize + sections.len() * 40;
    let mut bytes = vec![0u8; file_size];

    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1; // ELFCLASS32
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    put_u16(&mut bytes, 16, 3); // ET_DYN
    put_u16(&mut bytes, 18, 8); // EM_MIPS
    put_u32(&mut bytes, 20, 1);
    put_u32(&mut bytes, 24, TEXT_VADDR); // entry
    put_u32(&mut bytes, 28, 52); // e_phoff
    put_u32(&mut bytes, 32, shoff); // e_shoff
    put_u16(&mut bytes, 40, 52); // e_ehsize
    put_u16(&mut bytes, 42, 32); // e_phentsize
    put_u16(&mut bytes, 44, 3); // e_phnum
    put_u16(&mut bytes, 46, 40); // e_shentsize
    put_u16(&mut bytes, 48, sections.len() as u16);
    put_u16(&mut bytes, 50, 10); // e_shstrndx

    // PT_LOAD: RX `.text`, R `.rodata`, RW `.data`/`.got`/`.dynamic`/`.dynsym`/`.dynstr`.
    for (index, (offset, vaddr, filesz, flags)) in [
        (0x1000u32, TEXT_VADDR, text.len() as u32, 5u32),
        (0x2000, RODATA_VADDR, rodata.len() as u32, 4),
        (0x3000, DATA_LOAD_VADDR, 0x600, 6),
    ]
    .iter()
    .enumerate()
    {
        let base = 52 + index * 32;
        put_u32(&mut bytes, base, 1); // PT_LOAD
        put_u32(&mut bytes, base + 4, *offset);
        put_u32(&mut bytes, base + 8, *vaddr);
        put_u32(&mut bytes, base + 12, *vaddr);
        put_u32(&mut bytes, base + 16, *filesz);
        put_u32(&mut bytes, base + 20, *filesz);
        put_u32(&mut bytes, base + 24, *flags);
        put_u32(&mut bytes, base + 28, 4);
    }

    let payloads: [&[u8]; 11] = [
        &[],
        &text,
        &rodata,
        &data,
        &got,
        &dynamic,
        &dynsym,
        &dynstr.bytes,
        &symtab,
        &strtab.bytes,
        &shstr.bytes,
    ];
    for (section, payload) in sections.iter().zip(payloads) {
        if !payload.is_empty() {
            let start = section.offset as usize;
            bytes[start..start + payload.len()].copy_from_slice(payload);
        }
    }

    for (index, section) in sections.iter().enumerate() {
        let base = shoff as usize + index * 40;
        put_u32(&mut bytes, base, section.name_offset);
        put_u32(&mut bytes, base + 4, section.section_type);
        put_u32(&mut bytes, base + 8, section.flags);
        put_u32(&mut bytes, base + 12, section.addr);
        put_u32(&mut bytes, base + 16, section.offset);
        put_u32(&mut bytes, base + 20, section.size);
        put_u32(&mut bytes, base + 24, section.link);
        put_u32(&mut bytes, base + 28, section.info);
        put_u32(&mut bytes, base + 32, section.align);
        put_u32(&mut bytes, base + 36, section.entry_size);
    }

    bytes
}

#[test]
fn help_lists_resolve_and_walk_in_filesystem_and_code() {
    let dir = tempdir().unwrap();

    let root = run_fat(dir.path(), &["--help"]);
    assert!(root.status.success(), "{root:?}");
    let root_text = stdout_text(&root);
    assert!(!root_text.contains('\u{1b}'), "ANSI escape in root help");
    assert!(root_text.contains("Filesystem & code"), "{root_text}");
    assert!(root_text.contains("resolve"), "{root_text}");
    assert!(root_text.contains("walk"), "{root_text}");

    let cases: [(&[&str], &[&str]); 4] = [
        (
            &["resolve", "--help"],
            &["--expr", "--read", "--len", "--gp", "--json"],
        ),
        (&["walk", "--help"], &["--spec", "--check", "--json"]),
        (
            &["decompile", "--help"],
            &[
                "--function",
                "--at",
                "--before",
                "--after",
                "--asm",
                "--both",
                "--gp",
                "--no-save",
            ],
        ),
        (
            &["xref-search", "--help"],
            &["--vaddr", "--string-pattern", "--symbol", "--context"],
        ),
    ];
    for (args, needles) in cases {
        let output = run_fat(dir.path(), args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = stdout_text(&output);
        assert!(!text.contains('\u{1b}'), "ANSI escape in {args:?} help");
        for needle in needles {
            assert!(
                text.contains(needle),
                "{args:?} help missing {needle}:\n{text}"
            );
        }
    }
}

#[test]
fn resolve_evaluates_gp_math_rodata_cstring_and_got_deref_json_and_text() {
    let dir = tempdir().unwrap();
    let elf = write_unified_elf(dir.path());
    let elf_arg = elf.to_str().unwrap();

    let gp_math = run_fat(
        dir.path(),
        &[
            "resolve",
            "--file",
            elf_arg,
            "--expr",
            "0x20000-0x4de0+0x4160",
            "--json",
        ],
    );
    assert!(gp_math.status.success(), "{gp_math:?}");
    let gp_stdout = stdout_text(&gp_math);
    assert!(!gp_stdout.contains('\u{1b}'));
    let gp_json: Value = serde_json::from_str(&gp_stdout).unwrap();
    assert_eq!(gp_json["schema_version"], "resolve-report/v1");
    assert_eq!(gp_json["value"], json!(0x1f380));
    assert_eq!(gp_json["value_hex"], "0x1f380");
    assert_eq!(gp_json["gp"], "0x1f380");
    assert_eq!(gp_json["gp_source"], "symbol_gp_disp");

    let gp_text = run_fat(
        dir.path(),
        &[
            "resolve",
            "--file",
            elf_arg,
            "--expr",
            "0x20000-0x4de0+0x4160",
        ],
    );
    assert!(gp_text.status.success(), "{gp_text:?}");
    let gp_text_stdout = stdout_text(&gp_text);
    assert!(!gp_text_stdout.contains('\u{1b}'));
    assert!(gp_text_stdout.contains("0x1f380"), "{gp_text_stdout}");

    let gp_disp = run_fat(
        dir.path(),
        &["resolve", "--file", elf_arg, "--expr", "_gp_disp", "--json"],
    );
    assert!(gp_disp.status.success(), "{gp_disp:?}");
    let gp_disp_json: Value = serde_json::from_str(&stdout_text(&gp_disp)).unwrap();
    assert_eq!(gp_disp_json["value"], json!(0x1f380));
    assert_eq!(gp_disp_json["gp_source"], "symbol_gp_disp");

    let got_slot = run_fat(
        dir.path(),
        &[
            "resolve",
            "--file",
            elf_arg,
            "--expr",
            "gp-0x7fd0",
            "--read",
            "u32",
            "--json",
        ],
    );
    assert!(got_slot.status.success(), "{got_slot:?}");
    let got_stdout = stdout_text(&got_slot);
    assert!(!got_stdout.contains('\u{1b}'));
    let got_json: Value = serde_json::from_str(&got_stdout).unwrap();
    assert_eq!(got_json["value"], json!(0x173b0));
    assert_eq!(got_json["value_hex"], "0x173b0");
    assert_eq!(got_json["section"], ".got");
    assert_eq!(got_json["read"]["mode"], "u32");
    assert_eq!(got_json["read"]["u32_value"], "0x000171c0");
    assert_eq!(got_json["read"]["deref"]["value"], "0x000171c0");
    assert_eq!(got_json["read"]["deref"]["section"], ".data");

    let rodata = run_fat(
        dir.path(),
        &[
            "resolve", "--file", elf_arg, "--expr", "0x6900", "--read", "cstring", "--json",
        ],
    );
    assert!(rodata.status.success(), "{rodata:?}");
    let rodata_json: Value = serde_json::from_str(&stdout_text(&rodata)).unwrap();
    assert_eq!(rodata_json["value"], json!(0x6900));
    assert_eq!(rodata_json["section"], ".rodata");
    assert_eq!(rodata_json["read"]["mode"], "cstring");
    assert_eq!(rodata_json["read"]["cstring"], "/bin/sh");

    let bounded_cstring = run_fat(
        dir.path(),
        &[
            "resolve", "--file", elf_arg, "--expr", "0x6900", "--read", "cstring", "--len", "3",
            "--json",
        ],
    );
    assert!(bounded_cstring.status.success(), "{bounded_cstring:?}");
    let bounded_json: Value = serde_json::from_str(&stdout_text(&bounded_cstring)).unwrap();
    assert_eq!(bounded_json["read"]["mode"], "cstring");
    assert_eq!(bounded_json["read"]["cstring"], "/bi");

    for (expr, needle) in [
        ("1/0", "division by zero"),
        ("unknown_var+1", "unknown_var"),
    ] {
        let bad = run_fat(dir.path(), &["resolve", "--file", elf_arg, "--expr", expr]);
        assert!(!bad.status.success(), "expected failure for {expr}");
        let stderr = stderr_text(&bad);
        assert!(stderr.contains(needle), "{expr}: {stderr}");
        assert!(stdout_text(&bad).is_empty(), "{expr}: unexpected stdout");
    }
}

#[test]
fn xref_search_checks_the_computed_got_base_before_accepting_an_alternate_register() {
    let dir = tempdir().unwrap();
    let mut elf = unified_mips_elf();
    // Use a scheduled LLVM-style setup outside the named function.
    for (i, word) in [
        0x3c02_0002,
        0x2442_b120, // displacement from 0x4260
        0x27bd_ffe0,
        0xafbf_001c, // allocate frame, save ra
        0x0059_8021, // addu s0, v0, t9
        0x8e19_803c, // lw t9, -0x7fc4(s0)
        0x0320_f809,
        0,           // jalr t9, nop
        0x8e10_803c, // lw s0, -0x7fc4(s0) overwrites the base
        0x8e19_803c, // no longer a GOT load
    ]
    .into_iter()
    .enumerate()
    {
        put_u32(&mut elf, 0x1100 + 4 * i, word);
    }
    for displacement in [0xb120, 0xb124] {
        put_u32(&mut elf, 0x1104, 0x2442_0000 | displacement);
        std::fs::write(dir.path().join("sample.so"), &elf).unwrap();
        let output = run_fat(
            dir.path(),
            &[
                "xref-search",
                "--file",
                "sample.so",
                "--symbol",
                "paracfg_get_ssid",
                "--json",
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let target = &report["targets"][0];
        let direct = find_code_hit(target, 0x4474).unwrap();
        if displacement != 0xb120 {
            assert_ne!(direct["function_vaddr"], json!(0x4260));
        }
        assert!(find_code_hit(target, 0x4284).is_none());
        for addr in [0x4274, 0x4280] {
            let hit = find_code_hit(target, addr);
            if displacement == 0xb120 {
                let hit = hit.unwrap();
                assert_eq!(hit["function_vaddr"], json!(0x4260));
                assert_eq!(hit["got_slot_vaddr"], json!(0x173bc));
                assert_eq!(hit["pattern"], "gp-got-load");
            } else {
                assert!(hit.is_none());
            }
        }
    }
}

#[test]
fn xref_search_mips_pic_finds_delay_slot_and_imported_symbol() {
    let dir = tempdir().unwrap();
    let elf = write_unified_elf(dir.path());
    let elf_arg = elf.to_str().unwrap();

    let vaddr = run_fat(
        dir.path(),
        &[
            "xref-search",
            "--file",
            elf_arg,
            "--vaddr",
            "0x6964",
            "--json",
        ],
    );
    assert!(vaddr.status.success(), "{vaddr:?}");
    let vaddr_stdout = stdout_text(&vaddr);
    assert!(!vaddr_stdout.contains('\u{1b}'));
    let report: Value = serde_json::from_str(&vaddr_stdout).unwrap();
    assert_eq!(report["gp"], "0x1f380");
    let target = &report["targets"][0];
    assert_eq!(target["vaddr"], json!(0x6964));
    let delay_slot =
        find_code_hit(target, 0x4480).unwrap_or_else(|| panic!("missing delay-slot hit: {target}"));
    assert_eq!(delay_slot["pattern"], "gp-got+addiu");
    assert_eq!(delay_slot["register"], "a2");
    assert_eq!(delay_slot["got_slot_vaddr"], json!(0x173a8));

    let symbol = run_fat(
        dir.path(),
        &[
            "xref-search",
            "--file",
            elf_arg,
            "--symbol",
            "paracfg_get_ssid",
            "--json",
        ],
    );
    assert!(symbol.status.success(), "{symbol:?}");
    let symbol_stdout = stdout_text(&symbol);
    assert!(!symbol_stdout.contains('\u{1b}'));
    let symbol_report: Value = serde_json::from_str(&symbol_stdout).unwrap();
    let symbol_target = &symbol_report["targets"][0];
    assert_eq!(symbol_target["vaddr"], json!(0x173bc));
    assert_eq!(symbol_target["label"], "sym:paracfg_get_ssid");
    let imported = find_code_hit(symbol_target, 0x4474)
        .unwrap_or_else(|| panic!("missing imported-symbol hit: {symbol_target}"));
    assert_eq!(imported["pattern"], "gp-got-load");
    assert_eq!(imported["register"], "t9");
    assert_eq!(imported["got_slot_vaddr"], json!(0x173bc));

    let conflicting = run_fat(
        dir.path(),
        &["xref-search", "--file", elf_arg, "--raw", "--symbol", "foo"],
    );
    assert!(
        !conflicting.status.success(),
        "--raw with --symbol must be rejected: {conflicting:?}"
    );
    let conflict_stderr = stderr_text(&conflicting);
    assert!(
        conflict_stderr.contains("--symbol") && conflict_stderr.contains("--raw"),
        "{conflict_stderr}"
    );
    assert!(
        conflict_stderr.contains("cannot be used with"),
        "{conflict_stderr}"
    );
    assert!(stdout_text(&conflicting).is_empty());
}

#[test]
fn walk_pure_rust_spec_and_pin_check_pass_and_fail() {
    let dir = tempdir().unwrap();
    write_unified_elf(dir.path());
    let spec = dir.path().join("walk.yaml");
    std::fs::write(
        &spec,
        r#"version: 1
steps:
  - id: platform_gp
    file: libunified.so
    op: gp
    symbol: set_ssid_and_connect_to_network
  - id: ssid_symbol
    file: libunified.so
    op: symbol
    symbol: paracfg_get_ssid
  - id: gp_math
    file: libunified.so
    op: resolve
    expr: "0x20000-0x4de0+0x4160"
  - id: gp_slot
    file: libunified.so
    op: resolve
    expr: "gp-0x7fd0"
    read: u32
  - id: iwlist_callsite
    file: libunified.so
    op: xref
    vaddr: "0x6964"
  - id: ssid_callsite
    file: libunified.so
    op: xref
    symbol: paracfg_get_ssid
"#,
    )
    .unwrap();
    let spec_arg = spec.to_str().unwrap();

    let run = run_fat(dir.path(), &["walk", "--spec", spec_arg, "--json"]);
    assert!(run.status.success(), "{run:?}");
    let stdout = stdout_text(&run);
    assert!(!stdout.contains('\u{1b}'));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["schema_version"], "walk-report/v1");
    assert_eq!(report["sessions_opened"], json!(0));
    let steps = report["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 6);

    let gp_step = find_step(&report, "platform_gp");
    assert_eq!(gp_step["data"]["gp"], json!(0x1f380));
    assert_eq!(gp_step["data"]["source"], "symbol_gp_disp");
    assert_eq!(gp_step["data"]["prologue_address"], "0x00004160");
    assert_eq!(gp_step["data"]["prologue_gp"], "0x1f380");

    let symbol_step = find_step(&report, "ssid_symbol");
    assert_eq!(symbol_step["data"]["defined"], json!(false));
    assert_eq!(symbol_step["data"]["got_slot"], "0x000173bc");

    let math_step = find_step(&report, "gp_math");
    assert_eq!(math_step["data"]["schema_version"], "resolve-report/v1");
    assert_eq!(math_step["data"]["value"], json!(0x1f380));

    let slot_step = find_step(&report, "gp_slot");
    assert_eq!(slot_step["data"]["value"], json!(0x173b0));
    assert_eq!(slot_step["data"]["read"]["u32_value"], "0x000171c0");

    let iwlist_step = find_step(&report, "iwlist_callsite");
    let iwlist_target = &iwlist_step["data"]["targets"][0];
    let iwlist_hit = find_code_hit(iwlist_target, 0x4480)
        .unwrap_or_else(|| panic!("missing walk delay-slot hit: {iwlist_target}"));
    assert_eq!(iwlist_hit["pattern"], "gp-got+addiu");
    assert_eq!(iwlist_hit["register"], "a2");

    let ssid_step = find_step(&report, "ssid_callsite");
    let ssid_target = &ssid_step["data"]["targets"][0];
    let ssid_hit = find_code_hit(ssid_target, 0x4474)
        .unwrap_or_else(|| panic!("missing walk imported-symbol hit: {ssid_target}"));
    assert_eq!(ssid_hit["pattern"], "gp-got-load");
    assert_eq!(ssid_hit["register"], "t9");

    let snapshot = dir.path().join("snapshot.json");
    std::fs::write(&snapshot, &stdout).unwrap();
    let checked = run_fat(
        dir.path(),
        &[
            "walk",
            "--spec",
            spec_arg,
            "--check",
            snapshot.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(checked.status.success(), "{checked:?}");
    let checked_stdout = stdout_text(&checked);
    assert!(!checked_stdout.contains('\u{1b}'));
    let checked_json: Value = serde_json::from_str(&checked_stdout).unwrap();
    assert_eq!(checked_json["check"]["passed"], json!(true));
    assert_eq!(checked_json["check"]["checked_steps"], json!(6));
    assert_eq!(checked_json["check"]["failures"], json!([]));

    let compact = dir.path().join("compact.pins.json");
    std::fs::write(
        &compact,
        r#"{
  "steps": {
    "platform_gp": { "contains": ["gp=0x1f380", "prologue @ 0x00004160: gp=0x1f380"] },
    "gp_math": { "equals": "0x1f380" },
    "gp_slot": { "contains": ["read_u32=0x000171c0", "deref_section=.data"] },
    "iwlist_callsite": { "contains": ["code_hit=0x00004480 pattern=gp-got+addiu register=a2"] }
  }
}"#,
    )
    .unwrap();
    let compact_check = run_fat(
        dir.path(),
        &[
            "walk",
            "--spec",
            spec_arg,
            "--check",
            compact.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(compact_check.status.success(), "{compact_check:?}");
    let compact_json: Value = serde_json::from_str(&stdout_text(&compact_check)).unwrap();
    assert_eq!(compact_json["check"]["passed"], json!(true));
    assert_eq!(compact_json["check"]["checked_steps"], json!(4));

    let bad = dir.path().join("bad.pins.json");
    std::fs::write(
        &bad,
        r#"{
  "steps": {
    "gp_math": { "equals": "0xdead" },
    "iwlist_callsite": { "contains": ["pattern=no-such-pattern"] }
  }
}"#,
    )
    .unwrap();
    let failed = run_fat(
        dir.path(),
        &[
            "walk",
            "--spec",
            spec_arg,
            "--check",
            bad.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !failed.status.success(),
        "mutated pins must fail: {failed:?}"
    );
    let failed_json: Value = serde_json::from_str(&stdout_text(&failed)).unwrap();
    assert_eq!(failed_json["check"]["passed"], json!(false));
    let failures = failed_json["check"]["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 2);
    assert!(failures
        .iter()
        .any(|failure| failure["step_id"] == "gp_math"));
    assert!(failures
        .iter()
        .any(|failure| failure["step_id"] == "iwlist_callsite"));
    assert!(stderr_text(&failed).contains("walk pin check failed"));
}

#[test]
fn decompile_rejects_invalid_gp_and_missing_target() {
    let dir = tempdir().unwrap();
    let elf = write_unified_elf(dir.path());
    let elf_arg = elf.to_str().unwrap();

    let invalid_gp = run_fat(
        dir.path(),
        &[
            "decompile",
            "--file",
            elf_arg,
            "--function",
            "0x4160",
            "--gp",
            "bogus",
        ],
    );
    assert!(
        !invalid_gp.status.success(),
        "invalid --gp must fail: {invalid_gp:?}"
    );
    let stderr = stderr_text(&invalid_gp);
    assert!(stderr.contains("invalid --gp"), "{stderr}");

    let missing = run_fat(dir.path(), &["decompile", "--file", elf_arg]);
    assert!(
        !missing.status.success(),
        "missing target must fail: {missing:?}"
    );
    let missing_stderr = stderr_text(&missing);
    assert!(
        missing_stderr.contains("--function") || missing_stderr.contains("--at"),
        "{missing_stderr}"
    );
}

#[test]
fn resolve_does_not_read_across_a_load_boundary() {
    let dir = tempdir().unwrap();
    let file = write_unified_elf(dir.path());
    let read = |mode| {
        run_fat(
            dir.path(),
            &[
                "resolve",
                "--file",
                file.to_str().unwrap(),
                "--expr",
                "0x69ff",
                "--read",
                mode,
                "--json",
            ],
        )
    };
    // There is one byte left in this PT_LOAD, followed by file padding.
    let bytes = read("bytes");
    assert!(bytes.status.success(), "{bytes:?}");
    let report: Value = serde_json::from_slice(&bytes.stdout).unwrap();
    assert_eq!(report["read"]["hex_bytes"], "00");
    for mode in ["u32", "u64"] {
        let result = read(mode);
        assert!(!result.status.success());
        assert!(stderr_text(&result).contains("insufficient mapped file bytes"));
    }
}

#[cfg(unix)]
fn stub_r2(dir: &Path) -> Command {
    use std::os::unix::fs::PermissionsExt;
    let stub = dir.join("r2");
    std::fs::write(
        &stub,
        r#"#!/bin/sh
printf 'open %s\n' "$*" >> session.log
printf '\0'
while IFS= read -r cmd; do
    printf '%s\n' "$cmd" >> session.log
    case "$cmd" in
        'q!') printf '\0'; exit 0 ;;
        afij*|aflj) printf '[{"addr":16736,"size":64,"name":"test"}]\0' ;;
        *pdg) printf 'int test(void) { return 42; }\n\0' ;;
        pd*) printf '%s\n\0' "$cmd" ;;
        *) printf '\0' ;;
    esac
done
"#,
    )
    .unwrap();
    std::fs::set_permissions(stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fat"));
    cmd.current_dir(dir).env("PATH", dir);
    cmd
}

#[cfg(unix)]
#[test]
fn decompile_keeps_entry_and_slice_distinct_and_includes_the_anchor() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    write_unified_elf(root);
    let out = stub_r2(root)
        .args([
            "decompile",
            "--file",
            "libunified.so",
            "--at",
            "0x416c",
            "--before",
            "2",
            "--after",
            "0",
            "--both",
            "--json",
            "--no-save",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["function_address"], "0x00004160");
    assert_eq!(report["slice_address"], "0x0000416c");
    assert_eq!(report["asm_output"], "pd -2 @ 0x416c\npd 1 @ 0x416c\n");
    assert!(report["raw_output"].as_str().unwrap().contains("return 42"));
    assert_eq!(report["loader_hints"]["gp"], "0x1f380");
    assert!(!root.join("fat-decompile-output").exists());
    let log = std::fs::read_to_string(root.join("session.log")).unwrap();
    assert!(log.contains("s 0x4160; af; pdg"));
    assert_eq!(log.matches("open ").count(), 1);
    assert!(log.ends_with("q!\n"));
}

#[cfg(unix)]
#[test]
fn walk_reuses_r2_and_keeps_script_execution_explicit() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    write_unified_elf(root);
    std::fs::write(root.join("names.r2"), "CC test @ 0x4160\n").unwrap();
    std::fs::write(root.join("steps.yaml"), r#"steps:
  - {id: a, op: asm, file: libunified.so, at: "0x416c", before: 0, after: 0}
  - {id: b, op: decompile, file: libunified.so, symbol: set_ssid_and_connect_to_network, scripts: [names.r2]}
  - {id: c, op: xref, file: libunified.so, vaddr: "0x6964", context: 2}
  - {id: d, op: asm, file: libunified.so, at: "0x416c", gp: "off"}
"#).unwrap();
    let args = ["walk", "--spec", "steps.yaml", "--json"];
    let denied = stub_r2(root).args(args).output().unwrap();
    assert!(!denied.status.success());
    assert!(stderr_text(&denied).contains("--allow-scripts"));
    assert!(!root.join("session.log").exists());
    let out = stub_r2(root)
        .args(args)
        .arg("--allow-scripts")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["sessions_opened"], 2);
    assert_eq!(report["steps"][0]["asm"], "pd 1 @ 0x416c");
    assert_eq!(report["steps"][0]["data"]["after"], 0);
    let log = std::fs::read_to_string(root.join("session.log")).unwrap();
    assert_eq!(log.matches("open ").count(), 2);
    assert_eq!(log.matches("anal.gp=0x1f380").count(), 1);
    assert_eq!(log.matches("aaa\n").count(), 2);
    assert_eq!(log.matches("q!\n").count(), 2);
    assert!(log.contains("CC test @ 0x4160"));
    assert!(log.contains("pd 6 @ 0x4480"));
}

#[cfg(unix)]
#[test]
fn invalid_walk_target_never_reaches_the_r2_command_stream() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    write_unified_elf(root);
    std::fs::write(
        root.join("steps.yaml"),
        "steps:\n  - {id: invalid, op: asm, file: libunified.so, symbol: 'bad;name'}\n",
    )
    .unwrap();
    let out = stub_r2(root)
        .args(["walk", "--spec", "steps.yaml"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr_text(&out).contains("unknown function"));
    let log = std::fs::read_to_string(root.join("session.log")).unwrap();
    assert!(!log.contains("bad;name"));
    assert!(log.ends_with("q!\n"));
}
