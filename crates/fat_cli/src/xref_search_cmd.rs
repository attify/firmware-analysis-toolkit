use crate::elf_addr::{self, Endianness, PointerHit};
use crate::elf_inspect::{ElfInspectReport, ElfProgramHeaderSummary};
use crate::report::Report;
use crate::terminal_text::escape_controls;
use fat_analyze::mips_gp::{build_got_table, resolve_mips_gp, MipsGotTable};
use fat_analyze::symbol_elf::{self, ElfImage};
use fat_taint::recon::r2::{R2OpenOptions, R2Session};
use serde::Serialize;
use std::collections::BTreeSet;
use std::error::Error;
use std::ops::Bound;
use std::path::Path;

type DynResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Serialize)]
pub struct XrefSearchReport {
    pub file: String,
    pub architecture: String,
    pub endianness: String,
    pub word_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gp: Option<String>,
    pub targets: Vec<TargetResult>,
}

#[derive(Debug, Serialize)]
pub struct TargetResult {
    pub vaddr: u64,
    pub label: String,
    pub hits: Vec<PointerHit>,
    pub code_hits: Vec<CodeHit>,
}

#[derive(Debug, Serialize)]
pub struct CodeHit {
    pub instruction_vaddr: u64,
    pub function_vaddr: Option<u64>,
    pub function_name: Option<String>,
    pub register: String,
    pub pattern: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub got_slot_vaddr: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_asm: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct XrefSearchOptions<'a> {
    pub vaddr: Option<&'a str>,
    pub string_pattern: Option<&'a str>,
    pub symbol: Option<&'a str>,
    pub scan_filter: &'a str,
    pub context: usize,
}

pub fn run_with_options(
    file: &Path,
    vaddr: Option<&str>,
    string_pattern: Option<&str>,
    symbol: Option<&str>,
    raw: bool,
    arch: Option<&str>,
    base: Option<&str>,
    scan_filter_str: &str,
    context: usize,
    json: bool,
) -> DynResult<()> {
    let report = if raw {
        let bytes = std::fs::read(file)?;
        let arch = arch.unwrap_or("mips-pic");
        let base = base
            .map(crate::raw_mips_pic::parse_hex_value)
            .transpose()?
            .unwrap_or(0);
        search_raw(
            &bytes,
            &file.display().to_string(),
            arch,
            base,
            vaddr,
            string_pattern,
        )?
    } else {
        search_with_options(
            file,
            &XrefSearchOptions {
                vaddr,
                string_pattern,
                symbol,
                scan_filter: scan_filter_str,
                context,
            },
        )?
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", render_xref_report(&report));
    }
    Ok(())
}

pub fn search_with_options(
    file: &Path,
    opts: &XrefSearchOptions<'_>,
) -> DynResult<XrefSearchReport> {
    search_with_options_and_session(file, opts, None)
}

pub fn search_with_options_and_session(
    file: &Path,
    opts: &XrefSearchOptions<'_>,
    session: Option<&mut R2Session>,
) -> DynResult<XrefSearchReport> {
    let elf_bytes = std::fs::read(file)?;
    let elf_report = crate::elf_inspect::parse_elf_bytes(&elf_bytes)?;
    let endianness = elf_addr::endianness_from_header(&elf_report.header);
    let word_size = if elf_report.header.class.contains("64") {
        8
    } else {
        4
    };
    let scan_filter = elf_addr::parse_scan_filter(opts.scan_filter)?;
    let is_mips32 = elf_report.header.machine.eq_ignore_ascii_case("MIPS") && word_size == 4;
    let image = symbol_elf::parse(elf_bytes.clone()).ok();
    let (gp_info, got_table) = if is_mips32 {
        match image.as_ref().and_then(resolve_mips_gp) {
            Some(info) => {
                let got = image
                    .as_ref()
                    .and_then(|image| build_got_table(image, &info));
                (Some(info), got)
            }
            None => (None, None),
        }
    } else {
        (None, None)
    };

    let targets = resolve_targets(
        file,
        opts.vaddr,
        opts.string_pattern,
        opts.symbol,
        image.as_ref(),
        got_table.as_ref(),
    )?;
    let mut report = XrefSearchReport {
        file: file.display().to_string(),
        architecture: elf_report.header.machine.clone(),
        endianness: format!("{endianness:?}"),
        word_size,
        gp: gp_info.as_ref().map(|info| format!("0x{:x}", info.gp)),
        targets: Vec::new(),
    };
    // Context mode shares one r2 session across the function index and the
    // disassembly framing. Without context, xref-search stays pure Rust and
    // never spawns r2.
    let mut owned_session: Option<R2Session> = if opts.context > 0 && session.is_none() {
        let open_options = R2OpenOptions {
            gp: gp_info.as_ref().map(|info| info.gp),
            ..Default::default()
        };
        let mut owned = R2Session::open(file, Some(&open_options))?;
        owned.analyze()?;
        Some(owned)
    } else {
        None
    };
    let mut active_session: Option<&mut R2Session> = if opts.context > 0 {
        match session {
            Some(existing) => Some(existing),
            None => owned_session.as_mut(),
        }
    } else {
        None
    };
    let function_index = load_function_index(
        &elf_report,
        &elf_bytes,
        image.as_ref(),
        endianness,
        is_mips32,
        active_session.as_deref_mut(),
    );

    for target in targets {
        let hits = elf_addr::scan_for_pointer(
            &elf_bytes,
            target.vaddr,
            word_size,
            endianness,
            &elf_report.program_headers,
            scan_filter,
        );
        let mut code_hits = if is_mips32 {
            find_mips_direct_load_code_hits(
                &elf_bytes,
                &elf_report.program_headers,
                endianness,
                &function_index,
                target.vaddr,
            )
        } else {
            Vec::new()
        };
        if is_mips32 && let Some(got) = got_table.as_ref() {
            code_hits.extend(find_mips_pic_gp_code_hits(
                &elf_bytes,
                &elf_report.program_headers,
                endianness,
                &function_index,
                got,
                &target,
            ));
        }
        dedup_code_hits(&mut code_hits);
        report.targets.push(TargetResult {
            vaddr: target.vaddr,
            label: target.label,
            hits,
            code_hits,
        });
    }

    if opts.context > 0
        && report
            .targets
            .iter()
            .any(|target| !target.code_hits.is_empty())
    {
        let mips_context = is_mips32.then_some((
            elf_bytes.as_slice(),
            elf_report.program_headers.as_slice(),
            endianness,
        ));
        if let Some(active) = active_session {
            attach_context_asm(active, &mut report, opts.context, mips_context)?;
        }
    }

    Ok(report)
}

#[derive(Debug)]
struct ResolvedTarget {
    vaddr: u64,
    label: String,
    symbol: Option<String>,
    match_vaddr: Option<u64>,
}

fn resolve_targets(
    file: &Path,
    vaddr: Option<&str>,
    string_pattern: Option<&str>,
    symbol: Option<&str>,
    image: Option<&ElfImage>,
    got: Option<&MipsGotTable>,
) -> DynResult<Vec<ResolvedTarget>> {
    if let Some(raw) = vaddr {
        let addr = parse_hex_value(raw)?;
        return Ok(vec![ResolvedTarget {
            vaddr: addr,
            label: format!("0x{addr:x}"),
            symbol: None,
            match_vaddr: Some(addr),
        }]);
    }

    if let Some(pattern) = string_pattern {
        let strings = fat_taint::recon::r2::strings(file, 4)?;
        return Ok(strings
            .into_iter()
            .filter(|entry| entry.value.contains(pattern))
            .map(|entry| ResolvedTarget {
                vaddr: entry.address,
                label: entry.value,
                symbol: None,
                match_vaddr: Some(entry.address),
            })
            .collect());
    }

    if let Some(symbol_name) = symbol {
        return Ok(vec![resolve_symbol_target(image, got, symbol_name)?]);
    }

    Err("provide --vaddr, --string-pattern, or --symbol".into())
}

fn resolve_symbol_target(
    image: Option<&ElfImage>,
    got: Option<&MipsGotTable>,
    symbol_name: &str,
) -> Result<ResolvedTarget, String> {
    let elf_entry = image.and_then(|image| symbol_elf::find_symbol_address(image, symbol_name));
    let defined_value = elf_entry.as_ref().and_then(|entry| {
        (entry.value != 0 && entry.shndx != u32::from(symbol_elf::SHN_UNDEF)).then_some(entry.value)
    });
    let got_slot = got.and_then(|got| got.symbol_got_slot(symbol_name));

    if let Some(value) = defined_value {
        return Ok(ResolvedTarget {
            vaddr: value,
            label: format!("sym:{symbol_name}"),
            symbol: Some(symbol_name.to_string()),
            match_vaddr: Some(value),
        });
    }
    if let Some(slot) = got_slot {
        return Ok(ResolvedTarget {
            vaddr: slot,
            label: format!("sym:{symbol_name}"),
            symbol: Some(symbol_name.to_string()),
            match_vaddr: None,
        });
    }
    Err(format!("symbol not found in ELF: {symbol_name}"))
}

fn parse_hex_value(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("hex value cannot be empty".to_string());
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Err("hex value cannot be empty".to_string());
    }
    u64::from_str_radix(hex, 16).map_err(|err| format!("invalid hex value '{raw}': {err}"))
}

fn search_raw(
    raw_bytes: &[u8],
    file_label: &str,
    arch: &str,
    base: u64,
    vaddr: Option<&str>,
    string_pattern: Option<&str>,
) -> DynResult<XrefSearchReport> {
    let targets = if arch.eq_ignore_ascii_case("cortex-m") {
        crate::raw_cortex_m::search_targets(raw_bytes, base, vaddr, string_pattern)?
    } else if arch.eq_ignore_ascii_case("mips-pic") || arch.eq_ignore_ascii_case("mips") {
        crate::raw_mips_pic::search_targets(raw_bytes, arch, base, vaddr, string_pattern)?
    } else {
        return Err(format!(
            "raw xref-search supports --arch cortex-m, mips-pic, or mips; got {arch}"
        )
        .into());
    };
    let mut report = XrefSearchReport {
        file: file_label.to_string(),
        architecture: arch.to_string(),
        endianness: "Little".to_string(),
        word_size: 4,
        gp: None,
        targets: Vec::new(),
    };

    for target in targets {
        report.targets.push(TargetResult {
            vaddr: target.vaddr,
            label: target.label,
            hits: Vec::new(),
            code_hits: target
                .code_hits
                .into_iter()
                .map(|hit| CodeHit {
                    instruction_vaddr: hit.instruction_vaddr,
                    function_vaddr: hit.function_vaddr,
                    function_name: hit.function_name,
                    register: hit.register,
                    pattern: hit.pattern,
                    got_slot_vaddr: None,
                    context_asm: None,
                })
                .collect(),
        });
    }

    Ok(report)
}

fn render_xref_report(report: &XrefSearchReport) -> String {
    let name = crate::terminal_text::file_label(&report.file);
    let mut view = Report::new(&format!("Cross-reference search · {name}"));
    let palette = view.palette();

    let pointer_hit_count: usize = report.targets.iter().map(|target| target.hits.len()).sum();
    let code_hit_count: usize = report
        .targets
        .iter()
        .map(|target| target.code_hits.len())
        .sum();

    view.kv("File", &report.file);
    view.kv("Architecture", &report.architecture);
    view.kv("Endianness", &report.endianness);
    view.kv("Word size", report.word_size.to_string());
    if let Some(gp) = &report.gp {
        view.kv("GP", gp);
    }
    view.kv(
        "Matches",
        format!(
            "{} target{} · {} pointer hit{} · {} code hit{}",
            report.targets.len(),
            if report.targets.len() == 1 { "" } else { "s" },
            pointer_hit_count,
            if pointer_hit_count == 1 { "" } else { "s" },
            code_hit_count,
            if code_hit_count == 1 { "" } else { "s" }
        ),
    );

    if report.targets.is_empty() {
        view.empty("No cross-reference targets matched.");
        return view.finish();
    }

    for target in &report.targets {
        view.section(&format!(
            "Target {} · {}",
            palette.code(format!("0x{:08x}", target.vaddr)),
            escape_controls(&target.label)
        ));

        if target.hits.is_empty() {
            view.empty("No pointer hits.");
        } else {
            let rows = target
                .hits
                .iter()
                .map(|hit| {
                    vec![
                        format!("0x{:08x}", hit.file_offset),
                        format!("0x{:08x}", hit.vaddr),
                        format!("LOAD{}", hit.segment_index),
                    ]
                })
                .collect::<Vec<_>>();
            view.table(&["File offset", "Vaddr", "Segment"], &rows);
        }

        if target.code_hits.is_empty() {
            view.empty("No code hits.");
        } else {
            let show_got_slot = target
                .code_hits
                .iter()
                .any(|hit| hit.got_slot_vaddr.is_some());
            let rows = target
                .code_hits
                .iter()
                .map(|hit| {
                    let function = hit
                        .function_name
                        .clone()
                        .or_else(|| hit.function_vaddr.map(|vaddr| format!("0x{vaddr:08x}")))
                        .unwrap_or_else(|| "-".to_string());
                    let mut row = vec![
                        format!("0x{:08x}", hit.instruction_vaddr),
                        escape_controls(&function),
                        hit.pattern.clone(),
                        hit.register.clone(),
                    ];
                    if show_got_slot {
                        row.push(
                            hit.got_slot_vaddr
                                .map(|vaddr| format!("0x{vaddr:08x}"))
                                .unwrap_or_else(|| "-".to_string()),
                        );
                    }
                    row
                })
                .collect::<Vec<_>>();
            if show_got_slot {
                view.table(
                    &["Instruction", "Function", "Pattern", "Register", "GOT slot"],
                    &rows,
                );
            } else {
                view.table(&["Instruction", "Function", "Pattern", "Register"], &rows);
            }

            let has_context = target.code_hits.iter().any(|hit| hit.context_asm.is_some());
            if has_context {
                for hit in &target.code_hits {
                    let Some(asm) = hit.context_asm.as_deref() else {
                        continue;
                    };
                    view.raw_line(format!(
                        "  {} {} @ {}",
                        palette.muted("context"),
                        hit.pattern,
                        palette.code(format!("0x{:08x}", hit.instruction_vaddr))
                    ));
                    for line in asm.lines() {
                        view.raw_line(format!("    {line}"));
                    }
                }
            }
        }
    }

    view.finish()
}

#[derive(Debug, Clone, Default)]
struct FunctionIndex {
    functions: Vec<FunctionRange>,
}

#[derive(Debug, Clone)]
struct FunctionRange {
    name: Option<String>,
    start: u64,
    end: u64,
}

impl FunctionIndex {
    fn containing(&self, vaddr: u64) -> Option<&FunctionRange> {
        self.functions
            .iter()
            .find(|function| vaddr >= function.start && vaddr < function.end)
    }
}

fn load_function_index(
    elf_report: &ElfInspectReport,
    elf_bytes: &[u8],
    image: Option<&ElfImage>,
    endianness: Endianness,
    is_mips32: bool,
    session: Option<&mut R2Session>,
) -> FunctionIndex {
    // Pure-Rust callers (context == 0) pass no session and never spawn radare2.
    let r2_functions = match session {
        Some(session) => session
            .function_list()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|function| {
                let end = function.address.checked_add(function.size)?;
                if function.size == 0 || end <= function.address {
                    return None;
                }
                Some(FunctionRange {
                    name: Some(function.name),
                    start: function.address,
                    end,
                })
            })
            .collect::<Vec<_>>(),
        None => Vec::new(),
    };
    let mut index = assemble_function_index(
        elf_report,
        elf_bytes,
        image,
        endianness,
        is_mips32,
        r2_functions,
    );
    if index.functions.is_empty()
        && let Some(fallback) = entrypoint_function_range(elf_report)
    {
        index.functions.push(fallback);
    }
    index
}

fn assemble_function_index(
    elf_report: &ElfInspectReport,
    elf_bytes: &[u8],
    image: Option<&ElfImage>,
    endianness: Endianness,
    is_mips32: bool,
    mut r2_functions: Vec<FunctionRange>,
) -> FunctionIndex {
    r2_functions.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.end.cmp(&left.end))
    });
    r2_functions.dedup_by_key(|function| function.start);

    let mut functions = elf_symbol_functions(image);
    let prologues = if is_mips32 {
        find_mips_pic_prologues(elf_bytes, &elf_report.program_headers, endianness)
    } else {
        Vec::new()
    };

    let mut boundaries = BTreeSet::new();
    for function in &functions {
        boundaries.insert(function.start);
    }
    for function in &r2_functions {
        boundaries.insert(function.start);
    }
    for prologue in &prologues {
        boundaries.insert(*prologue);
    }

    for prologue in prologues {
        if functions
            .iter()
            .any(|function| prologue >= function.start && prologue < function.end)
        {
            continue;
        }
        if r2_functions
            .iter()
            .any(|function| function.start == prologue)
        {
            continue;
        }
        let next_boundary = boundaries
            .range((Bound::Excluded(prologue), Bound::Unbounded))
            .next()
            .copied();
        let segment_end = executable_segment_end_containing(&elf_report.program_headers, prologue);
        let end = match (next_boundary, segment_end) {
            (Some(next), Some(segment_end)) => next.min(segment_end),
            (Some(next), None) => next,
            (None, Some(segment_end)) => segment_end,
            (None, None) => continue,
        };
        if end > prologue {
            functions.push(FunctionRange {
                name: Some(format!("fcn.{prologue:08x}")),
                start: prologue,
                end,
            });
        }
    }
    functions.sort_by_key(|function| function.start);

    for r2_function in r2_functions {
        if functions
            .iter()
            .any(|function| r2_function.start >= function.start && r2_function.start < function.end)
        {
            continue;
        }
        let mut end = r2_function.end;
        if let Some(next_start) = functions
            .iter()
            .filter(|function| function.start > r2_function.start && function.start < end)
            .map(|function| function.start)
            .min()
        {
            end = next_start;
        }
        if end <= r2_function.start {
            continue;
        }
        functions.push(FunctionRange {
            name: r2_function.name,
            start: r2_function.start,
            end,
        });
    }

    normalize_function_ranges(&mut functions);
    FunctionIndex { functions }
}

fn elf_symbol_functions(image: Option<&ElfImage>) -> Vec<FunctionRange> {
    let Some(image) = image else {
        return Vec::new();
    };
    let mut symbols = symbol_elf::read_symbols(image)
        .into_iter()
        .filter(|symbol| {
            symbol.sym_type == 2
                && symbol.value != 0
                && symbol.size > 0
                && !symbol.name.is_empty()
                && symbol.shndx != u32::from(symbol_elf::SHN_UNDEF)
                && symbol.shndx != u32::from(symbol_elf::SHN_ABS)
        })
        .map(|symbol| (symbol.value, symbol.is_dynsym, symbol.size, symbol.name))
        .collect::<Vec<_>>();
    symbols.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| right.2.cmp(&left.2))
            .then_with(|| left.3.cmp(&right.3))
    });

    let mut ranges: Vec<FunctionRange> = Vec::new();
    let mut seen_starts = BTreeSet::new();
    for (start, _, size, name) in symbols {
        if !seen_starts.insert(start) {
            continue;
        }
        let Some(end) = start.checked_add(size) else {
            continue;
        };
        if end <= start || ranges.last().is_some_and(|previous| start < previous.end) {
            continue;
        }
        ranges.push(FunctionRange {
            name: Some(name),
            start,
            end,
        });
    }
    ranges
}

fn normalize_function_ranges(functions: &mut Vec<FunctionRange>) {
    functions.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.end.cmp(&left.end))
    });
    let mut normalized: Vec<FunctionRange> = Vec::with_capacity(functions.len());
    for function in functions.drain(..) {
        if function.end <= function.start {
            continue;
        }
        if let Some(previous) = normalized.last_mut() {
            if function.start == previous.start {
                continue;
            }
            if function.start < previous.end {
                previous.end = function.start;
            }
        }
        normalized.push(function);
    }
    *functions = normalized;
}

fn entrypoint_function_range(elf_report: &ElfInspectReport) -> Option<FunctionRange> {
    let entry = elf_report.header.entry_point;
    executable_load_segments(&elf_report.program_headers).find_map(|segment| {
        let end = segment.virtual_address.checked_add(segment.file_size)?;
        if entry >= segment.virtual_address && entry < end {
            Some(FunctionRange {
                name: Some("entry0".to_string()),
                start: entry,
                end,
            })
        } else {
            None
        }
    })
}

fn executable_load_segments<'a>(
    program_headers: &'a [ElfProgramHeaderSummary],
) -> impl Iterator<Item = &'a ElfProgramHeaderSummary> + 'a {
    program_headers
        .iter()
        .filter(|segment| segment.segment_type == "LOAD" && segment.flags.contains('X'))
}

fn executable_region<'a>(
    elf_bytes: &'a [u8],
    segment: &ElfProgramHeaderSummary,
) -> Option<&'a [u8]> {
    let start = usize::try_from(segment.offset).ok()?;
    let end = usize::try_from(segment.offset.checked_add(segment.file_size)?).ok()?;
    if start > end || end > elf_bytes.len() {
        return None;
    }
    Some(&elf_bytes[start..end])
}

fn executable_segment_end_containing(
    program_headers: &[ElfProgramHeaderSummary],
    addr: u64,
) -> Option<u64> {
    executable_load_segments(program_headers).find_map(|segment| {
        let end = segment.virtual_address.checked_add(segment.file_size)?;
        (addr >= segment.virtual_address && addr < end).then_some(end)
    })
}

fn find_mips_pic_prologues(
    elf_bytes: &[u8],
    program_headers: &[ElfProgramHeaderSummary],
    endianness: Endianness,
) -> Vec<u64> {
    let mut prologues = Vec::new();
    for segment in executable_load_segments(program_headers) {
        let Some(region) = executable_region(elf_bytes, segment) else {
            continue;
        };
        let align = usize::try_from(4 - (segment.virtual_address % 4)).unwrap_or_default() % 4;
        let mut offset = align;
        while offset + 12 <= region.len() {
            if is_mips_pic_prologue_at(region, offset, endianness)
                && let Some(vaddr) = segment.virtual_address.checked_add(offset as u64)
            {
                prologues.push(vaddr);
            }
            offset += 4;
        }
    }
    prologues.sort_unstable();
    prologues.dedup();
    prologues
}

pub(crate) fn find_enclosing_mips_prologue(
    elf_bytes: &[u8],
    program_headers: &[ElfProgramHeaderSummary],
    endianness: Endianness,
    addr: u64,
) -> Option<u64> {
    for segment in executable_load_segments(program_headers) {
        let Some(segment_end) = segment.virtual_address.checked_add(segment.file_size) else {
            continue;
        };
        if addr < segment.virtual_address || addr >= segment_end {
            continue;
        }
        let Some(region) = executable_region(elf_bytes, segment) else {
            continue;
        };
        let Ok(relative) = usize::try_from(addr - segment.virtual_address) else {
            continue;
        };
        let align = usize::try_from(4 - (segment.virtual_address % 4)).unwrap_or_default() % 4;
        let max = relative.min(region.len());
        let Some(mut offset) = max.checked_sub(align).map(|delta| align + (delta / 4) * 4) else {
            continue;
        };
        loop {
            if offset + 12 <= region.len() && is_mips_pic_prologue_at(region, offset, endianness) {
                return segment.virtual_address.checked_add(offset as u64);
            }
            if offset < 4 {
                break;
            }
            offset -= 4;
        }
    }
    None
}

fn is_mips_pic_prologue_at(region: &[u8], offset: usize, endianness: Endianness) -> bool {
    let Some(first) = read_u32(region, offset, endianness) else {
        return false;
    };
    let Some(second) = read_u32(region, offset + 4, endianness) else {
        return false;
    };
    let Some(third) = read_u32(region, offset + 8, endianness) else {
        return false;
    };
    (first >> 16) == 0x3c1c && (second >> 16) == 0x279c && third == 0x0399_e021
}

fn find_mips_direct_load_code_hits(
    elf_bytes: &[u8],
    program_headers: &[ElfProgramHeaderSummary],
    endianness: Endianness,
    function_index: &FunctionIndex,
    target_vaddr: u64,
) -> Vec<CodeHit> {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();

    for segment in executable_load_segments(program_headers) {
        let Some(region) = executable_region(elf_bytes, segment) else {
            continue;
        };
        let mut offset = 0usize;
        while offset + 8 <= region.len() {
            let Some(first) = read_u32(region, offset, endianness) else {
                break;
            };
            let Some(register) = decode_mips_lui_register(first) else {
                offset += 4;
                continue;
            };

            let mut lookahead = offset + 4;
            while lookahead + 4 <= region.len() && lookahead <= offset + 24 {
                let Some(candidate) = read_u32(region, lookahead, endianness) else {
                    break;
                };
                if let Some((target, pattern)) = decode_mips_load_from_lui(first, candidate) {
                    if target == target_vaddr {
                        let instruction_vaddr = segment.virtual_address + lookahead as u64;
                        let function = function_index.containing(instruction_vaddr);
                        let key = (
                            instruction_vaddr,
                            function.map(|function| function.start).unwrap_or(0),
                            target,
                        );
                        if seen.insert(key) {
                            hits.push(CodeHit {
                                instruction_vaddr,
                                function_vaddr: function.map(|function| function.start),
                                function_name: function.and_then(|function| function.name.clone()),
                                register: mips_register_name(register).to_string(),
                                pattern: pattern.to_string(),
                                got_slot_vaddr: None,
                                context_asm: None,
                            });
                        }
                    }
                    break;
                }
                if mips_instruction_writes_register(candidate, register) {
                    break;
                }
                lookahead += 4;
            }
            offset += 4;
        }
    }

    hits
}

fn find_mips_pic_gp_code_hits(
    elf_bytes: &[u8],
    program_headers: &[ElfProgramHeaderSummary],
    endianness: Endianness,
    function_index: &FunctionIndex,
    got: &MipsGotTable,
    target: &ResolvedTarget,
) -> Vec<CodeHit> {
    let mut hits = Vec::new();
    let mut seen: BTreeSet<(u64, &'static str)> = BTreeSet::new();

    for segment in executable_load_segments(program_headers) {
        let Some(region) = executable_region(elf_bytes, segment) else {
            continue;
        };
        let mut offset = 0usize;
        while offset + 4 <= region.len() {
            let Some(word) = read_u32(region, offset, endianness) else {
                break;
            };
            if (word >> 26) != 0x23 {
                offset += 4;
                continue;
            }
            let rs = (word >> 21) & 0x1f;
            let rt = (word >> 16) & 0x1f;
            if rs != 28 || rt == 0 {
                offset += 4;
                continue;
            }
            let imm16 = (word & 0xffff) as u16;
            let slot_vaddr = got.slot_vaddr_from_gp_offset(imm16);
            let lw_vaddr = segment.virtual_address + offset as u64;

            let symbol_match = target.symbol.as_deref().is_some_and(|symbol_name| {
                got.slot_symbol(slot_vaddr)
                    .is_some_and(|entry| symbol_name_matches(&entry.name, symbol_name))
            });
            let value_match =
                target
                    .match_vaddr
                    .filter(|value| *value != 0)
                    .is_some_and(|target_vaddr| {
                        got.read_slot_value(slot_vaddr).map(u64::from) == Some(target_vaddr)
                    });
            if symbol_match || value_match {
                push_mips_pic_gp_hit(
                    &mut hits,
                    &mut seen,
                    function_index,
                    lw_vaddr,
                    "gp-got-load",
                    mips_register_name(rt),
                    slot_vaddr,
                );
            }

            if let Some(base_val) = got.read_slot_value(slot_vaddr) {
                let mut lookahead = offset + 4;
                let mut steps = 0usize;
                while lookahead + 4 <= region.len() && steps < 10 {
                    let Some(next) = read_u32(region, lookahead, endianness) else {
                        break;
                    };
                    let op = next >> 26;
                    let n_rs = (next >> 21) & 0x1f;
                    let n_rt = (next >> 16) & 0x1f;
                    let n_imm = (next & 0xffff) as u16;
                    if n_rs == rt && (op == 0x09 || op == 0x0d) {
                        let resolved = if op == 0x09 {
                            base_val.wrapping_add((n_imm as i16) as i32 as u32) as u64
                        } else {
                            u64::from(base_val | u32::from(n_imm))
                        };
                        if target.match_vaddr.is_some_and(|value| resolved == value) {
                            let pattern = if op == 0x09 {
                                "gp-got+addiu"
                            } else {
                                "gp-got+ori"
                            };
                            let instruction_vaddr = segment.virtual_address + lookahead as u64;
                            push_mips_pic_gp_hit(
                                &mut hits,
                                &mut seen,
                                function_index,
                                instruction_vaddr,
                                pattern,
                                mips_register_name(n_rt),
                                slot_vaddr,
                            );
                        }
                    }
                    if mips_instruction_writes_register(next, rt) {
                        break;
                    }
                    lookahead += 4;
                    steps += 1;
                }
            }
            offset += 4;
        }
    }

    hits
}

fn push_mips_pic_gp_hit(
    hits: &mut Vec<CodeHit>,
    seen: &mut BTreeSet<(u64, &'static str)>,
    function_index: &FunctionIndex,
    instruction_vaddr: u64,
    pattern: &'static str,
    register: &'static str,
    got_slot_vaddr: u64,
) {
    if !seen.insert((instruction_vaddr, pattern)) {
        return;
    }
    let function = function_index.containing(instruction_vaddr);
    hits.push(CodeHit {
        instruction_vaddr,
        function_vaddr: function.map(|function| function.start),
        function_name: function.and_then(|function| function.name.clone()),
        register: register.to_string(),
        pattern: pattern.to_string(),
        got_slot_vaddr: Some(got_slot_vaddr),
        context_asm: None,
    });
}

fn symbol_name_matches(entry_name: &str, query: &str) -> bool {
    fn bare(name: &str) -> &str {
        name.strip_prefix("sym.imp.")
            .or_else(|| name.strip_prefix("sym."))
            .unwrap_or(name)
    }
    entry_name == query || bare(entry_name) == bare(query)
}

fn dedup_code_hits(hits: &mut Vec<CodeHit>) {
    let mut seen = BTreeSet::new();
    hits.retain(|hit| seen.insert((hit.instruction_vaddr, hit.pattern.clone())));
}

fn attach_context_asm(
    session: &mut R2Session,
    report: &mut XrefSearchReport,
    context: usize,
    mips: Option<(&[u8], &[ElfProgramHeaderSummary], Endianness)>,
) -> Result<(), String> {
    for target in &mut report.targets {
        for hit in &mut target.code_hits {
            if hit.function_vaddr.is_none()
                && let Some((elf_bytes, program_headers, endianness)) = mips
            {
                hit.function_vaddr = find_enclosing_mips_prologue(
                    elf_bytes,
                    program_headers,
                    endianness,
                    hit.instruction_vaddr,
                );
            }
            let _ = session.ensure_function(hit.instruction_vaddr, hit.function_vaddr)?;
            let asm = session.disasm_window_text(hit.instruction_vaddr, Some((context, 5)))?;
            if !asm.trim().is_empty() {
                hit.context_asm = Some(asm);
            }
        }
    }
    Ok(())
}

fn decode_mips_lui_register(first: u32) -> Option<u32> {
    let lui_opcode = (first >> 26) & 0x3f;
    if lui_opcode != 0x0f {
        return None;
    }
    let rt = (first >> 16) & 0x1f;
    if rt == 0 {
        return None;
    }
    Some(rt)
}

fn decode_mips_load_from_lui(first: u32, second: u32) -> Option<(u64, &'static str)> {
    let rt = decode_mips_lui_register(first)?;

    let second_opcode = (second >> 26) & 0x3f;
    let second_rs = (second >> 21) & 0x1f;
    let second_rt = (second >> 16) & 0x1f;
    if second_rs != rt || second_rt != rt {
        return None;
    }

    let high = (first & 0xffff) << 16;
    let low = second & 0xffff;
    let (target, pattern) = match second_opcode {
        0x0d => ((high | low) as u64, "lui+ori"),
        0x09 => (
            high.wrapping_add((low as i16 as i32) as u32) as u64,
            "lui+addiu",
        ),
        _ => return None,
    };
    Some((target, pattern))
}

fn read_u32(bytes: &[u8], offset: usize, endianness: Endianness) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(match endianness {
        Endianness::Little => u32::from_le_bytes(raw),
        Endianness::Big => u32::from_be_bytes(raw),
    })
}

fn mips_instruction_writes_register(instruction: u32, register: u32) -> bool {
    let opcode = (instruction >> 26) & 0x3f;
    match opcode {
        0x00 => {
            let funct = instruction & 0x3f;
            match funct {
                0x08 | 0x09 => false, // jr/jalr
                _ => ((instruction >> 11) & 0x1f) == register,
            }
        }
        0x02..=0x07 => false,
        0x28..=0x2e => false,
        _ => ((instruction >> 16) & 0x1f) == register,
    }
}

fn mips_register_name(register: u32) -> &'static str {
    match register {
        0 => "zero",
        1 => "at",
        2 => "v0",
        3 => "v1",
        4 => "a0",
        5 => "a1",
        6 => "a2",
        7 => "a3",
        8 => "t0",
        9 => "t1",
        10 => "t2",
        11 => "t3",
        12 => "t4",
        13 => "t5",
        14 => "t6",
        15 => "t7",
        16 => "s0",
        17 => "s1",
        18 => "s2",
        19 => "s3",
        20 => "s4",
        21 => "s5",
        22 => "s6",
        23 => "s7",
        24 => "t8",
        25 => "t9",
        26 => "k0",
        27 => "k1",
        28 => "gp",
        29 => "sp",
        30 => "fp",
        31 => "ra",
        _ => "r?",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TEXT_VADDR: u32 = 0x4280;
    const TEST_GOT_VADDR: u32 = 0x17390;
    const TEST_GP: u32 = 0x1f380;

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

    struct GpFixture {
        bytes: Vec<u8>,
        program_headers: Vec<ElfProgramHeaderSummary>,
        image: ElfImage,
        got: MipsGotTable,
    }

    fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn str_table(names: &[&str]) -> (Vec<u8>, Vec<u32>) {
        let mut bytes = vec![0u8];
        let mut offsets = Vec::with_capacity(names.len());
        for name in names {
            offsets.push(bytes.len() as u32);
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
        }
        (bytes, offsets)
    }

    fn symbol_entry(
        name_offset: u32,
        value: u32,
        size: u32,
        bind: u8,
        sym_type: u8,
        shndx: u16,
    ) -> Vec<u8> {
        let mut entry = vec![0u8; 16];
        put_u32(&mut entry, 0, name_offset);
        put_u32(&mut entry, 4, value);
        put_u32(&mut entry, 8, size);
        entry[12] = (bind << 4) | (sym_type & 0x0f);
        put_u16(&mut entry, 14, shndx);
        entry
    }

    fn build_test_elf(text: Vec<u8>, got_values: &[u32]) -> Vec<u8> {
        let mut got = Vec::with_capacity(got_values.len() * 4);
        for value in got_values {
            got.extend_from_slice(&value.to_le_bytes());
        }

        let local_gotno = u32::try_from(got_values.len().saturating_sub(2)).unwrap_or_default();
        let mut dynamic = Vec::new();
        for (tag, value) in [
            (3u32, TEST_GOT_VADDR),
            (0x7000_000a, local_gotno),
            (0x7000_0013, 1),
            (0x7000_0011, 3),
            (0, 0),
        ] {
            dynamic.extend_from_slice(&tag.to_le_bytes());
            dynamic.extend_from_slice(&value.to_le_bytes());
        }

        let (dynstr, dyn_names) = str_table(&["paracfg_get_ssid", "exec_shell_sync"]);
        let mut dynsym = vec![0u8; 16];
        dynsym.extend_from_slice(&symbol_entry(
            dyn_names[0],
            0,
            0,
            1,
            2,
            symbol_elf::SHN_UNDEF,
        ));
        dynsym.extend_from_slice(&symbol_entry(
            dyn_names[1],
            0,
            0,
            1,
            2,
            symbol_elf::SHN_UNDEF,
        ));

        let (strtab, sym_names) = str_table(&["_gp_disp"]);
        let mut symtab = vec![0u8; 16];
        symtab.extend_from_slice(&symbol_entry(
            sym_names[0],
            TEST_GP,
            0,
            1,
            0,
            symbol_elf::SHN_ABS,
        ));

        let mut sections = vec![
            TestSection {
                name: ".text",
                section_type: 1,
                flags: 0x6,
                addr: TEST_TEXT_VADDR,
                data: text,
                link: 0,
                info: 0,
                entry_size: 0,
            },
            TestSection {
                name: ".got",
                section_type: 1,
                flags: 0x3,
                addr: TEST_GOT_VADDR,
                data: got,
                link: 0,
                info: 0,
                entry_size: 4,
            },
            TestSection {
                name: ".dynamic",
                section_type: symbol_elf::SHT_DYNAMIC,
                flags: 0x3,
                addr: 0x18000,
                data: dynamic,
                link: 5,
                info: 0,
                entry_size: 8,
            },
            TestSection {
                name: ".dynsym",
                section_type: symbol_elf::SHT_DYNSYM,
                flags: 0x2,
                addr: 0x17400,
                data: dynsym,
                link: 5,
                info: 1,
                entry_size: 16,
            },
            TestSection {
                name: ".dynstr",
                section_type: 3,
                flags: 0x2,
                addr: 0x17500,
                data: dynstr,
                link: 0,
                info: 0,
                entry_size: 0,
            },
            TestSection {
                name: ".symtab",
                section_type: symbol_elf::SHT_SYMTAB,
                flags: 0,
                addr: 0,
                data: symtab,
                link: 7,
                info: 1,
                entry_size: 16,
            },
            TestSection {
                name: ".strtab",
                section_type: 3,
                flags: 0,
                addr: 0,
                data: strtab,
                link: 0,
                info: 0,
                entry_size: 0,
            },
        ];

        let mut shstr_bytes = vec![0u8];
        let mut name_offsets = Vec::new();
        for section in &sections {
            name_offsets.push(shstr_bytes.len() as u32);
            shstr_bytes.extend_from_slice(section.name.as_bytes());
            shstr_bytes.push(0);
        }
        let shstr_name_offset = shstr_bytes.len() as u32;
        shstr_bytes.extend_from_slice(b".shstrtab\0");
        name_offsets.push(shstr_name_offset);
        sections.push(TestSection {
            name: ".shstrtab",
            section_type: 3,
            flags: 0,
            addr: 0,
            data: shstr_bytes,
            link: 0,
            info: 0,
            entry_size: 0,
        });

        let phoff = 52usize;
        let phentsize = 32usize;
        let phnum = 1usize;
        let section_count = sections.len() + 1;
        let shstr_index = sections.len();
        let mut offsets = Vec::with_capacity(sections.len());
        let mut cursor = (phoff + phnum * phentsize) as u32;
        for section in &sections {
            cursor = (cursor + 15) & !15;
            offsets.push(cursor);
            cursor = cursor.saturating_add(section.data.len() as u32);
        }
        let shoff = ((cursor + 15) & !15) as usize;
        let total = shoff + 40 * section_count;
        let mut bytes = vec![0u8; total];

        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[6] = 1;
        put_u16(&mut bytes, 16, 3);
        put_u16(&mut bytes, 18, symbol_elf::EM_MIPS);
        put_u32(&mut bytes, 20, 1);
        put_u32(&mut bytes, 24, TEST_TEXT_VADDR);
        put_u32(&mut bytes, 28, phoff as u32);
        put_u32(&mut bytes, 32, shoff as u32);
        put_u16(&mut bytes, 40, 52);
        put_u16(&mut bytes, 42, phentsize as u16);
        put_u16(&mut bytes, 44, phnum as u16);
        put_u16(&mut bytes, 46, 40);
        put_u16(&mut bytes, 48, section_count as u16);
        put_u16(&mut bytes, 50, shstr_index as u16);

        let text_len = sections[0].data.len() as u32;
        put_u32(&mut bytes, phoff, 1);
        put_u32(&mut bytes, phoff + 4, offsets[0]);
        put_u32(&mut bytes, phoff + 8, TEST_TEXT_VADDR);
        put_u32(&mut bytes, phoff + 12, TEST_TEXT_VADDR);
        put_u32(&mut bytes, phoff + 16, text_len);
        put_u32(&mut bytes, phoff + 20, text_len);
        put_u32(&mut bytes, phoff + 24, 5);
        put_u32(&mut bytes, phoff + 28, 0x1000);

        for (index, section) in sections.iter().enumerate() {
            let offset = offsets[index] as usize;
            bytes[offset..offset + section.data.len()].copy_from_slice(&section.data);
        }
        for (index, section) in sections.iter().enumerate() {
            let sh = shoff + (index + 1) * 40;
            put_u32(&mut bytes, sh, name_offsets[index]);
            put_u32(&mut bytes, sh + 4, section.section_type);
            put_u32(&mut bytes, sh + 8, section.flags);
            put_u32(&mut bytes, sh + 12, section.addr);
            put_u32(&mut bytes, sh + 16, offsets[index]);
            put_u32(&mut bytes, sh + 20, section.data.len() as u32);
            put_u32(&mut bytes, sh + 24, section.link);
            put_u32(&mut bytes, sh + 28, section.info);
            put_u32(&mut bytes, sh + 32, 4);
            put_u32(&mut bytes, sh + 36, section.entry_size);
        }
        bytes
    }

    fn build_gp_fixture() -> GpFixture {
        let mut text = vec![0u8; 0x380];
        // MIPS PIC prologue at 0x4280 resolving gp = 0x1f380.
        put_u32(&mut text, 0, 0x3c1c_0002); // lui gp, 2
        put_u32(&mut text, 4, 0x279c_b100); // addiu gp, gp, -0x4f00
        put_u32(&mut text, 8, 0x0399_e021); // addu gp, gp, t9

        // 0x4470: lw a2, -0x7fd8(gp) -> local GOT slot 0x173a8 (value 0).
        put_u32(&mut text, 0x1f0, 0x8f86_8028);
        // 0x4474: lw t9, -0x7fcc(gp) -> imported GOT slot 0x173b4.
        put_u32(&mut text, 0x1f4, 0x8f99_8034);
        // 0x4478: addiu a1, a1, 0
        put_u32(&mut text, 0x1f8, 0x24a5_0000);
        // 0x447c: jalr t9
        put_u32(&mut text, 0x1fc, 0x0320_f809);
        // 0x4480: addiu a2, a2, 0x6964 (delay slot after jalr)
        put_u32(&mut text, 0x200, 0x24c6_6964);
        // 0x4500: lw t9, -0x7fcc(gp) -> paracfg_get_ssid GOT slot.
        put_u32(&mut text, 0x280, 0x8f99_8034);
        // 0x4510: lw v0, -0x7fd0(gp) -> GOT slot 0x173b0 pointing at 0x171c0.
        put_u32(&mut text, 0x290, 0x8f82_8030);

        let got_values = [
            0u32,
            0,
            0,
            0,
            0,
            0,
            0,
            0x1111_1111,
            0x0001_71c0,
            0x0004_1800,
            0x0004_1810,
        ];
        let bytes = build_test_elf(text, &got_values);
        let report = crate::elf_inspect::parse_elf_bytes(&bytes).expect("inspect fixture");
        let image = symbol_elf::parse(bytes.clone()).expect("parse fixture image");
        let gp_info = resolve_mips_gp(&image).expect("resolve gp");
        assert_eq!(gp_info.gp, u64::from(TEST_GP));
        let got = build_got_table(&image, &gp_info).expect("build got table");
        GpFixture {
            bytes,
            program_headers: report.program_headers,
            image,
            got,
        }
    }

    fn fixture_function_index(fixture: &GpFixture) -> FunctionIndex {
        let report = crate::elf_inspect::parse_elf_bytes(&fixture.bytes).expect("inspect fixture");
        assemble_function_index(
            &report,
            &fixture.bytes,
            Some(&fixture.image),
            Endianness::Little,
            true,
            Vec::new(),
        )
    }

    #[test]
    fn mips_pic_gp_addiu_matches_delay_slot_after_jalr() {
        let fixture = build_gp_fixture();
        let functions = fixture_function_index(&fixture);
        let target = ResolvedTarget {
            vaddr: 0x6964,
            label: "0x6964".to_string(),
            symbol: None,
            match_vaddr: Some(0x6964),
        };
        let hits = find_mips_pic_gp_code_hits(
            &fixture.bytes,
            &fixture.program_headers,
            Endianness::Little,
            &functions,
            &fixture.got,
            &target,
        );
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.instruction_vaddr, 0x4480);
        assert_eq!(hit.pattern, "gp-got+addiu");
        assert_eq!(hit.register, "a2");
        assert_eq!(hit.got_slot_vaddr, Some(0x173a8));
        assert_eq!(hit.function_vaddr, Some(0x4280));
        assert_eq!(hit.function_name.as_deref(), Some("fcn.00004280"));
    }

    #[test]
    fn mips_pic_gp_load_matches_imported_symbol_and_direct_got_pointer() {
        let fixture = build_gp_fixture();
        let functions = fixture_function_index(&fixture);

        let symbol_target =
            resolve_symbol_target(Some(&fixture.image), Some(&fixture.got), "paracfg_get_ssid")
                .expect("imported symbol target");
        assert_eq!(symbol_target.vaddr, 0x173b4);
        assert_eq!(symbol_target.label, "sym:paracfg_get_ssid");
        assert_eq!(symbol_target.symbol.as_deref(), Some("paracfg_get_ssid"));
        assert_eq!(symbol_target.match_vaddr, None);

        let symbol_hits = find_mips_pic_gp_code_hits(
            &fixture.bytes,
            &fixture.program_headers,
            Endianness::Little,
            &functions,
            &fixture.got,
            &symbol_target,
        );
        assert!(symbol_hits.iter().any(|hit| {
            hit.instruction_vaddr == 0x4500
                && hit.pattern == "gp-got-load"
                && hit.register == "t9"
                && hit.got_slot_vaddr == Some(0x173b4)
        }));

        let direct_target = ResolvedTarget {
            vaddr: 0x171c0,
            label: "0x171c0".to_string(),
            symbol: None,
            match_vaddr: Some(0x171c0),
        };
        let direct_hits = find_mips_pic_gp_code_hits(
            &fixture.bytes,
            &fixture.program_headers,
            Endianness::Little,
            &functions,
            &fixture.got,
            &direct_target,
        );
        assert!(direct_hits.iter().any(|hit| {
            hit.instruction_vaddr == 0x4510
                && hit.pattern == "gp-got-load"
                && hit.register == "v0"
                && hit.got_slot_vaddr == Some(0x173b0)
        }));

        let missing =
            resolve_symbol_target(Some(&fixture.image), Some(&fixture.got), "missing_symbol");
        assert!(missing.is_err());
        assert!(missing
            .unwrap_err()
            .contains("symbol not found in ELF: missing_symbol"));
    }

    #[test]
    fn mips_pic_prologue_attributes_delay_slot_to_worker_function() {
        let fixture = build_gp_fixture();
        assert_eq!(
            find_enclosing_mips_prologue(
                &fixture.bytes,
                &fixture.program_headers,
                Endianness::Little,
                0x4480,
            ),
            Some(0x4280)
        );
        let index = fixture_function_index(&fixture);
        let function = index.containing(0x4480).expect("attributed function");
        assert_eq!(function.start, 0x4280);
        assert_eq!(function.name.as_deref(), Some("fcn.00004280"));
        assert_eq!(function.end, 0x4600);
    }

    #[test]
    fn raw_mips_pic_string_search_reports_low16_code_hit_and_function_candidate() {
        let mut bytes = vec![0u8; 0x17000];
        bytes[0x169d4..0x169dc].copy_from_slice(b"bootargs");

        // MIPS PIC prologue: lui gp, 2; addiu gp, gp, 0xb8c; addu gp, gp, t9.
        bytes[0x0f24..0x0f28].copy_from_slice(&0x3c1c_0002u32.to_le_bytes());
        bytes[0x0f28..0x0f2c].copy_from_slice(&0x279c_0b8cu32.to_le_bytes());
        bytes[0x0f2c..0x0f30].copy_from_slice(&0x0399_e021u32.to_le_bytes());

        // addiu a0, a0, 0x69d4 references the low half of the raw string offset.
        bytes[0x0f9c..0x0fa0].copy_from_slice(&0x2484_69d4u32.to_le_bytes());

        let report = search_raw(&bytes, "fixture.bin", "mips-pic", 0, None, Some("bootargs"))
            .expect("raw search report");

        assert_eq!(report.architecture, "mips-pic");
        assert_eq!(report.gp, None);
        assert_eq!(report.targets.len(), 1);
        assert_eq!(report.targets[0].vaddr, 0x169d4);
        assert_eq!(report.targets[0].label, "bootargs");
        assert!(report.targets[0].hits.is_empty());
        assert_eq!(report.targets[0].code_hits.len(), 1);
        assert_eq!(report.targets[0].code_hits[0].instruction_vaddr, 0x0f9c);
        assert_eq!(report.targets[0].code_hits[0].function_vaddr, Some(0x0f24));
        assert_eq!(
            report.targets[0].code_hits[0].function_name.as_deref(),
            Some("candidate_mips_pic_0x00000f24")
        );
        assert_eq!(report.targets[0].code_hits[0].register, "a0");
        assert_eq!(report.targets[0].code_hits[0].pattern, "mips-pic-low16");
        assert_eq!(report.targets[0].code_hits[0].got_slot_vaddr, None);
        assert_eq!(report.targets[0].code_hits[0].context_asm, None);
    }

    #[test]
    fn parse_hex_accepts_prefixed_and_bare_values() {
        assert_eq!(parse_hex_value("0x0046a5b0").unwrap(), 0x0046a5b0);
        assert_eq!(parse_hex_value("46a5b0").unwrap(), 0x46a5b0);
    }

    #[test]
    fn parse_hex_rejects_empty_values() {
        assert!(parse_hex_value("").is_err());
        assert!(parse_hex_value("0x").is_err());
    }
}
