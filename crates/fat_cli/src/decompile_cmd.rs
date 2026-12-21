//! Mechanical function decompilation through radare2 and r2ghidra.

use fat_analyze::loader::{resolve_loader_hints, resolve_loader_hints_with_gp, LoaderHints};
use fat_analyze::mips_gp;
use fat_analyze::symbol_elf::{self, ElfImage};
use fat_taint::recon::r2::{R2OpenOptions, R2Session};
use serde::Serialize;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use crate::style::Palette;

type DynResult<T> = Result<T, Box<dyn Error>>;

/// ELF symbol type `STT_FUNC`.
const ELF_STT_FUNC: u8 = 2;

#[derive(Debug, Serialize)]
struct RawDecompileReport {
    schema_version: &'static str,
    binary: String,
    function_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slice_address: Option<String>,
    decompiler: &'static str,
    scripts: Vec<String>,
    loader_hints: LoaderHintReport,
    raw_output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    asm_output: Option<String>,
}

#[derive(Debug, Serialize)]
struct LoaderHintReport {
    arch: Option<String>,
    bits: Option<u32>,
    base: Option<String>,
    family: Option<String>,
    cpu: Option<String>,
    raw_blob: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    gp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gp_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gp_verified_by_prologue: Option<String>,
}

impl LoaderHintReport {
    fn new(hints: &LoaderHints, gp_verified_by_prologue: Option<u64>) -> Self {
        Self {
            arch: hints.arch.clone(),
            bits: hints.bits,
            base: hints.base.map(|value| format!("0x{value:08x}")),
            family: hints.family.clone(),
            cpu: hints.cpu.clone(),
            raw_blob: hints.is_raw_blob,
            gp: hints.gp.map(|value| format!("0x{value:x}")),
            gp_source: hints.gp_source.clone(),
            gp_verified_by_prologue: gp_verified_by_prologue.map(|addr| format!("0x{addr:x}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpMode {
    Auto,
    Off,
    Explicit(u64),
}

pub(crate) fn parse_gp_mode(raw: Option<&str>) -> DynResult<GpMode> {
    let Some(raw) = raw else {
        return Ok(GpMode::Auto);
    };
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "auto" => Ok(GpMode::Auto),
        "off" | "none" => Ok(GpMode::Off),
        _ => {
            let parsed = if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                trimmed.parse::<u64>()
            };
            parsed
                .map(GpMode::Explicit)
                .map_err(|_| invalid_gp_error(raw))
        }
    }
}

fn invalid_gp_error(raw: &str) -> Box<dyn Error> {
    format!("invalid --gp value '{raw}' (expected auto, off, or 0x-prefixed hex)").into()
}

#[derive(Debug)]
pub struct DecompileRequest<'a> {
    pub file: &'a Path,
    pub function: Option<&'a str>,
    pub at: Option<&'a str>,
    pub before: Option<usize>,
    pub after: Option<usize>,
    pub asm: bool,
    pub both: bool,
    pub gp: Option<&'a str>,
    pub arch: Option<&'a str>,
    pub base: Option<&'a str>,
    pub family: Option<&'a str>,
    pub scripts: &'a [PathBuf],
    pub output_dir: Option<&'a Path>,
    pub no_save: bool,
    pub json: bool,
    pub context_depth: usize,
}

pub fn run_request(req: &DecompileRequest<'_>) -> DynResult<()> {
    if !req.file.is_file() {
        return Err(format!("file not found: {}", req.file.display()).into());
    }
    validate_scripts(req.scripts)?;
    if req.function.is_none() && req.at.is_none() {
        return Err("either --function or --at is required".into());
    }
    // Multi-level callee context expansion is not implemented; keep the CLI field read.
    let _ = req.context_depth;
    let image = symbol_elf::read(req.file).ok();

    let gp_mode = parse_gp_mode(req.gp)?;
    let user_base = parse_base_address(req.base)?;
    let (auto_gp, explicit_gp) = match gp_mode {
        GpMode::Auto => (true, None),
        GpMode::Off => (false, None),
        GpMode::Explicit(value) => (false, Some(value)),
    };
    let loader_hints = resolve_loader_hints_with_gp(
        req.file,
        req.arch,
        user_base,
        req.family,
        auto_gp,
        explicit_gp,
    )
    .map_err(|error| -> Box<dyn Error> { error.into() })?;

    let mut session = R2Session::open(req.file, Some(&r2_open_options(&loader_hints)))
        .map_err(|error| -> Box<dyn Error> { error.into() })?;
    session.analyze()?;
    apply_scripts(&mut session, req.scripts)?;

    let (function_addr, function_symbol) = match req.function {
        Some(raw) => {
            let (addr, symbol) =
                resolve_target_address_in(image.as_ref(), raw, Some(&mut session))?;
            (Some(addr), symbol)
        }
        None => (None, None),
    };
    let (at_addr, at_symbol) = match req.at {
        Some(raw) => {
            let (addr, symbol) =
                resolve_target_address_in(image.as_ref(), raw, Some(&mut session))?;
            (Some(addr), symbol)
        }
        None => (None, None),
    };

    let target_addr = function_addr
        .or(at_addr)
        .ok_or("either --function or --at is required")?;
    let slice_addr = at_addr.unwrap_or(target_addr);
    let symbol_name = function_symbol.or(at_symbol);

    let window = disasm_window(at_addr.is_some(), req.before, req.after);
    let need_asm = req.asm || req.both;
    let need_pdg = !req.asm || req.both;

    let decompile_entry = if function_addr.is_some() {
        function_addr
    } else if need_pdg {
        Some(enclosing_function_entry(
            &mut session,
            image.as_ref(),
            slice_addr,
            None,
        )?)
    } else {
        None
    };

    let asm_text = if need_asm {
        Some(session.disasm_window_text(slice_addr, window)?)
    } else {
        None
    };

    let raw_output = if need_pdg {
        let pdg_target = decompile_entry.unwrap_or(slice_addr);
        let output = session.decompile(pdg_target)?;
        ensure_pseudocode_at(pdg_target, &output)?;
        output
    } else {
        String::new()
    };
    session.close();

    let verification_entry = decompile_entry.or_else(|| {
        image
            .as_ref()
            .and_then(|image| find_enclosing_mips_prologue_or_symbol_in(image, target_addr))
    });
    let gp_verified_by_prologue = loader_hints.gp.and_then(|gp| {
        let image = image.as_ref()?;
        if !image.is_mips() {
            return None;
        }
        let entry = verification_entry?;
        let verified = mips_gp::verify_gp_from_prologue(image, entry)?;
        (verified == gp).then_some(entry)
    });

    // Keep the decompiled entry distinct from the instruction selected by --at.
    let entry = verification_entry.unwrap_or(target_addr);
    let address_text = format!("0x{entry:08x}");
    let symbol_name = symbol_name.or_else(|| {
        image
            .as_ref()
            .and_then(|image| elf_symbol_name_at(image, entry))
    });
    let binary = req
        .file
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let raw_path = if !req.no_save && !raw_output.is_empty() {
        let out_dir = req
            .output_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("fat-decompile-output"));
        fs::create_dir_all(&out_dir)?;
        let raw_path = out_dir.join(format!("{binary}_{address_text}.raw.c"));
        fs::write(&raw_path, &raw_output)?;
        Some(raw_path)
    } else {
        None
    };

    if req.json {
        let report = RawDecompileReport {
            schema_version: "fat-decompile-raw/v1",
            binary,
            function_address: address_text,
            symbol_name,
            slice_address: at_addr.map(|addr| format!("0x{addr:08x}")),
            decompiler: if need_pdg { "r2ghidra" } else { "radare2" },
            scripts: req
                .scripts
                .iter()
                .map(|script| script.display().to_string())
                .collect(),
            loader_hints: LoaderHintReport::new(&loader_hints, gp_verified_by_prologue),
            raw_output,
            asm_output: asm_text,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let stderr_pal = Palette::stderr();
        let mut heading_target = format!("{}:{address_text}", req.file.display());
        if let Some(symbol) = symbol_name.as_deref() {
            heading_target.push_str(&format!(" ({symbol})"));
        }
        if let Some(gp) = loader_hints.gp {
            let source = loader_hints.gp_source.as_deref().unwrap_or("unknown");
            heading_target.push_str(&format!(" [gp=0x{gp:x} ({source})]"));
        }
        eprintln!(
            "{} {}",
            stderr_pal.heading("fat decompile"),
            stderr_pal.info(heading_target)
        );
        if let Some(path) = raw_path.as_ref() {
            eprintln!("raw output: {}", path.display());
        }

        let stdout_pal = Palette::stdout();
        if req.both {
            let asm = asm_text.as_deref().unwrap_or_default();
            print_section_header("Disassembly", &stdout_pal);
            print_verbatim(asm);
            println!();
            print_section_header("Pseudocode", &stdout_pal);
            println!("{}", highlight_c_pseudocode(&raw_output, &stdout_pal));
        } else if req.asm {
            print_verbatim(asm_text.as_deref().unwrap_or_default());
        } else {
            println!("{}", highlight_c_pseudocode(&raw_output, &stdout_pal));
        }
    }
    Ok(())
}

pub(crate) fn disasm_window(
    anchored: bool,
    before: Option<usize>,
    after: Option<usize>,
) -> Option<(usize, usize)> {
    if anchored {
        Some((before.unwrap_or(8), after.unwrap_or(8)))
    } else if before.is_some() || after.is_some() {
        Some((before.unwrap_or(0), after.unwrap_or(16)))
    } else {
        None
    }
}

fn print_verbatim(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}

fn print_section_header(title: &str, palette: &Palette) {
    let width = crate::report::terminal_width();
    let title_width = crate::terminal_text::display_width(title);
    if title_width + 3 <= width {
        println!(
            "{} {}",
            palette.heading(title),
            palette.muted("─".repeat(width - title_width - 1))
        );
    } else {
        println!("{}", palette.heading(title));
    }
}

pub(crate) fn enclosing_function_entry(
    session: &mut R2Session,
    image: Option<&ElfImage>,
    addr: u64,
    fallback: Option<u64>,
) -> DynResult<u64> {
    let fallback = fallback
        .or_else(|| image.and_then(|image| find_enclosing_mips_prologue_or_symbol_in(image, addr)));
    let entry = session
        .ensure_function(addr, fallback)?
        .map(|info| info.address)
        .or(fallback)
        .unwrap_or(addr);
    Ok(entry)
}

pub(crate) fn raw_decompile_to_string(
    file: &Path,
    function_addr: &str,
    arch: Option<&str>,
    base: Option<&str>,
    family: Option<&str>,
    context_depth: usize,
) -> DynResult<String> {
    if !file.is_file() {
        return Err(format!("file not found: {}", file.display()).into());
    }
    let address = parse_hex_address(function_addr)?;
    let user_base = parse_base_address(base)?;
    let loader_hints = resolve_loader_hints(file, arch, user_base, family)
        .map_err(|error| -> Box<dyn Error> { error.into() })?;
    decompile_function(file, address, context_depth, &loader_hints, &[])
}

fn decompile_function(
    file: &Path,
    address: u64,
    _context_depth: usize,
    loader_hints: &LoaderHints,
    scripts: &[PathBuf],
) -> DynResult<String> {
    let mut session = R2Session::open(file, Some(&r2_open_options(loader_hints)))
        .map_err(|error| -> Box<dyn Error> { error.into() })?;
    session.analyze()?;
    apply_scripts(&mut session, scripts)?;
    let output = session.decompile(address)?;
    session.close();

    ensure_pseudocode_at(address, &output)?;
    Ok(output)
}

fn r2_open_options(hints: &LoaderHints) -> R2OpenOptions {
    R2OpenOptions {
        arch: hints.arch.clone(),
        bits: hints.bits,
        base: hints.base,
        cpu: hints.cpu.clone(),
        gp: hints.gp,
    }
}

pub(crate) fn ensure_pseudocode(output: &str) -> DynResult<()> {
    let output = output.trim();
    if output.is_empty() {
        return Err(
            "r2ghidra produced no output; ensure r2ghidra is installed and provide explicit loader hints for raw firmware"
                .into(),
        );
    }
    if output.starts_with("ERROR:")
        || output
            .lines()
            .any(|line| line.trim_start().starts_with("ERROR:"))
        || output.contains("r2pm -ci r2ghidra")
    {
        return Err(format!("r2ghidra could not decompile function: {output}").into());
    }
    Ok(())
}

fn ensure_pseudocode_at(address: u64, output: &str) -> DynResult<()> {
    match ensure_pseudocode(output) {
        Ok(()) => Ok(()),
        Err(error) => Err(format!("{error} (function at {address:#x})").into()),
    }
}

fn validate_scripts(scripts: &[PathBuf]) -> DynResult<()> {
    for script in scripts {
        if !script.is_file() {
            return Err(format!("script not found: {}", script.display()).into());
        }
    }
    Ok(())
}

/// Apply user-authored r2 commands after analysis, so renames (`afn`,
/// `afvn`) and comments (`CC`) reach the decompiler. r2 executes scripts
/// line by line; doing the same here keeps line numbers in failures and
/// supports paths containing spaces without quoting them into `.`.
pub(crate) fn apply_scripts(session: &mut R2Session, scripts: &[PathBuf]) -> DynResult<()> {
    for script in scripts {
        let source = fs::read_to_string(script)
            .map_err(|error| format!("failed to read script {}: {error}", script.display()))?;
        for (index, line) in source.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let output = session
                .cmd(line)
                .map_err(|error| format!("{}:{}: {error}", script.display(), index + 1))?;
            if output.trim_start().starts_with("ERROR:") {
                return Err(
                    format!("{}:{}: {}", script.display(), index + 1, output.trim()).into(),
                );
            }
        }
    }
    Ok(())
}

/// Resolve a `--function`/`--at` target from a hex address or symbol name.
///
/// Explicit `0x`-prefixed values are parsed as hex; otherwise ELF symbol tables
/// are consulted first (so symbol names such as `paracfg_get_ssid` resolve),
/// then bare hex (`440b3c`), and finally a single r2 flag name when a
/// session is available. A resolved address may carry a symbol name.
pub(crate) fn resolve_target_address_in(
    image: Option<&ElfImage>,
    raw: &str,
    session: Option<&mut R2Session>,
) -> DynResult<(u64, Option<String>)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("unknown function or invalid address: ".into());
    }

    if raw.starts_with("0x") || raw.starts_with("0X") {
        let addr = parse_hex_address(raw)?;
        let symbol = image.and_then(|image| elf_symbol_name_at(image, addr));
        return Ok((addr, symbol));
    }

    if let Some(image) = image
        && let Some(entry) = symbol_elf::find_symbol_address(image, raw)
        && entry.shndx != symbol_elf::SHN_UNDEF as u32
    {
        return Ok((entry.value, Some(entry.name)));
    }

    if let Ok(addr) = parse_hex_address(raw) {
        let symbol = image.and_then(|image| elf_symbol_name_at(image, addr));
        return Ok((addr, symbol));
    }

    if let Some(session) = session {
        let candidates = [
            raw.to_string(),
            format!("sym.{raw}"),
            format!("sym.imp.{raw}"),
        ];
        for candidate in candidates {
            if let Ok(addr) = session.eval_u64(&candidate)
                && addr != 0
            {
                let symbol = image.and_then(|image| elf_symbol_name_at(image, addr));
                return Ok((addr, symbol));
            }
        }
    }

    Err(format!("unknown function or invalid address: {raw}").into())
}

fn elf_symbol_name_at(image: &ElfImage, addr: u64) -> Option<String> {
    let mut best: Option<((bool, bool, bool), String)> = None;
    for entry in symbol_elf::read_symbols(image) {
        if entry.shndx == symbol_elf::SHN_UNDEF as u32 || entry.value != addr {
            continue;
        }
        let is_func = entry.sym_type == ELF_STT_FUNC;
        let is_global = entry.bind != 0;
        let rank = (is_func && is_global, is_func, !entry.is_dynsym);
        let replace = match &best {
            None => true,
            Some((best_rank, _)) => rank > *best_rank,
        };
        if replace {
            best = Some((rank, entry.name));
        }
    }
    best.map(|(_, name)| name)
}

fn find_enclosing_mips_prologue_or_symbol_in(image: &ElfImage, addr: u64) -> Option<u64> {
    let mut covering: Option<u64> = None;
    for entry in symbol_elf::read_symbols(image) {
        if entry.shndx == symbol_elf::SHN_UNDEF as u32 || entry.value == 0 {
            continue;
        }
        let in_executable_section = image
            .section(entry.shndx)
            .is_some_and(|section| section.flags & symbol_elf::SHF_EXECINSTR != 0);
        if !in_executable_section {
            continue;
        }
        if entry.value == addr && entry.sym_type == ELF_STT_FUNC {
            return Some(entry.value);
        }
        if entry.size > 0
            && addr >= entry.value
            && addr < entry.value.saturating_add(entry.size)
            && covering.is_none_or(|best| entry.value > best)
        {
            covering = Some(entry.value);
        }
    }
    if let Some(value) = covering {
        return Some(value);
    }

    if !image.is_mips() || image.is_64 {
        return None;
    }
    let section = symbol_elf::section_for_vaddr(image, addr)?;
    if section.flags & symbol_elf::SHF_EXECINSTR == 0
        || section.section_type == symbol_elf::SHT_NOBITS
    {
        return None;
    }
    let section_start = section.addr;
    let section_end = section.addr.saturating_add(section.size);
    if addr < section_start || addr >= section_end {
        return None;
    }
    let section_offset = usize::try_from(section.offset).ok()?;
    let expected_gp = mips_gp::resolve_mips_gp(image).map(|info| info.gp);
    let mut candidate = section_start + ((addr - section_start) / 4) * 4;
    loop {
        let relative = usize::try_from(candidate - section_start).ok()?;
        if let Some(offset) = section_offset.checked_add(relative)
            && let Ok(word) = symbol_elf::read_u32(&image.bytes, offset, image.little)
            && (word >> 16) == 0x3c1c
            && let Some(gp) = mips_gp::verify_gp_from_prologue(image, candidate)
            && expected_gp.is_none_or(|expected| expected == gp)
        {
            return Some(candidate);
        }
        if candidate < section_start + 4 {
            break;
        }
        candidate -= 4;
    }
    None
}

fn parse_hex_address(raw: &str) -> DynResult<u64> {
    let value = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u64::from_str_radix(value, 16).map_err(|_| format!("invalid function address: {raw}").into())
}

fn parse_base_address(base: Option<&str>) -> DynResult<Option<u32>> {
    let Some(base) = base else {
        return Ok(None);
    };
    if let Some(hex) = base.strip_prefix("0x").or_else(|| base.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map(Some)
            .map_err(|_| invalid_base_error(base))
    } else {
        base.parse::<u32>()
            .map(Some)
            .map_err(|_| invalid_base_error(base))
    }
}

fn invalid_base_error(base: &str) -> Box<dyn Error> {
    format!("invalid --base value '{base}' (expected decimal or 0x-prefixed hex)").into()
}

/// Colorize r2ghidra C pseudocode for terminal display. The source text is
/// preserved byte-for-byte between ANSI sequences, and styling is disabled
/// (returning the input unchanged) when stdout is not a terminal.
fn highlight_c_pseudocode(source: &str, pal: &Palette) -> String {
    if !pal.enabled() {
        return source.to_string();
    }

    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push('\n');
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = source[i..].find('\n').map_or(len, |offset| i + offset);
            out.push_str(&pal.muted(&source[i..end]));
            i = end;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = source[i + 2..]
                .find("*/")
                .map_or(len, |offset| i + 2 + offset + 2);
            out.push_str(&pal.muted(&source[i..end]));
            i = end;
            continue;
        }
        if b == b'#' && at_line_start(source, i) {
            let end = source[i..].find('\n').map_or(len, |offset| i + offset);
            out.push_str(&highlight_preprocessor_line(&source[i..end], pal));
            i = end;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            let mut j = i + 1;
            while j < len {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(len);
                    continue;
                }
                if bytes[j] == quote {
                    j += 1;
                    break;
                }
                if bytes[j] == b'\n' {
                    break;
                }
                j += 1;
            }
            out.push_str(&pal.good(&source[i..j]));
            i = j;
            continue;
        }
        if b.is_ascii_digit() {
            let mut j = i;
            if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                j = i + 2;
                while j < len && (bytes[j].is_ascii_hexdigit() || bytes[j] == b'_') {
                    j += 1;
                }
            } else {
                while j < len && (bytes[j].is_ascii_digit() || bytes[j] == b'_') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'.') && bytes.get(j + 1).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                    while j < len && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                }
            }
            while j < len && matches!(bytes[j], b'u' | b'U' | b'l' | b'L' | b'f' | b'F') {
                j += 1;
            }
            out.push_str(&pal.accent(&source[i..j]));
            i = j;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let mut j = i;
            loop {
                while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'.')
                    && bytes
                        .get(j + 1)
                        .is_some_and(|next| next.is_ascii_alphabetic() || *next == b'_')
                {
                    j += 1;
                } else {
                    break;
                }
            }
            let ident = &source[i..j];
            let mut k = j;
            while k < len && matches!(bytes[k], b' ' | b'\t') {
                k += 1;
            }
            let next = bytes.get(k).copied();
            let styled = if is_c_keyword(ident) {
                Some(pal.key(ident))
            } else if is_c_type(ident) {
                Some(pal.info(ident))
            } else if next == Some(b'(') {
                Some(pal.code(ident))
            } else if bytes.get(j) == Some(&b':') && bytes.get(j + 1) != Some(&b':') {
                Some(pal.warn(ident))
            } else {
                None
            };
            match styled {
                Some(text) => out.push_str(&text),
                None => out.push_str(ident),
            }
            i = j;
            continue;
        }
        let char_len = source[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&source[i..i + char_len]);
        i += char_len;
    }

    out
}

fn at_line_start(source: &str, index: usize) -> bool {
    source[..index]
        .rsplit('\n')
        .next()
        .is_some_and(|prefix| prefix.chars().all(|c| c == ' ' || c == '\t'))
}

fn highlight_preprocessor_line(line: &str, pal: &Palette) -> String {
    let mut out = String::new();
    let hash = line.find('#').unwrap_or(0);
    out.push_str(&line[..hash]);
    out.push_str(&pal.warn("#"));
    let after = &line[hash + 1..];
    let leading = after.len() - after.trim_start().len();
    out.push_str(&after[..leading]);
    let rest = &after[leading..];
    let directive_end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    out.push_str(&pal.warn(&rest[..directive_end]));
    let tail = &rest[directive_end..];
    let target_start = tail.find(['<', '"']);
    if let Some(start) = target_start {
        let closer = if tail[start..].starts_with('<') {
            '>'
        } else {
            '"'
        };
        if let Some(rel_end) = tail[start + 1..].find(closer) {
            let end = start + 1 + rel_end + 1;
            out.push_str(&tail[..start]);
            out.push_str(&pal.good(&tail[start..end]));
            out.push_str(&tail[end..]);
            return out;
        }
    }
    out.push_str(tail);
    out
}

fn is_c_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "auto"
            | "break"
            | "case"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "else"
            | "enum"
            | "extern"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "register"
            | "restrict"
            | "return"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "volatile"
            | "while"
            | "NULL"
            | "true"
            | "false"
    )
}

fn is_c_type(ident: &str) -> bool {
    matches!(
        ident,
        "bool"
            | "_Bool"
            | "char"
            | "signed"
            | "unsigned"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "void"
            | "byte"
            | "sbyte"
            | "uchar"
            | "ushort"
            | "uint"
            | "ulong"
            | "word"
            | "dword"
            | "qword"
            | "code"
            | "size_t"
            | "ssize_t"
            | "intptr_t"
            | "uintptr_t"
            | "FILE"
    ) || ident.ends_with("_t")
        || ident
            .strip_prefix("undefined")
            .is_some_and(|suffix| suffix.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use fat_taint::recon::r2::build_spawn_args;

    use super::*;

    #[test]
    fn parses_function_addresses() {
        assert_eq!(parse_hex_address("0x440b3c").unwrap(), 0x440b3c);
        assert_eq!(parse_hex_address("440b3c").unwrap(), 0x440b3c);
        assert!(parse_hex_address("not-hex").is_err());
    }

    #[test]
    fn parses_base_addresses() {
        assert_eq!(
            parse_base_address(Some("0x08000000")).unwrap(),
            Some(0x0800_0000)
        );
        assert_eq!(
            parse_base_address(Some("134217728")).unwrap(),
            Some(0x0800_0000)
        );
        assert!(parse_base_address(Some("invalid")).is_err());
    }

    #[test]
    fn raw_blob_spawn_args_include_loader_hints() {
        let hints = LoaderHints {
            arch: Some("arm".to_string()),
            bits: Some(16),
            base: Some(0x0800_0000),
            family: Some("example-mcu".to_string()),
            cpu: Some("cortex".to_string()),
            is_raw_blob: true,
            gp: None,
            gp_source: None,
        };
        let args = build_spawn_args(Some(&r2_open_options(&hints)));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(args.windows(2).any(|pair| pair == ["-a", "arm"]));
        assert!(args.windows(2).any(|pair| pair == ["-b", "16"]));
        assert!(args.windows(2).any(|pair| pair == ["-m", "0x08000000"]));
        assert!(!args.iter().any(|arg| arg.starts_with("anal.gp=")));
    }

    #[test]
    fn spawn_args_pass_gp_when_resolved() {
        let hints = LoaderHints {
            arch: Some("mips".to_string()),
            bits: Some(32),
            gp: Some(0x1f380),
            gp_source: Some("symbol_gp_disp".to_string()),
            ..Default::default()
        };
        let args = build_spawn_args(Some(&r2_open_options(&hints)));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-e", "anal.gp=0x1f380"]));
    }

    #[test]
    fn parses_gp_modes() {
        assert_eq!(parse_gp_mode(None).unwrap(), GpMode::Auto);
        assert_eq!(parse_gp_mode(Some("auto")).unwrap(), GpMode::Auto);
        assert_eq!(parse_gp_mode(Some("off")).unwrap(), GpMode::Off);
        assert_eq!(parse_gp_mode(Some("none")).unwrap(), GpMode::Off);
        assert_eq!(
            parse_gp_mode(Some("0x1f380")).unwrap(),
            GpMode::Explicit(0x1f380)
        );
        assert_eq!(
            parse_gp_mode(Some("127872")).unwrap(),
            GpMode::Explicit(127872)
        );
        let error = parse_gp_mode(Some("bogus")).unwrap_err().to_string();
        assert!(error.contains("invalid --gp value 'bogus'"), "{error}");
        assert!(
            error.contains("expected auto, off, or 0x-prefixed hex"),
            "{error}"
        );
    }

    #[test]
    fn loader_hint_report_omits_absent_gp_fields() {
        let hints = LoaderHints {
            arch: Some("mips".to_string()),
            bits: Some(32),
            ..Default::default()
        };
        let report = LoaderHintReport::new(&hints, None);
        let value = serde_json::to_value(&report).unwrap();
        assert!(value.get("gp").is_none());
        assert!(value.get("gp_source").is_none());
        assert!(value.get("gp_verified_by_prologue").is_none());
    }

    #[test]
    fn loader_hint_report_serializes_gp_provenance() {
        let hints = LoaderHints {
            arch: Some("mips".to_string()),
            bits: Some(32),
            gp: Some(0x1f380),
            gp_source: Some("symbol_gp_disp".to_string()),
            ..Default::default()
        };
        let report = LoaderHintReport::new(&hints, None);
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["gp"], "0x1f380");
        assert_eq!(value["gp_source"], "symbol_gp_disp");
        assert!(value.get("gp_verified_by_prologue").is_none());

        let verified_report = LoaderHintReport::new(&hints, Some(0x4160));
        let verified_report_value = serde_json::to_value(&verified_report).unwrap();
        assert_eq!(verified_report_value["gp_verified_by_prologue"], "0x4160");

        let verified = LoaderHintReport {
            arch: Some("mips".to_string()),
            bits: Some(32),
            base: None,
            family: None,
            cpu: None,
            raw_blob: false,
            gp: Some("0x1f380".to_string()),
            gp_source: Some("symbol_gp_disp".to_string()),
            gp_verified_by_prologue: Some("0x4160".to_string()),
        };
        let verified_value = serde_json::to_value(&verified).unwrap();
        assert_eq!(verified_value["gp_verified_by_prologue"], "0x4160");
    }

    #[test]
    fn resolves_bare_hex_and_reports_unknown_targets() {
        assert_eq!(
            resolve_target_address_in(None, "440b3c", None).unwrap(),
            (0x440b3c, None)
        );
        assert_eq!(
            resolve_target_address_in(None, "0x41a8", None).unwrap(),
            (0x41a8, None)
        );
        let error = resolve_target_address_in(None, "not-a-target", None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unknown function or invalid address: not-a-target"),
            "{error}"
        );
    }

    #[test]
    fn rejects_missing_decompile_script() {
        let missing = std::env::temp_dir().join(format!(
            "fat-missing-decompile-script-{}.r2",
            std::process::id()
        ));
        let error = validate_scripts(&[missing]).unwrap_err().to_string();
        assert!(error.contains("script not found"), "{error}");
    }

    #[test]
    fn rejects_r2ghidra_install_hint_as_pseudocode() {
        let error = ensure_pseudocode("You need to install the plugin with r2pm -ci r2ghidra\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("could not decompile"), "{error}");
        assert!(ensure_pseudocode("undefined4 alarm_update(void) {}").is_ok());
        let empty = ensure_pseudocode("  \n").unwrap_err().to_string();
        assert!(empty.contains("no output"), "{empty}");
        let line_error =
            ensure_pseudocode("undefined4 f(void) {\nERROR: r2ghidra failed\n}").unwrap_err();
        assert!(line_error.to_string().contains("could not decompile"));
    }

    #[test]
    fn highlight_preserves_source_and_styles_tokens() {
        let source = "\
undefined4 sym.cpld_start_update(int32_t arg1)
{
    // comment
    uint32_t value = 0x1d20;
    uchar buffer [32];
    /* block
       comment */
    memset(buffer, 0, sizeof(buffer));
    value = value + 1;
    iVar1 = arg1 ? iVar2 : 0;
code_r0x00001e2c:
    return value;
}
";
        assert_eq!(
            highlight_c_pseudocode(source, &Palette::forced(false)),
            source
        );
        let pal = Palette::forced(true);
        let styled = highlight_c_pseudocode(source, &pal);
        assert!(styled.contains("\u{1b}["), "expected ANSI styling");
        assert_eq!(crate::style::strip_ansi(&styled), source);
        for expected in [
            pal.info("undefined4"),
            pal.info("int32_t"),
            pal.key("return"),
            pal.muted("// comment"),
            pal.muted("/* block\n       comment */"),
            pal.accent("0x1d20"),
            pal.code("memset"),
            pal.warn("code_r0x00001e2c"),
        ] {
            assert!(
                expected.starts_with('\u{1b}'),
                "test fixture should produce ANSI"
            );
            assert!(styled.contains(&expected), "missing styled {expected:?}");
        }
        assert!(!styled.contains(&pal.warn("iVar2")));
        assert!(styled.contains(" iVar2 :"), "ternary operand stays plain");
    }

    #[test]
    fn highlight_handles_preprocessor_and_escaped_literals() {
        let source = "#include <stdio.h>\n    const char *s = \"a\\\"b\";\n    char c = '\\n';\n";
        let pal = Palette::forced(true);
        let styled = highlight_c_pseudocode(source, &pal);
        assert_eq!(crate::style::strip_ansi(&styled), source);
        assert!(styled.contains(&pal.warn("#")));
        assert!(styled.contains(&pal.warn("include")));
        assert!(styled.contains(&pal.good("<stdio.h>")));
        assert!(styled.contains(&pal.good("\"a\\\"b\"")));
        assert!(styled.contains(&pal.good("'\\n'")));
    }

    #[test]
    fn accepts_existing_decompile_script() {
        let path = std::env::temp_dir().join(format!(
            "fat-existing-decompile-script-{}.r2",
            std::process::id()
        ));
        fs::write(
            &path,
            "# rename policy entry\nafn alarm_update @ 0x4200abd0\n",
        )
        .unwrap();
        validate_scripts(std::slice::from_ref(&path)).unwrap();
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_zero_length_window_still_selects_the_anchor() {
        assert_eq!(disasm_window(true, Some(0), Some(0)), Some((0, 0)));
        assert_eq!(disasm_window(true, Some(2), Some(0)), Some((2, 0)));
        assert_eq!(disasm_window(false, None, None), None);
        assert_eq!(disasm_window(true, None, None), Some((8, 8)));
    }
}
