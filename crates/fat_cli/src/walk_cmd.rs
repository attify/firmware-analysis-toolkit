//! Declarative multi-step investigation runner (`fat walk`).
//!
//! Executes an ordered YAML or JSON spec over one or more binaries. Steps that
//! need radare2 share a pooled [`R2Session`] keyed by `(binary, effective_gp)`,
//! while steps without a session (`gp`, `symbol`, `resolve`, and `xref` without
//! context) avoid r2. String lookup uses the separate rabin2 utility.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use fat_analyze::mips_gp;
use fat_analyze::symbol_elf::{self, ElfImage, SHN_UNDEF};
use fat_taint::recon::r2::{R2OpenOptions, R2Session};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::decompile_cmd::{
    apply_scripts, disasm_window, enclosing_function_entry, ensure_pseudocode, parse_gp_mode,
    resolve_target_address_in, GpMode,
};
use crate::report::Report;
use crate::resolve_cmd::{self, ReadMode};
use crate::schema_versions::WALK_REPORT_V1;
use crate::terminal_text::{escape_controls, file_label};
use crate::xref_search_cmd::{self, XrefSearchOptions};

pub type DynResult<T> = Result<T, Box<dyn Error>>;

const WALK_SPEC_VERSION: u32 = 1;

fn default_spec_version() -> u32 {
    WALK_SPEC_VERSION
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalkSpec {
    #[serde(default = "default_spec_version")]
    pub version: u32,
    #[serde(default)]
    pub base_dir: Option<PathBuf>,
    pub steps: Vec<WalkStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WalkOp {
    Gp,
    Symbol,
    Resolve,
    Xref,
    Asm,
    Decompile,
    Both,
}

impl WalkOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            WalkOp::Gp => "gp",
            WalkOp::Symbol => "symbol",
            WalkOp::Resolve => "resolve",
            WalkOp::Xref => "xref",
            WalkOp::Asm => "asm",
            WalkOp::Decompile => "decompile",
            WalkOp::Both => "both",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalkStep {
    pub id: String,
    pub file: PathBuf,
    pub op: WalkOp,
    #[serde(default)]
    pub gp: Option<String>,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub at: Option<String>,
    #[serde(default)]
    pub before: Option<usize>,
    #[serde(default)]
    pub after: Option<usize>,
    #[serde(default)]
    pub expr: Option<String>,
    #[serde(default)]
    pub read: Option<ReadMode>,
    #[serde(default)]
    pub len: Option<usize>,
    #[serde(default)]
    pub vaddr: Option<String>,
    #[serde(default)]
    pub string: Option<String>,
    #[serde(default)]
    pub context: Option<usize>,
    #[serde(default)]
    pub scan: Option<String>,
    #[serde(default)]
    pub scripts: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepResult {
    pub id: String,
    pub op: WalkOp,
    pub file: String,
    pub summary: String,
    pub output: String,
    pub data: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pseudocode: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalkCheckFailure {
    pub step_id: String,
    pub check: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalkCheckSummary {
    pub passed: bool,
    pub checked_steps: usize,
    pub failures: Vec<WalkCheckFailure>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalkReport {
    pub schema_version: &'static str,
    pub spec: String,
    pub sessions_opened: usize,
    pub steps: Vec<StepResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<WalkCheckSummary>,
}

/// Parse a walk spec, accepting JSON when the text starts with `{` and YAML
/// otherwise.
fn parse_spec_text(text: &str) -> Result<WalkSpec, String> {
    if text.trim_start().starts_with('{') {
        serde_json::from_str(text).map_err(|error| format!("invalid JSON walk spec: {error}"))
    } else {
        serde_yaml::from_str(text).map_err(|error| format!("invalid YAML walk spec: {error}"))
    }
}

fn load_spec(spec_path: &Path) -> Result<WalkSpec, String> {
    let text = fs::read_to_string(spec_path)
        .map_err(|error| format!("cannot read walk spec {}: {error}", spec_path.display()))?;
    let mut spec = parse_spec_text(&text)?;
    validate_spec(&mut spec, spec_path)?;
    Ok(spec)
}

fn validate_spec(spec: &mut WalkSpec, spec_path: &Path) -> Result<(), String> {
    if spec.version != WALK_SPEC_VERSION {
        return Err(format!(
            "unsupported walk spec version {} (expected {})",
            spec.version, WALK_SPEC_VERSION
        ));
    }
    if spec.steps.is_empty() {
        return Err("walk spec must define at least one step".to_string());
    }

    let spec_dir = spec_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_dir = match spec.base_dir.take() {
        Some(dir) if dir.is_absolute() => dir,
        Some(dir) => spec_dir.join(dir),
        None => spec_dir.to_path_buf(),
    };
    spec.base_dir = Some(base_dir.clone());

    let mut seen_ids = BTreeSet::new();
    for (index, step) in spec.steps.iter_mut().enumerate() {
        if step.id.trim().is_empty() {
            return Err(format!("walk step {} has an empty id", index + 1));
        }
        if !seen_ids.insert(step.id.clone()) {
            return Err(format!("duplicate walk step id: {}", step.id));
        }
        if step.op == WalkOp::Xref
            && [
                step.vaddr.is_some(),
                step.string.is_some(),
                step.symbol.is_some(),
            ]
            .into_iter()
            .filter(|present| *present)
            .count()
                != 1
        {
            return Err(format!(
                "walk step '{}' requires exactly one of vaddr, string, or symbol",
                step.id
            ));
        }
        if step.gp.is_some()
            && !matches!(
                step.op,
                WalkOp::Resolve | WalkOp::Asm | WalkOp::Both | WalkOp::Decompile
            )
        {
            return Err(format!(
                "walk step '{}' does not support a gp override",
                step.id
            ));
        }
        step.file = resolve_against(&base_dir, &step.file);
        step.scripts = step
            .scripts
            .drain(..)
            .map(|script| resolve_against(&base_dir, &script))
            .collect();
    }
    Ok(())
}

fn resolve_against(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

type SessionKey = (PathBuf, Option<u64>);

/// Pool of live radare2 sessions keyed by `(canonical binary path, effective gp)`.
struct SessionPool {
    sessions: BTreeMap<SessionKey, R2Session>,
    opened: usize,
}

impl SessionPool {
    fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            opened: 0,
        }
    }

    fn opened(&self) -> usize {
        self.opened
    }

    /// Borrow the pooled session for `(path, gp)`, spawning and analyzing it on
    /// first use.
    fn session(&mut self, path: &Path, gp: Option<u64>) -> Result<&mut R2Session, String> {
        let key = (canonical_key(path), gp);
        if !self.sessions.contains_key(&key) {
            let options = R2OpenOptions {
                gp,
                ..Default::default()
            };
            let mut session = R2Session::open(path, Some(&options))?;
            session.analyze()?;
            self.opened += 1;
            self.sessions.insert(key.clone(), session);
        }
        self.sessions
            .get_mut(&key)
            .ok_or_else(|| format!("r2 session for {} is missing from pool", path.display()))
    }
}

fn canonical_key(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn effective_gp(step: &WalkStep, file: &Path) -> DynResult<Option<u64>> {
    let mode = parse_gp_mode(step.gp.as_deref())?;
    Ok(match mode {
        GpMode::Auto => mips_gp::resolve_mips_gp_file(file)
            .map_err(|error| format!("failed to resolve gp for {}: {error}", file.display()))?
            .map(|info| info.gp),
        GpMode::Off => None,
        GpMode::Explicit(value) => Some(value),
    })
}

fn execute_step(step: &WalkStep, pool: &mut SessionPool) -> DynResult<StepResult> {
    let file = step.file.clone();
    if !file.is_file() {
        return Err(format!("file not found: {}", file.display()).into());
    }
    match step.op {
        WalkOp::Gp => execute_gp(step, &file),
        WalkOp::Symbol => execute_symbol(step, &file),
        WalkOp::Resolve => execute_resolve(step, &file),
        WalkOp::Xref => execute_xref(step, &file, pool),
        WalkOp::Asm | WalkOp::Decompile | WalkOp::Both => execute_r2_step(step, &file, pool),
    }
}

fn step_result(
    step: &WalkStep,
    file: &Path,
    summary: String,
    output: String,
    data: Value,
) -> StepResult {
    StepResult {
        id: step.id.clone(),
        op: step.op,
        file: file.display().to_string(),
        summary,
        output,
        data,
        asm: None,
        pseudocode: None,
    }
}

fn parse_hex_optional(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn resolve_pure_address(image: &ElfImage, raw: &str) -> Option<u64> {
    if let Some(entry) = symbol_elf::find_symbol_address(image, raw)
        && entry.shndx != SHN_UNDEF as u32
        && entry.value != 0
    {
        return Some(entry.value);
    }
    parse_hex_optional(raw)
}

fn resolve_prologue_check(
    step: &WalkStep,
    image: &ElfImage,
) -> DynResult<Option<(u64, Option<u64>)>> {
    let Some(raw) = step.at.as_deref().or(step.symbol.as_deref()) else {
        return Ok(None);
    };
    let address = resolve_pure_address(image, raw)
        .ok_or_else(|| format!("cannot resolve prologue address '{raw}'"))?;
    Ok(Some((
        address,
        mips_gp::verify_gp_from_prologue(image, address),
    )))
}

fn execute_gp(step: &WalkStep, file: &Path) -> DynResult<StepResult> {
    let image = symbol_elf::read(file)
        .map_err(|error| format!("failed to read ELF {}: {error}", file.display()))?;
    let info = mips_gp::resolve_mips_gp(&image);
    let prologue = resolve_prologue_check(step, &image)?;

    let mut data = match &info {
        Some(info) => serde_json::to_value(info)?,
        None => json!({ "gp": Value::Null }),
    };
    if let Some((address, gp)) = prologue
        && let Some(object) = data.as_object_mut()
    {
        object.insert(
            "prologue_address".to_string(),
            json!(format!("0x{address:08x}")),
        );
        object.insert(
            "prologue_gp".to_string(),
            match gp {
                Some(value) => json!(format!("0x{value:x}")),
                None => Value::Null,
            },
        );
    }

    let (summary, mut lines) = match &info {
        Some(info) => {
            let summary = format!("gp=0x{:x} source={}", info.gp, info.source.as_str());
            let mut lines = Vec::new();
            if let Some(got) = info.got_vaddr {
                lines.push(format!("got=0x{got:x}"));
            }
            if let Some(size) = info.got_size {
                lines.push(format!("got_size=0x{size:x}"));
            }
            if let Some(local_gotno) = info.local_gotno {
                lines.push(format!("local_gotno={local_gotno}"));
            }
            if let Some(gotsym) = info.gotsym {
                lines.push(format!("gotsym={gotsym}"));
            }
            if let Some(symtabno) = info.symtabno {
                lines.push(format!("symtabno={symtabno}"));
            }
            if let Some(address) = info.verified_by_prologue {
                lines.push(format!("verified_by_prologue=0x{address:08x}"));
            }
            (summary, lines)
        }
        None => (
            "gp=none".to_string(),
            vec!["reason=no MIPS32 gp metadata resolved".to_string()],
        ),
    };
    if let Some((address, gp)) = prologue {
        lines.push(match gp {
            Some(value) => format!("prologue @ 0x{address:08x}: gp=0x{value:x}"),
            None => format!("prologue @ 0x{address:08x}: no MIPS PIC prologue"),
        });
    }

    Ok(step_result(step, file, summary, lines.join("\n"), data))
}

fn execute_symbol(step: &WalkStep, file: &Path) -> DynResult<StepResult> {
    let symbol = step
        .symbol
        .as_deref()
        .ok_or_else(|| "op 'symbol' requires 'symbol'".to_string())?;
    let image = symbol_elf::read(file)
        .map_err(|error| format!("failed to read ELF {}: {error}", file.display()))?;
    let entry = symbol_elf::find_symbol_address(&image, symbol)
        .ok_or_else(|| format!("symbol '{symbol}' not found in {}", file.display()))?;
    let defined = entry.shndx != SHN_UNDEF as u32;
    let section = if defined {
        image
            .section(entry.shndx)
            .map(|section| section.name.clone())
            .filter(|name| !name.is_empty())
    } else {
        None
    };
    let got_slot = if !defined {
        mips_gp::resolve_mips_gp(&image)
            .as_ref()
            .and_then(|info| mips_gp::build_got_table(&image, info))
            .and_then(|table| table.symbol_got_slot(&entry.name))
    } else {
        None
    };

    let address_text = defined.then(|| format!("0x{:08x}", entry.value));
    let got_slot_text = got_slot.map(|slot| format!("0x{slot:08x}"));
    let data = json!({
        "name": &entry.name,
        "defined": defined,
        "value": entry.value,
        "address": address_text,
        "size": entry.size,
        "section": section,
        "got_slot": got_slot_text,
        "is_dynsym": entry.is_dynsym,
        "sym_type": entry.sym_type,
        "bind": entry.bind,
    });

    let mut lines = vec![format!("symbol={}", entry.name)];
    match &address_text {
        Some(address) => lines.push(format!("address={address}")),
        None => lines.push("address=undefined".to_string()),
    }
    lines.push(format!("size=0x{:x} ({})", entry.size, entry.size));
    if let Some(section) = &section {
        lines.push(format!("section={section}"));
    }
    if let Some(slot) = &got_slot_text {
        lines.push(format!("got_slot={slot}"));
    }
    let summary = match (&address_text, &got_slot_text) {
        (Some(address), _) => format!("{} @ {address}", entry.name),
        (None, Some(slot)) => format!("{} -> got {slot}", entry.name),
        (None, None) => format!("{} (undefined)", entry.name),
    };

    Ok(step_result(step, file, summary, lines.join("\n"), data))
}

fn execute_resolve(step: &WalkStep, file: &Path) -> DynResult<StepResult> {
    let expr = step
        .expr
        .as_deref()
        .ok_or_else(|| "op 'resolve' requires 'expr'".to_string())?;
    let report = resolve_cmd::evaluate(
        file,
        expr,
        step.read.unwrap_or(ReadMode::Auto),
        step.len.unwrap_or(32),
        step.gp.as_deref(),
    )?;
    let data = serde_json::to_value(&report)?;
    let summary = format!("0x{:x}", report.value);

    let mut lines = vec![
        format!("expr={}", report.expr),
        format!("value=0x{:x} ({})", report.value, report.value),
    ];
    if let Some(gp) = &report.gp {
        let source = report.gp_source.as_deref().unwrap_or("unknown");
        lines.push(format!("gp={gp} source={source}"));
    }
    if let Some(section) = &report.section {
        match &report.region {
            Some(region) => lines.push(format!("section={section} region={region}")),
            None => lines.push(format!("section={section}")),
        }
    }
    if let Some(offset) = &report.file_offset {
        lines.push(format!("file_offset={offset}"));
    }
    if let Some(symbol) = &report.symbol {
        lines.push(format!("symbol={symbol}"));
    }
    if let Some(read) = data.get("read").filter(|value| !value.is_null()) {
        if let Some(mode) = read.get("mode").and_then(Value::as_str) {
            lines.push(format!("read_mode={mode}"));
        }
        for (key, label) in [
            ("cstring", "read_cstring"),
            ("hex_bytes", "read_bytes"),
            ("ascii_preview", "read_ascii"),
            ("u32_value", "read_u32"),
            ("u64_value", "read_u64"),
        ] {
            if let Some(value) = read.get(key).and_then(Value::as_str) {
                lines.push(format!("{label}={value}"));
            }
        }
        if let Some(deref) = read.get("deref").filter(|value| !value.is_null()) {
            if let Some(value) = deref.get("value").and_then(Value::as_str) {
                lines.push(format!("deref={value}"));
            }
            if let Some(section) = deref.get("section").and_then(Value::as_str) {
                lines.push(format!("deref_section={section}"));
            }
            if let Some(symbol) = deref.get("symbol").and_then(Value::as_str) {
                lines.push(format!("deref_symbol={symbol}"));
            }
            if let Some(cstring) = deref.get("cstring").and_then(Value::as_str) {
                lines.push(format!("deref_cstring={cstring}"));
            }
        }
    }

    Ok(step_result(step, file, summary, lines.join("\n"), data))
}

fn execute_xref(step: &WalkStep, file: &Path, pool: &mut SessionPool) -> DynResult<StepResult> {
    let context = step.context.unwrap_or(0);
    let options = XrefSearchOptions {
        vaddr: step.vaddr.as_deref(),
        string_pattern: step.string.as_deref(),
        symbol: step.symbol.as_deref(),
        scan_filter: step.scan.as_deref().unwrap_or("non-executable"),
        context,
    };
    let report = if context > 0 {
        let gp = effective_gp(step, file)?;
        let session = pool
            .session(file, gp)
            .map_err(|error| format!("cannot open r2 session for {}: {error}", file.display()))?;
        xref_search_cmd::search_with_options_and_session(file, &options, Some(session))?
    } else {
        xref_search_cmd::search_with_options_and_session(file, &options, None)?
    };
    let data = serde_json::to_value(&report)?;
    let (summary, output) = render_xref_summary_and_output(&data);
    Ok(step_result(step, file, summary, output, data))
}

fn render_xref_summary_and_output(data: &Value) -> (String, String) {
    let targets = data
        .get("targets")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut lines = Vec::new();
    let mut code_hits = 0usize;
    let mut first_code_address = None;

    for target in targets {
        let vaddr = target.get("vaddr").and_then(Value::as_u64).unwrap_or(0);
        let label = target.get("label").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("target=0x{vaddr:08x} label={label}"));

        if let Some(hits) = target.get("hits").and_then(Value::as_array) {
            for hit in hits {
                let file_offset = hit.get("file_offset").and_then(Value::as_u64).unwrap_or(0);
                let hit_vaddr = hit.get("vaddr").and_then(Value::as_u64).unwrap_or(0);
                let segment = hit
                    .get("segment_index")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                lines.push(format!(
                    "pointer_hit=0x{file_offset:08x} vaddr=0x{hit_vaddr:08x} segment=LOAD{segment}"
                ));
            }
        }

        if let Some(hits) = target.get("code_hits").and_then(Value::as_array) {
            for hit in hits {
                code_hits += 1;
                let address = hit
                    .get("instruction_vaddr")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let register = hit.get("register").and_then(Value::as_str).unwrap_or("");
                let pattern = hit.get("pattern").and_then(Value::as_str).unwrap_or("");
                let mut line =
                    format!("code_hit=0x{address:08x} pattern={pattern} register={register}");
                if let Some(function_vaddr) = hit.get("function_vaddr").and_then(Value::as_u64) {
                    line.push_str(&format!(" function=0x{function_vaddr:08x}"));
                }
                if let Some(function_name) = hit.get("function_name").and_then(Value::as_str) {
                    line.push_str(&format!(" function_name={function_name}"));
                }
                if let Some(got_slot) = hit.get("got_slot_vaddr").and_then(Value::as_u64) {
                    line.push_str(&format!(" got_slot=0x{got_slot:08x}"));
                }
                first_code_address.get_or_insert(address);
                lines.push(line);

                if let Some(context_asm) = hit.get("context_asm").and_then(Value::as_str) {
                    let trimmed = context_asm.trim_end();
                    if !trimmed.is_empty() {
                        lines.push("context:".to_string());
                        lines.extend(trimmed.lines().map(str::to_string));
                    }
                }
            }
        }
    }

    if lines.is_empty() {
        lines.push("no xref results".to_string());
    }

    let mut summary = format!(
        "{} target{} · {} code hit{}",
        targets.len(),
        if targets.len() == 1 { "" } else { "s" },
        code_hits,
        if code_hits == 1 { "" } else { "s" }
    );
    if let Some(address) = first_code_address {
        summary.push_str(&format!(" · first=0x{address:08x}"));
    }
    (summary, lines.join("\n"))
}

fn execute_r2_step(step: &WalkStep, file: &Path, pool: &mut SessionPool) -> DynResult<StepResult> {
    let gp = effective_gp(step, file)?;
    let session = pool
        .session(file, gp)
        .map_err(|error| format!("cannot open r2 session for {}: {error}", file.display()))?;
    apply_scripts(session, &step.scripts)?;

    let image = symbol_elf::read(file).ok();
    let (address, fallback_entry) = resolve_r2_target(image.as_ref(), session, step)?;

    let wants_asm = matches!(step.op, WalkOp::Asm | WalkOp::Both);
    let wants_decompile = matches!(step.op, WalkOp::Decompile | WalkOp::Both);
    let window = disasm_window(step.at.is_some(), step.before, step.after);
    let (before, after) = window.unwrap_or_default();
    let whole_function_asm = wants_asm && window.is_none();
    let mut asm_text = None;
    let mut pseudocode = None;
    let mut function_entry = fallback_entry;

    if wants_decompile || whole_function_asm {
        function_entry = Some(enclosing_function_entry(
            session,
            image.as_ref(),
            address,
            fallback_entry,
        )?);
    }

    if wants_asm {
        let disasm_addr = if whole_function_asm {
            function_entry.unwrap_or(address)
        } else {
            address
        };
        let text = session
            .disasm_window_text(disasm_addr, window)
            .map_err(|error| format!("disassembly failed at 0x{disasm_addr:08x}: {error}"))?;
        asm_text = Some(text.trim().to_string());
    }

    if wants_decompile {
        let entry = function_entry.unwrap_or(address);
        let code = session.decompile(entry)?;
        let trimmed = code.trim().to_string();
        ensure_pseudocode(&trimmed)
            .map_err(|error| format!("{error} (function at 0x{entry:08x})"))?;
        pseudocode = Some(trimmed);
        function_entry = Some(entry);
    }

    let asm_body = asm_text.as_deref().unwrap_or("");
    let pseudo_body = pseudocode.as_deref().unwrap_or("");
    let (summary, lines) = if wants_asm && wants_decompile {
        let entry = function_entry.unwrap_or(address);
        (
            format!("asm+pseudocode @ 0x{entry:08x}"),
            vec![
                format!("function=0x{entry:08x}"),
                "asm:".to_string(),
                asm_body.to_string(),
                "pseudocode:".to_string(),
                pseudo_body.to_string(),
            ],
        )
    } else if wants_asm {
        (
            format!("asm @ 0x{address:08x}"),
            vec![format!("disasm @ 0x{address:08x}"), asm_body.to_string()],
        )
    } else {
        let entry = function_entry.unwrap_or(address);
        (
            format!("pseudocode @ 0x{entry:08x}"),
            vec![format!("function=0x{entry:08x}"), pseudo_body.to_string()],
        )
    };

    let data = json!({
        "address": format!("0x{address:08x}"),
        "function_entry": function_entry.map(|entry| format!("0x{entry:08x}")),
        "gp": gp.map(|value| format!("0x{value:x}")),
        "before": before,
        "after": after,
    });

    let mut result = step_result(step, file, summary, lines.join("\n"), data);
    result.asm = asm_text;
    result.pseudocode = pseudocode;
    Ok(result)
}

fn resolve_r2_target(
    image: Option<&ElfImage>,
    session: &mut R2Session,
    step: &WalkStep,
) -> DynResult<(u64, Option<u64>)> {
    let raw = step
        .at
        .as_deref()
        .or(step.symbol.as_deref())
        .ok_or_else(|| format!("op '{}' requires 'symbol' or 'at'", step.op.as_str()))?;
    let (address, _symbol) = resolve_target_address_in(image, raw, Some(session))?;
    let fallback_entry = if step.at.is_some() {
        match step.symbol.as_deref() {
            Some(symbol) => Some(resolve_target_address_in(image, symbol, Some(session))?.0),
            None => None,
        }
    } else {
        None
    };
    Ok((address, fallback_entry))
}

fn execute_walk(
    spec_path: &Path,
    check_path: Option<&Path>,
    allow_scripts: bool,
) -> DynResult<WalkReport> {
    let spec = load_spec(spec_path)?;
    if !allow_scripts && let Some(step) = spec.steps.iter().find(|step| !step.scripts.is_empty()) {
        return Err(format!("walk step '{}' requests r2 commands. Review the scripts and pass --allow-scripts only for trusted files", step.id).into());
    }
    let mut pool = SessionPool::new();
    let mut steps = Vec::with_capacity(spec.steps.len());
    for step in &spec.steps {
        let result = execute_step(step, &mut pool)
            .map_err(|error| format!("walk step '{}' failed: {error}", step.id))?;
        steps.push(result);
    }

    let mut report = WalkReport {
        schema_version: WALK_REPORT_V1,
        spec: spec_path.display().to_string(),
        sessions_opened: pool.opened(),
        steps,
        check: None,
    };
    if let Some(check_path) = check_path {
        report.check = Some(evaluate_pins(&report, check_path)?);
    }
    Ok(report)
}

/// Execute a walk spec, print the report (JSON or text), and fail if `--check`
/// pins drifted.
pub fn run(
    spec_path: &Path,
    check_path: Option<&Path>,
    allow_scripts: bool,
    json: bool,
) -> DynResult<()> {
    let report = execute_walk(spec_path, check_path, allow_scripts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", render_walk_report(&report));
    }
    if let Some(check) = &report.check
        && !check.passed
    {
        let failing_steps = check
            .failures
            .iter()
            .map(|failure| failure.step_id.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        return Err(format!(
            "walk pin check failed: {} failure{} across {} of {} pinned step{}",
            check.failures.len(),
            if check.failures.len() == 1 { "" } else { "s" },
            failing_steps,
            check.checked_steps,
            if check.checked_steps == 1 { "" } else { "s" }
        )
        .into());
    }
    Ok(())
}

fn render_walk_report(report: &WalkReport) -> String {
    let mut view = Report::new(&format!(
        "Walk · {}",
        escape_controls(file_label(&report.spec))
    ));
    view.kv("Spec", escape_controls(&report.spec));
    view.kv("Steps", report.steps.len().to_string());
    view.kv("r2 sessions opened", report.sessions_opened.to_string());

    let total = report.steps.len();
    for (index, step) in report.steps.iter().enumerate() {
        view.section(&format!(
            "[{}/{}] {} · {} · {}",
            index + 1,
            total,
            escape_controls(&step.id),
            step.op.as_str(),
            escape_controls(file_label(&step.file))
        ));
        if !step.summary.is_empty() {
            view.kv("Summary", escape_controls(&step.summary));
        }
        if !step.output.is_empty() {
            for line in step.output.lines() {
                view.raw_line(escape_controls(line));
            }
        }
    }

    if let Some(check) = &report.check {
        view.section("Pin check");
        view.kv("Result", if check.passed { "PASS" } else { "FAIL" });
        let failing_steps = check
            .failures
            .iter()
            .map(|failure| failure.step_id.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        let passed_steps = check.checked_steps.saturating_sub(failing_steps);
        view.kv(
            "Steps",
            format!(
                "{} passed · {} failed ({} pinned)",
                passed_steps, failing_steps, check.checked_steps
            ),
        );
        view.kv(
            "Failures",
            format!(
                "{} check{}",
                check.failures.len(),
                if check.failures.len() == 1 { "" } else { "s" }
            ),
        );
        for failure in &check.failures {
            view.raw_line(format!(
                "  FAIL [{}] {}: {}",
                failure.step_id, failure.check, failure.detail
            ));
        }
    }

    view.finish()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepAssertion {
    #[serde(default)]
    equals: Option<String>,
    #[serde(default)]
    contains: Vec<String>,
    #[serde(default)]
    not_contains: Vec<String>,
}

fn evaluate_pins(report: &WalkReport, pins_path: &Path) -> DynResult<WalkCheckSummary> {
    let text = fs::read_to_string(pins_path)
        .map_err(|error| format!("cannot read pin file {}: {error}", pins_path.display()))?;
    let pins: Value = serde_json::from_str(&text)
        .map_err(|error| format!("invalid pin file JSON {}: {error}", pins_path.display()))?;
    evaluate_pins_value(report, &pins)
}

fn evaluate_pins_value(report: &WalkReport, pins: &Value) -> DynResult<WalkCheckSummary> {
    let Some(object) = pins.as_object() else {
        return Err("pin file must be a JSON object".into());
    };
    if let Some(schema) = object.get("schema_version") {
        if schema.as_str() != Some(WALK_REPORT_V1) {
            return Err(format!(
                "unsupported pin snapshot schema_version {schema} (expected {WALK_REPORT_V1})"
            )
            .into());
        }
        if !object.get("steps").is_some_and(Value::is_array) {
            return Err("walk-report/v1 pin snapshot must contain a 'steps' array".into());
        }
    }
    match object.get("steps") {
        Some(Value::Array(steps)) if !steps.is_empty() => {
            let mut ids = BTreeSet::new();
            for step in steps {
                let id = step["id"]
                    .as_str()
                    .filter(|id| !id.trim().is_empty())
                    .ok_or("snapshot step requires a non-empty string id")?;
                if !ids.insert(id) {
                    return Err(format!("duplicate snapshot step id: {id}").into());
                }
                if !step["op"].is_string()
                    || !step["summary"].is_string()
                    || !step["output"].is_string()
                    || !step["data"].is_object()
                {
                    return Err(format!(
                        "snapshot step '{id}' requires op, summary, output, and data"
                    )
                    .into());
                }
            }
            Ok(check_snapshot_pins(report, steps))
        }
        Some(Value::Object(steps)) if !steps.is_empty() => Ok(check_assertion_pins(report, steps)),
        _ => Err("pin file must contain a non-empty steps array or assertions object".into()),
    }
}

fn check_snapshot_pins(report: &WalkReport, pinned_steps: &[Value]) -> WalkCheckSummary {
    let mut failures = Vec::new();
    for pin_object in pinned_steps {
        let id = pin_object["id"].as_str().unwrap_or_default().to_string();
        let Some(actual) = report
            .steps
            .iter()
            .find(|step| step.id.as_str() == id.as_str())
        else {
            failures.push(WalkCheckFailure {
                step_id: id,
                check: "missing_step".to_string(),
                detail: "pinned step is not present in the walk report".to_string(),
                expected: None,
                actual: None,
            });
            continue;
        };

        for (field, actual_text) in [
            ("op", Some(actual.op.as_str())),
            ("summary", Some(actual.summary.as_str())),
            ("output", Some(actual.output.as_str())),
            ("asm", actual.asm.as_deref()),
            ("pseudocode", actual.pseudocode.as_deref()),
        ] {
            let expected = pin_object
                .get(field)
                .map(|value| value.as_str().unwrap_or("<invalid>"));
            let expected_normalized = expected.map(normalize_block);
            let actual_normalized = actual_text.map(normalize_block);
            if expected_normalized != actual_normalized {
                let expected = expected_normalized.as_deref().unwrap_or("<absent>");
                let actual = actual_normalized.as_deref().unwrap_or("<absent>");
                failures.push(WalkCheckFailure {
                    step_id: id.clone(),
                    check: field.to_string(),
                    detail: describe_text_diff(field, expected, actual),
                    expected: Some(truncate(expected, 240)),
                    actual: Some(truncate(actual, 240)),
                });
            }
        }

        if let Some(expected_data) = pin_object.get("data") {
            let expected_normalized = normalize_data_paths(expected_data.clone());
            let actual_normalized = normalize_data_paths(actual.data.clone());
            if expected_normalized != actual_normalized {
                let expected_text = serde_json::to_string(&expected_normalized).unwrap_or_default();
                let actual_text = serde_json::to_string(&actual_normalized).unwrap_or_default();
                failures.push(WalkCheckFailure {
                    step_id: id.clone(),
                    check: "data".to_string(),
                    detail: format!(
                        "data differs: expected {}, actual {}",
                        truncate(&expected_text, 160),
                        truncate(&actual_text, 160)
                    ),
                    expected: Some(truncate(&expected_text, 240)),
                    actual: Some(truncate(&actual_text, 240)),
                });
            }
        }
    }

    WalkCheckSummary {
        passed: failures.is_empty(),
        checked_steps: pinned_steps.len(),
        failures,
    }
}

fn check_assertion_pins(
    report: &WalkReport,
    steps: &serde_json::Map<String, Value>,
) -> WalkCheckSummary {
    let mut failures = Vec::new();
    for (id, assertion_value) in steps {
        let assertion: StepAssertion = match serde_json::from_value(assertion_value.clone()) {
            Ok(assertion) => assertion,
            Err(error) => {
                failures.push(WalkCheckFailure {
                    step_id: id.clone(),
                    check: "pin_format".to_string(),
                    detail: format!("invalid assertion for step '{id}': {error}"),
                    expected: None,
                    actual: None,
                });
                continue;
            }
        };
        let Some(actual) = report
            .steps
            .iter()
            .find(|step| step.id.as_str() == id.as_str())
        else {
            failures.push(WalkCheckFailure {
                step_id: id.clone(),
                check: "missing_step".to_string(),
                detail: format!("pinned step '{id}' is not present in the walk report"),
                expected: None,
                actual: None,
            });
            continue;
        };
        if (assertion.equals.is_none()
            && assertion.contains.is_empty()
            && assertion.not_contains.is_empty())
            || assertion
                .contains
                .iter()
                .chain(&assertion.not_contains)
                .any(String::is_empty)
        {
            failures.push(WalkCheckFailure {
                step_id: id.clone(),
                check: "pin_format".to_string(),
                detail: "supply equals or at least one non-empty contains or not_contains pattern"
                    .to_string(),
                expected: None,
                actual: None,
            });
            continue;
        }
        let searchable = searchable_text(actual);

        if let Some(expected) = &assertion.equals {
            let expected_trimmed = expected.trim();
            let summary_matches = actual.summary.trim() == expected_trimmed;
            let output_matches = actual.output.trim() == expected_trimmed;
            if !summary_matches && !output_matches {
                let first_output_line = actual.output.trim().lines().next().unwrap_or("");
                failures.push(WalkCheckFailure {
                    step_id: id.clone(),
                    check: "equals".to_string(),
                    detail: format!(
                        "expected '{}', summary was '{}' and output was '{}'",
                        truncate(expected_trimmed, 120),
                        truncate(actual.summary.trim(), 120),
                        truncate(first_output_line, 120)
                    ),
                    expected: Some(expected_trimmed.to_string()),
                    actual: Some(truncate(actual.summary.trim(), 240)),
                });
            }
        }

        for needle in &assertion.contains {
            if !searchable.contains(needle.as_str()) {
                failures.push(WalkCheckFailure {
                    step_id: id.clone(),
                    check: "contains".to_string(),
                    detail: format!("missing substring {needle:?}"),
                    expected: Some(needle.clone()),
                    actual: None,
                });
            }
        }

        for needle in &assertion.not_contains {
            if searchable.contains(needle.as_str()) {
                failures.push(WalkCheckFailure {
                    step_id: id.clone(),
                    check: "not_contains".to_string(),
                    detail: format!("unexpected substring {needle:?}"),
                    expected: Some(needle.clone()),
                    actual: None,
                });
            }
        }
    }

    WalkCheckSummary {
        passed: failures.is_empty(),
        checked_steps: steps.len(),
        failures,
    }
}

fn searchable_text(step: &StepResult) -> String {
    let data_text = serde_json::to_string(&step.data).unwrap_or_default();
    format!("{}\n{}\n{data_text}", step.summary, step.output)
}

fn normalize_block(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = normalized.lines().map(str::trim_end).collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

fn normalize_data_paths(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut normalized = serde_json::Map::new();
            for (key, child) in map {
                if matches!(key.as_str(), "file" | "spec" | "binary") {
                    continue;
                }
                normalized.insert(key, normalize_data_paths(child));
            }
            Value::Object(normalized)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(normalize_data_paths).collect()),
        other => other,
    }
}

fn describe_text_diff(label: &str, expected: &str, actual: &str) -> String {
    let expected_lines: Vec<&str> = expected.lines().collect();
    let actual_lines: Vec<&str> = actual.lines().collect();
    let line_count = expected_lines.len().max(actual_lines.len());
    for index in 0..line_count {
        let expected_line = expected_lines.get(index).copied().unwrap_or("");
        let actual_line = actual_lines.get(index).copied().unwrap_or("");
        if expected_line != actual_line {
            return format!(
                "{label} differs at line {}: expected {:?}, actual {:?}",
                index + 1,
                truncate(expected_line, 120),
                truncate(actual_line, 120)
            );
        }
    }
    format!(
        "{label} differs: expected {:?}, actual {:?}",
        truncate(expected, 120),
        truncate(actual, 120)
    )
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut truncated: String = text.chars().take(keep).collect();
    truncated.push_str("...");
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    const EM_MIPS: u16 = 8;
    const SHT_SYMTAB: u32 = 2;
    const SHT_DYNAMIC: u32 = 6;
    const SHT_DYNSYM: u32 = 11;
    const SHF_WRITE: u32 = 0x1;
    const SHF_ALLOC: u32 = 0x2;
    const SHF_EXECINSTR: u32 = 0x4;
    const SHN_ABS: u16 = 0xfff1;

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

    fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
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

    fn dynamic_entries(entries: &[(u32, u32)]) -> Vec<u8> {
        let mut data = Vec::with_capacity(entries.len() * 8);
        for (tag, value) in entries {
            let mut entry = [0u8; 8];
            put_u32(&mut entry, 0, *tag);
            put_u32(&mut entry, 4, *value);
            data.extend_from_slice(&entry);
        }
        data
    }

    fn assemble_elf(sections: Vec<TestSection>) -> Vec<u8> {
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
        bytes[5] = 1;
        bytes[6] = 1;
        put_u16(&mut bytes, 16, 3);
        put_u16(&mut bytes, 18, EM_MIPS);
        put_u32(&mut bytes, 20, 1);
        put_u32(&mut bytes, 32, shoff);
        put_u16(&mut bytes, 40, 52);
        put_u16(&mut bytes, 42, 32);
        put_u16(&mut bytes, 46, 40);
        put_u16(&mut bytes, 48, section_count as u16);
        put_u16(&mut bytes, 50, shstr_index as u16);

        for (index, section) in all.iter().enumerate() {
            let offset = offsets[index] as usize;
            bytes[offset..offset + section.data.len()].copy_from_slice(&section.data);
        }
        for (index, section) in all.iter().enumerate() {
            let sh = shoff as usize + (index + 1) * 40;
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

    fn build_mips_fixture() -> Vec<u8> {
        let mut text = vec![0u8; 0x40];
        put_u32(&mut text, 0, 0x3c1c_0002); // lui gp, 2
        put_u32(&mut text, 4, 0x279c_b220); // addiu gp, gp, -0x4de0
        put_u32(&mut text, 8, 0x0399_e021); // addu gp, gp, t9

        let mut got = Vec::with_capacity(16);
        for value in [0u32, 0x0001_0000, 0x0041_8000, 0x0041_8100] {
            let mut word = [0u8; 4];
            put_u32(&mut word, 0, value);
            got.extend_from_slice(&word);
        }

        let dynamic = dynamic_entries(&[
            (3, 0x17390),
            (0x7000_000a, 2),
            (0x7000_0013, 1),
            (0x7000_0011, 3),
            (0, 0),
        ]);

        let mut dynstr = StrTab::new();
        let paracfg_name = dynstr.add("paracfg_get_ssid");
        let exec_name = dynstr.add("exec_shell_sync");
        let mut dynsym = Vec::new();
        dynsym.extend_from_slice(&[0u8; 16]);
        dynsym.extend_from_slice(&symbol_entry(paracfg_name, 0, 0, 1, 2, SHN_UNDEF));
        dynsym.extend_from_slice(&symbol_entry(exec_name, 0, 0, 1, 2, SHN_UNDEF));

        let mut strtab = StrTab::new();
        let gp_disp_name = strtab.add("_gp_disp");
        let set_ssid_name = strtab.add("set_ssid_and_connect_to_network");
        let mut symtab = Vec::new();
        symtab.extend_from_slice(&[0u8; 16]);
        symtab.extend_from_slice(&symbol_entry(gp_disp_name, 0x1f380, 0, 1, 0, SHN_ABS));
        symtab.extend_from_slice(&symbol_entry(set_ssid_name, 0x4160, 0x40, 1, 2, 1));

        let sections = vec![
            TestSection {
                name: ".text",
                section_type: 1,
                flags: SHF_ALLOC | SHF_EXECINSTR,
                addr: 0x4160,
                data: text,
                link: 0,
                info: 0,
                entry_size: 0,
            },
            TestSection {
                name: ".got",
                section_type: 1,
                flags: SHF_ALLOC | SHF_WRITE,
                addr: 0x17390,
                data: got,
                link: 0,
                info: 0,
                entry_size: 4,
            },
            TestSection {
                name: ".dynamic",
                section_type: SHT_DYNAMIC,
                flags: SHF_ALLOC | SHF_WRITE,
                addr: 0x18000,
                data: dynamic,
                link: 5,
                info: 0,
                entry_size: 8,
            },
            TestSection {
                name: ".dynsym",
                section_type: SHT_DYNSYM,
                flags: SHF_ALLOC,
                addr: 0x17400,
                data: dynsym,
                link: 5,
                info: 1,
                entry_size: 16,
            },
            TestSection {
                name: ".dynstr",
                section_type: 3,
                flags: SHF_ALLOC,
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
                info: 1,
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
        assemble_elf(sections)
    }

    const PURE_RUST_SPEC_BODY: &str = "\
version: 1
steps:
  - id: platform_gp
    file: libtest.so
    op: gp
  - id: connect_sym
    file: libtest.so
    op: symbol
    symbol: set_ssid_and_connect_to_network
  - id: gp_math
    file: libtest.so
    op: resolve
    expr: \"0x20000-0x4de0+0x4160\"
    read: \"none\"
";

    const FULL_SPEC_BODY: &str = "\
version: 1
steps:
  - id: platform_gp
    file: libtest.so
    op: gp
  - id: connect_sym
    file: libtest.so
    op: symbol
    symbol: set_ssid_and_connect_to_network
  - id: gp_math
    file: libtest.so
    op: resolve
    expr: \"0x20000-0x4de0+0x4160\"
    read: \"none\"
  - id: vaddr_xref
    file: libtest.so
    op: xref
    vaddr: \"0x6964\"
  - id: import_sym
    file: libtest.so
    op: symbol
    symbol: paracfg_get_ssid
";

    fn write_walk_spec(directory: &Path, name: &str, contents: &str) -> PathBuf {
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn write_pin_fixture(directory: &Path) -> (PathBuf, PathBuf) {
        fs::write(directory.join("libtest.so"), build_mips_fixture()).unwrap();
        let spec = write_walk_spec(directory, "walk.yaml", PURE_RUST_SPEC_BODY);
        (spec, directory.join("pins.json"))
    }

    #[test]
    fn parses_yaml_and_json_specs() {
        let yaml = r#"
version: 1
base_dir: bin
steps:
  - id: gp_step
    file: lib.so
    op: gp
  - id: resolve_step
    file: lib.so
    op: resolve
    expr: "0x10+0x20"
    read: u32
    len: 8
"#;
        let from_yaml = parse_spec_text(yaml).expect("yaml spec");
        assert_eq!(from_yaml.version, 1);
        assert_eq!(from_yaml.base_dir.as_deref(), Some(Path::new("bin")));
        assert_eq!(from_yaml.steps.len(), 2);
        assert_eq!(from_yaml.steps[0].op, WalkOp::Gp);
        assert_eq!(from_yaml.steps[1].op, WalkOp::Resolve);
        assert_eq!(from_yaml.steps[1].expr.as_deref(), Some("0x10+0x20"));
        assert_eq!(from_yaml.steps[1].read, Some(ReadMode::U32));
        assert_eq!(from_yaml.steps[1].len, Some(8));

        let json_text = r#"{
          "version": 1,
          "base_dir": "bin",
          "steps": [
            { "id": "gp_step", "file": "lib.so", "op": "gp" },
            { "id": "resolve_step", "file": "lib.so", "op": "resolve", "expr": "0x10+0x20", "read": "u32", "len": 8 }
          ]
        }"#;
        let from_json = parse_spec_text(json_text).expect("json spec");
        assert_eq!(from_json.version, 1);
        assert_eq!(from_json.base_dir.as_deref(), Some(Path::new("bin")));
        assert_eq!(from_json.steps.len(), 2);
        assert_eq!(from_json.steps[1].op, WalkOp::Resolve);
        assert_eq!(from_json.steps[1].read, Some(ReadMode::U32));
    }

    #[test]
    fn rejects_duplicate_ids_unsupported_version_and_empty_steps() {
        let mut duplicate: WalkSpec = parse_spec_text(
            "version: 1\nsteps:\n  - { id: same, file: a.so, op: gp }\n  - { id: same, file: b.so, op: gp }\n",
        )
        .unwrap();
        let error = validate_spec(&mut duplicate, Path::new("walk.yaml")).unwrap_err();
        assert!(error.contains("duplicate walk step id"), "{error}");

        let mut version: WalkSpec =
            parse_spec_text("version: 2\nsteps:\n  - { id: one, file: a.so, op: gp }\n").unwrap();
        let error = validate_spec(&mut version, Path::new("walk.yaml")).unwrap_err();
        assert!(error.contains("unsupported walk spec version 2"), "{error}");

        let mut empty: WalkSpec = parse_spec_text("version: 1\nsteps: []\n").unwrap();
        let error = validate_spec(&mut empty, Path::new("walk.yaml")).unwrap_err();
        assert!(error.contains("at least one step"), "{error}");

        let mut empty_id: WalkSpec =
            parse_spec_text("version: 1\nsteps:\n  - { id: '  ', file: a.so, op: gp }\n").unwrap();
        let error = validate_spec(&mut empty_id, Path::new("walk.yaml")).unwrap_err();
        assert!(error.contains("empty id"), "{error}");
    }

    #[test]
    fn resolves_relative_files_and_scripts_against_base_dir_or_spec_parent() {
        let temp = tempfile::tempdir().unwrap();
        let spec_dir = temp.path().join("specs");
        fs::create_dir_all(&spec_dir).unwrap();
        let spec_path = spec_dir.join("walk.yaml");

        let mut with_base: WalkSpec = parse_spec_text(
            "version: 1\nbase_dir: ../bin\nsteps:\n  - id: one\n    file: lib.so\n    op: asm\n    symbol: f\n    scripts:\n      - hooks.r2\n",
        )
        .unwrap();
        validate_spec(&mut with_base, &spec_path).unwrap();
        assert_eq!(
            with_base.steps[0].file,
            spec_dir.join("../bin").join("lib.so")
        );
        assert_eq!(
            with_base.steps[0].scripts[0],
            spec_dir.join("../bin").join("hooks.r2")
        );

        let mut without_base: WalkSpec =
            parse_spec_text("version: 1\nsteps:\n  - id: one\n    file: lib.so\n    op: gp\n")
                .unwrap();
        validate_spec(&mut without_base, &spec_path).unwrap();
        assert_eq!(without_base.steps[0].file, spec_dir.join("lib.so"));
    }

    #[test]
    fn pure_rust_walk_steps_never_spawn_r2() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("libtest.so"), build_mips_fixture()).unwrap();
        let spec = write_walk_spec(temp.path(), "walk.yaml", FULL_SPEC_BODY);

        let report = execute_walk(&spec, None, false).expect("walk report");
        assert_eq!(report.schema_version, WALK_REPORT_V1);
        assert_eq!(report.sessions_opened, 0);
        assert_eq!(report.steps.len(), 5);

        let gp = &report.steps[0];
        assert_eq!(gp.op, WalkOp::Gp);
        assert!(gp.summary.contains("gp=0x1f380"), "{}", gp.summary);
        assert!(
            gp.summary.contains("source=symbol_gp_disp"),
            "{}",
            gp.summary
        );
        assert!(gp.output.contains("got=0x17390"), "{}", gp.output);
        assert!(
            !gp.output.lines().any(|line| line.starts_with("gp=")),
            "output must not repeat the summary line: {}",
            gp.output
        );
        assert!(
            searchable_text(gp).contains("gp=0x1f380 source=symbol_gp_disp"),
            "pin checks must search the summary: {}",
            searchable_text(gp)
        );
        assert_eq!(gp.data["gp"].as_u64(), Some(0x1f380));

        let symbol = &report.steps[1];
        assert_eq!(symbol.op, WalkOp::Symbol);
        assert!(
            symbol.output.contains("address=0x00004160"),
            "{}",
            symbol.output
        );
        assert!(symbol.output.contains("section=.text"), "{}", symbol.output);

        let resolve = &report.steps[2];
        assert_eq!(resolve.summary, "0x1f380");
        assert!(
            resolve.output.contains("value=0x1f380"),
            "{}",
            resolve.output
        );
        assert_eq!(resolve.data["value"].as_u64(), Some(0x1f380));

        let xref = &report.steps[3];
        assert_eq!(xref.op, WalkOp::Xref);
        assert_eq!(xref.data["targets"][0]["vaddr"].as_u64(), Some(0x6964));

        let import = &report.steps[4];
        assert!(
            import.output.contains("got_slot=0x00017398"),
            "{}",
            import.output
        );
    }

    #[test]
    fn snapshot_pin_check_passes_and_detects_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let (spec, pins_path) = write_pin_fixture(temp.path());
        let report = execute_walk(&spec, None, false).expect("walk report");
        assert_eq!(report.sessions_opened, 0);

        let mut snapshot = serde_json::to_value(&report).unwrap();
        snapshot["spec"] = json!("/other/host/walk.yaml");
        if let Some(steps) = snapshot["steps"].as_array_mut() {
            for step in steps {
                step["file"] = json!("/other/host/libtest.so");
                if let Some(data) = step.get_mut("data").and_then(Value::as_object_mut)
                    && data.contains_key("file")
                {
                    data.insert("file".to_string(), json!("/other/host/libtest.so"));
                }
            }
        }
        fs::write(&pins_path, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();

        let summary = evaluate_pins(&report, &pins_path).expect("pin check");
        assert!(summary.passed, "{:?}", summary.failures);
        assert_eq!(summary.checked_steps, 3);
        run(&spec, Some(&pins_path), false, false).expect("passing walk");

        let mut mutated = snapshot;
        mutated["steps"][0]["output"] = json!("gp=0xdeadbeef source=mutated");
        mutated["steps"][2]["data"]["value"] = json!(123);
        fs::write(&pins_path, serde_json::to_string_pretty(&mutated).unwrap()).unwrap();

        let summary = evaluate_pins(&report, &pins_path).expect("pin check");
        assert!(!summary.passed);
        assert_eq!(summary.checked_steps, 3);
        assert_eq!(summary.failures.len(), 2, "{:?}", summary.failures);
        assert!(summary.failures.iter().any(|failure| {
            failure.step_id == "platform_gp"
                && failure.check == "output"
                && failure.detail.contains("output differs at line 1")
        }));
        assert!(summary.failures.iter().any(|failure| {
            failure.step_id == "gp_math"
                && failure.check == "data"
                && failure.detail.contains("data differs")
        }));

        let error = run(&spec, Some(&pins_path), false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("walk pin check failed"), "{error}");
        assert!(error.contains("2 failures"), "{error}");
    }

    #[test]
    fn malformed_or_empty_pins_never_pass() {
        let temp = tempfile::tempdir().unwrap();
        let (spec, _) = write_pin_fixture(temp.path());
        let report = execute_walk(&spec, None, false).unwrap();
        for pins in [
            json!({"steps": {}}),
            json!({"steps": []}),
            json!({"steps": [{"id": "gp_math"}]}),
            json!({"steps": {"gp_math": {}}}),
            json!({"steps": {"gp_math": {"equal": "wrong"}}}),
            json!({"steps": {"gp_math": {"contains": [""]}}}),
        ] {
            assert!(
                !evaluate_pins_value(&report, &pins).is_ok_and(|summary| summary.passed),
                "{pins}"
            );
        }
        let mut snapshot = serde_json::to_value(&report).unwrap();
        snapshot["steps"][0]["summary"] = json!("wrong");
        let checked = evaluate_pins_value(&report, &snapshot).unwrap();
        assert!(!checked.passed);
        assert_eq!(checked.failures[0].check, "summary");
    }

    #[test]
    fn compact_assertion_pins_pass_and_report_mutations() {
        let temp = tempfile::tempdir().unwrap();
        let (spec, pins_path) = write_pin_fixture(temp.path());
        let report = execute_walk(&spec, None, false).expect("walk report");

        let pins = json!({
            "steps": {
                "platform_gp": { "contains": ["0x1f380", "symbol_gp_disp", "got=0x17390"] },
                "connect_sym": { "contains": ["0x00004160", ".text"], "not_contains": ["0xdeadbeef"] },
                "gp_math": { "equals": "0x1f380" }
            }
        });
        fs::write(&pins_path, serde_json::to_string_pretty(&pins).unwrap()).unwrap();
        let summary = evaluate_pins(&report, &pins_path).expect("pin check");
        assert!(summary.passed, "{:?}", summary.failures);
        assert_eq!(summary.checked_steps, 3);
        run(&spec, Some(&pins_path), false, false).expect("passing walk");

        let mutated = json!({
            "steps": {
                "platform_gp": { "contains": ["0xdeadbeef"] },
                "connect_sym": { "not_contains": ["0x00004160"] },
                "gp_math": { "equals": "0x1f381" },
                "missing_step": { "contains": ["anything"] }
            }
        });
        fs::write(&pins_path, serde_json::to_string_pretty(&mutated).unwrap()).unwrap();
        let summary = evaluate_pins(&report, &pins_path).expect("pin check");
        assert!(!summary.passed);
        assert_eq!(summary.checked_steps, 4);
        assert_eq!(summary.failures.len(), 4, "{:?}", summary.failures);
        assert!(summary.failures.iter().any(|failure| {
            failure.step_id == "platform_gp"
                && failure.check == "contains"
                && failure.detail.contains("0xdeadbeef")
        }));
        assert!(summary.failures.iter().any(|failure| {
            failure.step_id == "connect_sym" && failure.check == "not_contains"
        }));
        assert!(summary.failures.iter().any(|failure| {
            failure.step_id == "gp_math"
                && failure.check == "equals"
                && failure.detail.contains("0x1f381")
                && !failure.detail.starts_with("equals:")
        }));
        assert!(summary.failures.iter().any(|failure| {
            failure.step_id == "missing_step" && failure.check == "missing_step"
        }));

        let error = run(&spec, Some(&pins_path), false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("walk pin check failed"), "{error}");
        assert!(error.contains("4 failures"), "{error}");

        let bad_schema = json!({ "schema_version": "walk-report/v9", "steps": [] });
        let error = evaluate_pins_value(&report, &bad_schema)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported pin snapshot schema_version"),
            "{error}"
        );
    }
}
