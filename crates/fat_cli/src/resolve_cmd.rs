//! Pure-Rust expression resolution and ELF memory reads (`fat resolve`).
//!
//! Resolves arithmetic expressions over literals, the binary's `gp`/`got`
//! values, and ELF symbols, then reports section/region/file-offset/symbol
//! provenance and an optional bounded memory read with one-hop dereference.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use clap::ValueEnum;
use fat_analyze::mips_gp;
use fat_analyze::symbol_elf::{self, ElfImage, ElfSymbolEntry, SHN_UNDEF};
use serde::{Deserialize, Serialize};

use crate::decompile_cmd::{parse_gp_mode, GpMode};
use crate::report::Report;
use crate::schema_versions::RESOLVE_REPORT_V1;
use crate::terminal_text::{escape_controls, file_label};

type DynResult<T> = Result<T, Box<dyn Error>>;

const DEFAULT_READ_LEN: usize = 32;
const MAX_READ_LEN: usize = 4096;
const AUTO_BYTES_LIMIT: usize = 16;
const CSTRING_MIN_DETECT_LEN: usize = 2;
const CSTRING_SCAN_LIMIT: usize = 256;
const MAX_EXPR_DEPTH: usize = 64;
const MAX_READ_WIDTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ReadMode {
    #[value(name = "auto")]
    Auto,
    #[value(name = "none")]
    None,
    #[value(name = "cstring")]
    Cstring,
    #[value(name = "bytes")]
    Bytes,
    #[value(name = "u32")]
    U32,
    #[value(name = "u64")]
    U64,
}

impl FromStr for ReadMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "none" => Ok(Self::None),
            "cstring" => Ok(Self::Cstring),
            "bytes" => Ok(Self::Bytes),
            "u32" => Ok(Self::U32),
            "u64" => Ok(Self::U64),
            _ => Err(format!(
                "invalid read mode '{raw}'; expected auto, none, cstring, bytes, u32, or u64"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DerefProvenance {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cstring: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadResult {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cstring: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ascii_preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub u32_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub u64_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deref: Option<DerefProvenance>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolveReport {
    pub schema_version: &'static str,
    pub file: String,
    pub expr: String,
    pub value: u64,
    pub value_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gp_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read: Option<ReadResult>,
}

pub fn evaluate(
    file: &Path,
    expr: &str,
    read_mode: ReadMode,
    len: usize,
    gp_override: Option<&str>,
) -> DynResult<ResolveReport> {
    let loaded = load_file(file)?;
    let bytes = loaded.bytes();
    let image = loaded.image();
    let gp_context = resolve_gp_context(image, gp_override)?;

    let eval_context = EvalContext {
        image,
        gp: gp_context.gp,
        got_vaddr: gp_context.got_vaddr,
    };
    let value = eval_expr(expr, &eval_context)?;

    let (section, region, mapping, symbol) = match image {
        Some(image) => {
            let located = symbol_elf::section_for_vaddr(image, value);
            let section = located.map(|section| section.name.clone());
            let region = located.map(|section| symbol_elf::region_for(section.flags).to_string());
            let file_offset = symbol_elf::mapped_file_range(image, value);
            let symbol = enclosing_symbol(image, value);
            (section, region, file_offset, symbol)
        }
        None => {
            let offset = (value < bytes.len() as u64).then_some(value as usize..bytes.len());
            (None, None, offset, None)
        }
    };

    let len = if len == 0 {
        DEFAULT_READ_LEN
    } else {
        len.clamp(1, MAX_READ_LEN)
    };
    let file_offset = mapping.as_ref().map(|range| range.start as u64);
    let target = Target {
        bytes: &bytes[..mapping.map_or(0, |range| range.end)],
        image,
        value,
        section: section.as_deref(),
        file_offset,
    };
    let read = read_result(&target, read_mode, len)?;

    Ok(ResolveReport {
        schema_version: RESOLVE_REPORT_V1,
        file: file.display().to_string(),
        expr: expr.to_string(),
        value,
        value_hex: format!("0x{value:x}"),
        gp: gp_context.gp.map(|gp| format!("0x{gp:x}")),
        gp_source: gp_context.gp_source,
        section,
        region,
        file_offset: file_offset.map(|offset| format!("0x{offset:x}")),
        symbol,
        read,
    })
}

pub fn run(
    file: &Path,
    expr: &str,
    read_mode: ReadMode,
    len: usize,
    gp_override: Option<&str>,
    json: bool,
) -> DynResult<()> {
    let report = evaluate(file, expr, read_mode, len, gp_override)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", render(&report));
    }
    Ok(())
}

fn render(report: &ResolveReport) -> String {
    let name = file_label(&report.file);
    let mut view = Report::new(&format!("fat resolve · {name}"));
    let palette = view.palette();

    view.kv("File", escape_controls(&report.file));
    view.kv("Expression", palette.code(escape_controls(&report.expr)));
    view.kv("Value", format!("{} ({})", report.value_hex, report.value));
    if let Some(gp) = &report.gp {
        let source = report.gp_source.as_deref().unwrap_or("unknown");
        view.kv("GP", format!("{gp} ({source})"));
    }
    if let Some(section) = &report.section {
        let region = report.region.as_deref().unwrap_or("unknown");
        view.kv(
            "Section",
            format!("{} ({region})", escape_controls(section)),
        );
    }
    if let Some(offset) = &report.file_offset {
        view.kv("File offset", palette.code(offset));
    }
    if let Some(symbol) = &report.symbol {
        view.kv("Symbol", escape_controls(symbol));
    }
    if let Some(read) = &report.read {
        view.section("Read");
        match read.mode.as_str() {
            "cstring" => {
                if let Some(value) = &read.cstring {
                    view.kv("C string", format!("\"{}\"", escape_controls(value)));
                }
            }
            "bytes" => {
                if let Some(hex) = &read.hex_bytes {
                    view.kv("Hex bytes", hex);
                }
                if let Some(ascii) = &read.ascii_preview {
                    view.kv("ASCII", format!("|{ascii}|"));
                }
            }
            "u32" => {
                if let Some(value) = &read.u32_value {
                    view.kv("U32 value", value);
                }
            }
            "u64" => {
                if let Some(value) = &read.u64_value {
                    view.kv("U64 value", value);
                }
            }
            _ => {}
        }
        if let Some(deref) = &read.deref {
            view.kv("Deref", deref.value.as_str());
            if let Some(section) = &deref.section {
                let region = deref.region.as_deref().unwrap_or("unknown");
                view.kv(
                    "Deref section",
                    format!("{} ({region})", escape_controls(section)),
                );
            }
            if let Some(symbol) = &deref.symbol {
                view.kv("Deref symbol", escape_controls(symbol));
            }
            if let Some(cstring) = &deref.cstring {
                view.kv("Deref string", format!("\"{}\"", escape_controls(cstring)));
            }
        }
    }

    view.finish()
}

enum LoadedFile {
    Elf(ElfImage),
    Raw(Vec<u8>),
}

impl LoadedFile {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Elf(image) => &image.bytes,
            Self::Raw(bytes) => bytes,
        }
    }

    fn image(&self) -> Option<&ElfImage> {
        match self {
            Self::Elf(image) => Some(image),
            Self::Raw(_) => None,
        }
    }
}

fn load_file(path: &Path) -> DynResult<LoadedFile> {
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if !bytes.starts_with(b"\x7fELF") {
        return Ok(LoadedFile::Raw(bytes));
    }
    let image = symbol_elf::parse(bytes)
        .map_err(|error| format!("cannot parse ELF {}: {error}", path.display()))?;
    Ok(LoadedFile::Elf(image))
}

#[derive(Default)]
struct GpContext {
    gp: Option<u64>,
    gp_source: Option<String>,
    got_vaddr: Option<u64>,
}

fn resolve_gp_context(image: Option<&ElfImage>, gp_override: Option<&str>) -> DynResult<GpContext> {
    let mode = parse_gp_mode(gp_override)?;
    let got_section_vaddr = image.and_then(|image| {
        image
            .sections
            .iter()
            .find(|section| section.name == ".got" && section.addr != 0)
            .map(|section| section.addr)
    });
    match mode {
        GpMode::Off => Ok(GpContext {
            got_vaddr: got_section_vaddr,
            ..GpContext::default()
        }),
        GpMode::Explicit(gp) => Ok(GpContext {
            gp: Some(gp),
            gp_source: Some(mips_gp::GpSource::Explicit.as_str().to_string()),
            got_vaddr: got_section_vaddr,
        }),
        GpMode::Auto => {
            let Some(image) = image else {
                return Ok(GpContext::default());
            };
            let Some(info) = mips_gp::resolve_mips_gp(image) else {
                return Ok(GpContext {
                    got_vaddr: got_section_vaddr,
                    ..GpContext::default()
                });
            };
            Ok(GpContext {
                gp: Some(info.gp),
                gp_source: Some(info.source.as_str().to_string()),
                got_vaddr: info.got_vaddr.or(got_section_vaddr),
            })
        }
    }
}

#[derive(Clone, Copy)]
struct EvalContext<'a> {
    image: Option<&'a ElfImage>,
    gp: Option<u64>,
    got_vaddr: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Number(u64),
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Caret,
    Pipe,
    Shl,
    Shr,
    Tilde,
    LParen,
    RParen,
    End,
}

fn eval_expr(expr: &str, context: &EvalContext<'_>) -> Result<u64, String> {
    if expr.trim().is_empty() {
        return Err("expression cannot be empty".into());
    }
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        position: 0,
        context: *context,
    };
    let value = parser.parse_bit_or(0)?;
    match parser.peek() {
        Token::End => Ok(value),
        Token::RParen => Err("unexpected ')' in expression".into()),
        other => Err(format!(
            "unexpected token {} in expression",
            describe_token(other)
        )),
    }
}

fn tokenize(expr: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = expr.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }
        match ch {
            '+' => {
                tokens.push(Token::Plus);
                index += 1;
            }
            '-' => {
                tokens.push(Token::Minus);
                index += 1;
            }
            '*' => {
                tokens.push(Token::Star);
                index += 1;
            }
            '/' => {
                tokens.push(Token::Slash);
                index += 1;
            }
            '%' => {
                tokens.push(Token::Percent);
                index += 1;
            }
            '&' => {
                tokens.push(Token::Amp);
                index += 1;
            }
            '^' => {
                tokens.push(Token::Caret);
                index += 1;
            }
            '|' => {
                tokens.push(Token::Pipe);
                index += 1;
            }
            '~' => {
                tokens.push(Token::Tilde);
                index += 1;
            }
            '(' => {
                tokens.push(Token::LParen);
                index += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                index += 1;
            }
            '<' => match chars.get(index + 1).copied() {
                Some('<') => {
                    tokens.push(Token::Shl);
                    index += 2;
                }
                _ => return Err("unexpected character '<' in expression (expected '<<')".into()),
            },
            '>' => match chars.get(index + 1).copied() {
                Some('>') => {
                    tokens.push(Token::Shr);
                    index += 2;
                }
                _ => return Err("unexpected character '>' in expression (expected '>>')".into()),
            },
            ch if ch.is_ascii_digit() => {
                let (token, next) = lex_number(&chars, index)?;
                tokens.push(token);
                index = next;
            }
            ch if ch.is_ascii_alphabetic() || ch == '_' => {
                let start = index;
                index += 1;
                while index < chars.len() {
                    let next = chars[index];
                    if next.is_ascii_alphanumeric() || next == '_' || next == '.' {
                        index += 1;
                    } else {
                        break;
                    }
                }
                let name: String = chars[start..index].iter().collect();
                tokens.push(Token::Ident(name));
            }
            other => return Err(format!("unexpected character '{other}' in expression")),
        }
    }
    tokens.push(Token::End);
    Ok(tokens)
}

fn lex_number(chars: &[char], start: usize) -> Result<(Token, usize), String> {
    let mut index = start;
    if chars.get(start) == Some(&'0') && matches!(chars.get(start + 1).copied(), Some('x' | 'X')) {
        index = start + 2;
        let digits_start = index;
        while index < chars.len() && chars[index].is_ascii_hexdigit() {
            index += 1;
        }
        if index == digits_start {
            let end = consume_literal_tail(chars, index);
            let literal: String = chars[start..end].iter().collect();
            return Err(format!("invalid hex literal '{literal}' in expression"));
        }
        if index < chars.len() && (chars[index].is_ascii_alphanumeric() || chars[index] == '_') {
            let end = consume_literal_tail(chars, index);
            let literal: String = chars[start..end].iter().collect();
            return Err(format!("invalid hex literal '{literal}' in expression"));
        }
        let digits: String = chars[digits_start..index].iter().collect();
        let value = u64::from_str_radix(&digits, 16).map_err(|_| {
            format!(
                "integer literal out of range: '{}'",
                chars[start..index].iter().collect::<String>()
            )
        })?;
        return Ok((Token::Number(value), index));
    }

    while index < chars.len() && chars[index].is_ascii_digit() {
        index += 1;
    }
    if index < chars.len() && (chars[index].is_ascii_alphabetic() || chars[index] == '_') {
        let end = consume_literal_tail(chars, index);
        let literal: String = chars[start..end].iter().collect();
        return Err(format!("invalid integer literal '{literal}' in expression"));
    }
    let digits: String = chars[start..index].iter().collect();
    let value = digits
        .parse::<u64>()
        .map_err(|_| format!("integer literal out of range: '{digits}'"))?;
    Ok((Token::Number(value), index))
}

fn consume_literal_tail(chars: &[char], mut index: usize) -> usize {
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            index += 1;
        } else {
            break;
        }
    }
    index
}

fn describe_token(token: &Token) -> String {
    match token {
        Token::Number(value) => format!("'{value}'"),
        Token::Ident(name) => format!("'{name}'"),
        Token::Plus => "'+'".into(),
        Token::Minus => "'-'".into(),
        Token::Star => "'*'".into(),
        Token::Slash => "'/'".into(),
        Token::Percent => "'%'".into(),
        Token::Amp => "'&'".into(),
        Token::Caret => "'^'".into(),
        Token::Pipe => "'|'".into(),
        Token::Shl => "'<<'".into(),
        Token::Shr => "'>>'".into(),
        Token::Tilde => "'~'".into(),
        Token::LParen => "'('".into(),
        Token::RParen => "')'".into(),
        Token::End => "end of expression".into(),
    }
}

struct Parser<'t, 'a> {
    tokens: &'t [Token],
    position: usize,
    context: EvalContext<'a>,
}

impl Parser<'_, '_> {
    fn peek(&self) -> &Token {
        self.tokens.get(self.position).unwrap_or(&Token::End)
    }

    fn advance(&mut self) -> Token {
        let token = self.peek().clone();
        if !matches!(token, Token::End) {
            self.position += 1;
        }
        token
    }

    fn parse_bit_or(&mut self, depth: usize) -> Result<u64, String> {
        let mut value = self.parse_bit_xor(depth)?;
        while matches!(self.peek(), Token::Pipe) {
            self.advance();
            value |= self.parse_bit_xor(depth)?;
        }
        Ok(value)
    }

    fn parse_bit_xor(&mut self, depth: usize) -> Result<u64, String> {
        let mut value = self.parse_bit_and(depth)?;
        while matches!(self.peek(), Token::Caret) {
            self.advance();
            value ^= self.parse_bit_and(depth)?;
        }
        Ok(value)
    }

    fn parse_bit_and(&mut self, depth: usize) -> Result<u64, String> {
        let mut value = self.parse_shift(depth)?;
        while matches!(self.peek(), Token::Amp) {
            self.advance();
            value &= self.parse_shift(depth)?;
        }
        Ok(value)
    }

    fn parse_shift(&mut self, depth: usize) -> Result<u64, String> {
        let mut value = self.parse_additive(depth)?;
        loop {
            let shift_left = match self.peek() {
                Token::Shl => true,
                Token::Shr => false,
                _ => break,
            };
            self.advance();
            let amount = self.parse_additive(depth)?;
            if amount >= 64 {
                return Err(format!(
                    "shift amount {amount} is out of range (must be less than 64)"
                ));
            }
            let shift = amount as u32;
            let shifted = if shift_left {
                value.checked_shl(shift)
            } else {
                value.checked_shr(shift)
            };
            value = shifted.ok_or_else(|| {
                format!("shift amount {amount} is out of range (must be less than 64)")
            })?;
        }
        Ok(value)
    }

    fn parse_additive(&mut self, depth: usize) -> Result<u64, String> {
        let mut value = self.parse_multiplicative(depth)?;
        loop {
            let add = match self.peek() {
                Token::Plus => true,
                Token::Minus => false,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative(depth)?;
            value = if add {
                value.wrapping_add(right)
            } else {
                value.wrapping_sub(right)
            };
        }
        Ok(value)
    }

    fn parse_multiplicative(&mut self, depth: usize) -> Result<u64, String> {
        let mut value = self.parse_unary(depth)?;
        loop {
            let operator = match self.peek() {
                Token::Star => '*',
                Token::Slash => '/',
                Token::Percent => '%',
                _ => break,
            };
            self.advance();
            let right = self.parse_unary(depth)?;
            value = match operator {
                '*' => value.wrapping_mul(right),
                '/' => value
                    .checked_div(right)
                    .ok_or("division by zero in expression")?,
                _ => value
                    .checked_rem(right)
                    .ok_or("modulo by zero in expression")?,
            };
        }
        Ok(value)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<u64, String> {
        if depth > MAX_EXPR_DEPTH {
            return Err(format!(
                "expression nesting is too deep (maximum {MAX_EXPR_DEPTH} levels)"
            ));
        }
        match self.peek() {
            Token::Minus => {
                self.advance();
                let operand = self.parse_unary(depth + 1)?;
                Ok(0u64.wrapping_sub(operand))
            }
            Token::Plus => {
                self.advance();
                self.parse_unary(depth + 1)
            }
            Token::Tilde => {
                self.advance();
                let operand = self.parse_unary(depth + 1)?;
                Ok(!operand)
            }
            _ => self.parse_primary(depth),
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<u64, String> {
        let token = self.advance();
        match token {
            Token::Number(value) => Ok(value),
            Token::Ident(name) => resolve_identifier(&name, &self.context),
            Token::LParen => {
                let value = self.parse_bit_or(depth + 1)?;
                match self.advance() {
                    Token::RParen => Ok(value),
                    Token::End => Err("unclosed parenthesis in expression".into()),
                    other => Err(format!(
                        "expected ')' but found {} in expression",
                        describe_token(&other)
                    )),
                }
            }
            Token::RParen => Err("unexpected ')' in expression".into()),
            Token::End => Err("unexpected end of expression".into()),
            other => Err(format!(
                "unexpected token {} in expression",
                describe_token(&other)
            )),
        }
    }
}

fn resolve_identifier(name: &str, context: &EvalContext<'_>) -> Result<u64, String> {
    match name {
        "gp" => context.gp.ok_or_else(|| {
            "gp is not available for this binary (no MIPS GP resolved; pass --gp <hex>)".to_string()
        }),
        "got" => context.got_vaddr.ok_or_else(|| {
            "got is not available for this binary (no .got section or DT_PLTGOT)".to_string()
        }),
        ident => {
            if let Some(image) = context.image
                && let Some(entry) = symbol_elf::find_symbol_address(image, ident)
            {
                if entry.shndx == SHN_UNDEF as u32 {
                    return Err(format!(
                        "symbol '{ident}' is undefined (no address in this binary)"
                    ));
                }
                return Ok(entry.value);
            }
            Err(format!(
                "unknown variable or symbol '{ident}' in expression"
            ))
        }
    }
}

fn enclosing_symbol(image: &ElfImage, address: u64) -> Option<String> {
    let mut exact: Option<((bool, bool), String)> = None;
    let mut inside: Option<(u64, (bool, bool), String)> = None;
    for symbol in symbol_elf::read_symbols(image) {
        if symbol.shndx == SHN_UNDEF as u32 || symbol.value == 0 || symbol.name.is_empty() {
            continue;
        }
        if symbol.value == address {
            let rank = symbol_rank(&symbol);
            let replace = exact
                .as_ref()
                .is_none_or(|(best_rank, _)| rank > *best_rank);
            if replace {
                exact = Some((rank, symbol.name));
            }
        } else if symbol.size > 0
            && address > symbol.value
            && let Some(delta) = address.checked_sub(symbol.value)
            && delta < symbol.size
        {
            let rank = symbol_rank(&symbol);
            let replace = match &inside {
                None => true,
                Some((best_delta, best_rank, _)) => {
                    delta < *best_delta || (delta == *best_delta && rank > *best_rank)
                }
            };
            if replace {
                inside = Some((delta, rank, format!("{}+0x{:x}", symbol.name, delta)));
            }
        }
    }
    exact
        .map(|(_, name)| name)
        .or_else(|| inside.map(|(_, _, label)| label))
}

fn symbol_rank(symbol: &ElfSymbolEntry) -> (bool, bool) {
    (!symbol.name.starts_with('$'), !symbol.is_dynsym)
}

struct Target<'a> {
    bytes: &'a [u8],
    image: Option<&'a ElfImage>,
    value: u64,
    section: Option<&'a str>,
    file_offset: Option<u64>,
}

fn read_result(
    target: &Target<'_>,
    mode: ReadMode,
    len: usize,
) -> Result<Option<ReadResult>, String> {
    match mode {
        ReadMode::None => Ok(None),
        ReadMode::Auto => read_auto(target, len),
        ReadMode::Cstring => {
            let start = require_file_offset(target, "cstring")?;
            if start >= target.bytes.len() {
                return Err(format!(
                    "cannot read cstring at file offset 0x{start:x}: offset outside file"
                ));
            }
            let text = read_cstring_at(target.bytes, start, len)
                .ok_or_else(|| "cannot read cstring: offset outside file".to_string())?;
            Ok(Some(ReadResult {
                mode: "cstring".into(),
                cstring: Some(text),
                hex_bytes: None,
                ascii_preview: None,
                u32_value: None,
                u64_value: None,
                deref: None,
            }))
        }
        ReadMode::Bytes => {
            let start = require_file_offset(target, "bytes")?;
            if start >= target.bytes.len() {
                return Err(format!(
                    "cannot read bytes at file offset 0x{start:x}: offset outside file"
                ));
            }
            Ok(Some(bytes_read_result(target.bytes, start, len)))
        }
        ReadMode::U32 => {
            let start = require_file_offset(target, "u32")?;
            let little = target.image.is_none_or(|image| image.little);
            let value = read_u32_at(target.bytes, start, little)?;
            let deref = deref_provenance(target.image, u64::from(value), 4);
            Ok(Some(u32_read_result(value, deref)))
        }
        ReadMode::U64 => {
            let start = require_file_offset(target, "u64")?;
            let little = target.image.is_none_or(|image| image.little);
            let value = read_u64_at(target.bytes, start, little)?;
            let deref = deref_provenance(target.image, value, 8);
            Ok(Some(u64_read_result(value, deref)))
        }
    }
}

fn read_auto(target: &Target<'_>, len: usize) -> Result<Option<ReadResult>, String> {
    let Some(offset) = target.file_offset else {
        return Ok(None);
    };
    let Ok(start) = usize::try_from(offset) else {
        return Ok(None);
    };
    if start >= target.bytes.len() {
        return Ok(None);
    }
    if target.section.is_some_and(|name| name.starts_with(".got")) {
        let little = target.image.is_none_or(|image| image.little);
        let wide = target.image.is_some_and(|image| image.is_64);
        if wide {
            let value = read_u64_at(target.bytes, start, little)?;
            let deref = deref_provenance(target.image, value, MAX_READ_WIDTH);
            return Ok(Some(u64_read_result(value, deref)));
        }
        let value = read_u32_at(target.bytes, start, little)?;
        let deref = deref_provenance(target.image, u64::from(value), 4);
        return Ok(Some(u32_read_result(value, deref)));
    }
    if let Some(raw) = readable_cstring(
        target.bytes,
        start,
        len.min(CSTRING_SCAN_LIMIT),
        CSTRING_MIN_DETECT_LEN,
    ) {
        return Ok(Some(ReadResult {
            mode: "cstring".into(),
            cstring: Some(escape_cstring_bytes(raw)),
            hex_bytes: None,
            ascii_preview: None,
            u32_value: None,
            u64_value: None,
            deref: None,
        }));
    }
    Ok(Some(bytes_read_result(
        target.bytes,
        start,
        len.min(AUTO_BYTES_LIMIT),
    )))
}

fn require_file_offset(target: &Target<'_>, what: &str) -> Result<usize, String> {
    let Some(offset) = target.file_offset else {
        let section = target
            .section
            .map(|name| format!(" (section {name} has no file bytes)"))
            .unwrap_or_default();
        return Err(format!(
            "cannot read {what}: address 0x{:x} is not mapped to file bytes{section}",
            target.value
        ));
    };
    usize::try_from(offset)
        .map_err(|_| format!("file offset 0x{offset:x} is too large for this host"))
}

fn read_u32_at(bytes: &[u8], offset: usize, little: bool) -> Result<u32, String> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| format!("file offset 0x{offset:x} overflow"))?;
    let slice = bytes.get(offset..end).ok_or_else(|| {
        format!("cannot read u32 at file offset 0x{offset:x}: insufficient mapped file bytes")
    })?;
    let mut raw = [0u8; 4];
    raw.copy_from_slice(slice);
    Ok(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn read_u64_at(bytes: &[u8], offset: usize, little: bool) -> Result<u64, String> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| format!("file offset 0x{offset:x} overflow"))?;
    let slice = bytes.get(offset..end).ok_or_else(|| {
        format!("cannot read u64 at file offset 0x{offset:x}: insufficient mapped file bytes")
    })?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Ok(if little {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn bytes_read_result(bytes: &[u8], start: usize, count: usize) -> ReadResult {
    let slice = bytes
        .get(start..)
        .map(|tail| &tail[..count.min(tail.len())])
        .unwrap_or(&[]);
    let hex_bytes = slice
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii_preview = slice
        .iter()
        .map(|&byte| {
            if (0x20..=0x7e).contains(&byte) {
                byte as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    ReadResult {
        mode: "bytes".into(),
        cstring: None,
        hex_bytes: Some(hex_bytes),
        ascii_preview: Some(ascii_preview),
        u32_value: None,
        u64_value: None,
        deref: None,
    }
}

fn u32_read_result(value: u32, deref: DerefProvenance) -> ReadResult {
    ReadResult {
        mode: "u32".into(),
        cstring: None,
        hex_bytes: None,
        ascii_preview: None,
        u32_value: Some(format!("0x{value:08x}")),
        u64_value: None,
        deref: Some(deref),
    }
}

fn u64_read_result(value: u64, deref: DerefProvenance) -> ReadResult {
    ReadResult {
        mode: "u64".into(),
        cstring: None,
        hex_bytes: None,
        ascii_preview: None,
        u32_value: None,
        u64_value: Some(format!("0x{value:016x}")),
        deref: Some(deref),
    }
}

fn readable_cstring(bytes: &[u8], start: usize, max: usize, min_len: usize) -> Option<&[u8]> {
    let tail = bytes.get(start..)?;
    let limit = max.min(tail.len());
    for (index, &byte) in tail[..limit].iter().enumerate() {
        if byte == 0 {
            return (index >= min_len).then_some(&tail[..index]);
        }
        if !(0x20..=0x7e).contains(&byte) {
            return None;
        }
    }
    None
}

fn read_cstring_at(bytes: &[u8], start: usize, max: usize) -> Option<String> {
    let tail = bytes.get(start..)?;
    let limit = max.min(tail.len());
    let window = &tail[..limit];
    let end = window
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(window.len());
    Some(escape_cstring_bytes(&window[..end]))
}

fn escape_cstring_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            0x20..=0x7e => {
                if byte == b'\\' {
                    out.push_str("\\\\");
                } else {
                    out.push(byte as char);
                }
            }
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out
}

fn deref_provenance(image: Option<&ElfImage>, address: u64, width: usize) -> DerefProvenance {
    let value = if width == 4 {
        format!("0x{address:08x}")
    } else {
        format!("0x{address:016x}")
    };
    let Some(image) = image else {
        return DerefProvenance {
            value,
            section: None,
            region: None,
            symbol: None,
            cstring: None,
        };
    };
    let section = symbol_elf::section_for_vaddr(image, address);
    let section_name = section.map(|section| section.name.clone());
    let region = section.map(|section| symbol_elf::region_for(section.flags).to_string());
    let symbol = enclosing_symbol(image, address);
    let cstring = if section_name.as_deref().is_some_and(is_data_section) {
        symbol_elf::mapped_file_range(image, address).and_then(|range| {
            readable_cstring(&image.bytes[range], 0, CSTRING_SCAN_LIMIT, 1)
                .map(escape_cstring_bytes)
        })
    } else {
        None
    };
    DerefProvenance {
        value,
        section: section_name,
        region,
        symbol,
        cstring,
    }
}

fn is_data_section(name: &str) -> bool {
    matches!(name, ".rodata" | ".data")
        || name.starts_with(".rodata.")
        || name.starts_with(".data.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn eval(expr: &str) -> Result<u64, String> {
        let context = EvalContext {
            image: None,
            gp: None,
            got_vaddr: None,
        };
        eval_expr(expr, &context)
    }

    fn eval_with_gp(expr: &str, gp: u64, got: Option<u64>) -> Result<u64, String> {
        let context = EvalContext {
            image: None,
            gp: Some(gp),
            got_vaddr: got,
        };
        eval_expr(expr, &context)
    }

    #[test]
    fn arithmetic_precedence_and_parentheses() {
        assert_eq!(eval("1+2*3").unwrap(), 7);
        assert_eq!(eval("(1+2)*3").unwrap(), 9);
        assert_eq!(eval("0x20000-0x4de0+0x4160").unwrap(), 0x1f380);
        assert_eq!(eval("2+3<<2").unwrap(), 20);
        assert_eq!(eval("0xf0&0x3c|1").unwrap(), 0x31);
        assert_eq!(eval("1^3&1").unwrap(), 0);
        assert_eq!(eval("10-4-3").unwrap(), 3);
        assert_eq!(eval("20/2*3").unwrap(), 30);
    }

    #[test]
    fn literals_unary_and_wrapping() {
        assert_eq!(eval("10").unwrap(), 10);
        assert_eq!(eval("0x10").unwrap(), 16);
        assert_eq!(eval("0Xff").unwrap(), 255);
        assert_eq!(eval("+5").unwrap(), 5);
        assert_eq!(eval("-1").unwrap(), u64::MAX);
        assert_eq!(eval("~0").unwrap(), u64::MAX);
        assert_eq!(eval("1<<63").unwrap(), 1 << 63);
        assert_eq!(eval("0xff>>4").unwrap(), 0xf);
        assert_eq!(eval("7%4").unwrap(), 3);
        assert_eq!(eval("0-1").unwrap(), u64::MAX);
        assert_eq!(eval_with_gp("gp-0x7fd0", 0x1f380, None).unwrap(), 0x173b0);
        assert_eq!(
            eval_with_gp("got+0x20", 0x1f380, Some(0x17390)).unwrap(),
            0x173b0
        );
    }

    #[test]
    fn division_and_modulo_by_zero_error() {
        let err = eval("1/0").unwrap_err();
        assert!(err.contains("division by zero"), "{err}");
        let err = eval("1%0").unwrap_err();
        assert!(err.contains("modulo by zero"), "{err}");
    }

    #[test]
    fn out_of_range_shift_errors() {
        let err = eval("1<<64").unwrap_err();
        assert!(err.contains("out of range"), "{err}");
        let err = eval("1>>64").unwrap_err();
        assert!(err.contains("out of range"), "{err}");
    }

    #[test]
    fn unknown_identifiers_and_missing_variables_error() {
        let err = eval("missing_symbol").unwrap_err();
        assert_eq!(
            err,
            "unknown variable or symbol 'missing_symbol' in expression"
        );
        let err = eval("gp").unwrap_err();
        assert!(err.contains("gp is not available"), "{err}");
        let err = eval("got").unwrap_err();
        assert!(err.contains("got is not available"), "{err}");
    }

    #[test]
    fn empty_and_malformed_expressions_error() {
        assert!(eval("").is_err());
        assert!(eval("   ").is_err());
        assert!(eval("1+").is_err());
        assert!(eval("(1+2").is_err());
        assert!(eval("1 2").is_err());
        assert!(eval("0x").is_err());
        assert!(eval("123abc").is_err());
        assert!(eval("0xfg").is_err());
        assert!(eval("1$2").is_err());
        assert!(eval("1<2").is_err());
        assert!(eval("1>2").is_err());
        assert!(eval("()").is_err());
        assert!(eval("18446744073709551616").is_err());
    }

    #[test]
    fn excessive_nesting_errors() {
        let nested = format!(
            "{}1{}",
            "(".repeat(MAX_EXPR_DEPTH + 1),
            ")".repeat(MAX_EXPR_DEPTH + 1)
        );
        let err = eval(&nested).unwrap_err();
        assert!(err.contains("too deep"), "{err}");

        let unary = format!("{}1", "-".repeat(MAX_EXPR_DEPTH + 2));
        let err = eval(&unary).unwrap_err();
        assert!(err.contains("too deep"), "{err}");

        let allowed = format!(
            "{}1{}",
            "(".repeat(MAX_EXPR_DEPTH),
            ")".repeat(MAX_EXPR_DEPTH)
        );
        assert_eq!(eval(&allowed).unwrap(), 1);
    }

    #[test]
    fn gp_mode_and_read_mode_parsing() {
        assert!(matches!(parse_gp_mode(None).unwrap(), GpMode::Auto));
        assert!(matches!(parse_gp_mode(Some("auto")).unwrap(), GpMode::Auto));
        assert!(matches!(parse_gp_mode(Some("off")).unwrap(), GpMode::Off));
        match parse_gp_mode(Some("0x1f380")).unwrap() {
            GpMode::Explicit(value) => assert_eq!(value, 0x1f380),
            _ => panic!("expected explicit GP"),
        }
        assert!(parse_gp_mode(Some("nope")).is_err());
        assert!(parse_gp_mode(Some("")).is_err());

        assert_eq!("auto".parse::<ReadMode>().unwrap(), ReadMode::Auto);
        assert_eq!("none".parse::<ReadMode>().unwrap(), ReadMode::None);
        assert_eq!("cstring".parse::<ReadMode>().unwrap(), ReadMode::Cstring);
        assert_eq!("bytes".parse::<ReadMode>().unwrap(), ReadMode::Bytes);
        assert_eq!("u32".parse::<ReadMode>().unwrap(), ReadMode::U32);
        assert_eq!("u64".parse::<ReadMode>().unwrap(), ReadMode::U64);
        assert!("u128".parse::<ReadMode>().is_err());
        assert_eq!(
            serde_json::from_str::<ReadMode>("\"cstring\"").unwrap(),
            ReadMode::Cstring
        );
        assert_eq!(
            serde_json::from_str::<ReadMode>("\"u64\"").unwrap(),
            ReadMode::U64
        );
    }

    fn temp_file(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.bin");
        fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn synthetic_mips32_elf_gp_math_and_provenance() {
        let bytes = build_mips32_elf();
        let (_dir, path) = temp_file(&bytes);

        let report = evaluate(&path, "0x20000-0x4de0+0x4160", ReadMode::Auto, 0, None).unwrap();
        assert_eq!(report.schema_version, RESOLVE_REPORT_V1);
        assert_eq!(report.value, 0x1f380);
        assert_eq!(report.value_hex, "0x1f380");
        assert_eq!(report.gp.as_deref(), Some("0x1f380"));
        assert_eq!(report.gp_source.as_deref(), Some("got_section"));
        assert!(report.section.is_none());
        assert!(report.file_offset.is_none());
        assert!(report.read.is_none());

        let explicit = evaluate(&path, "gp-0x7fd0", ReadMode::U32, 0, Some("0x1f380")).unwrap();
        assert_eq!(explicit.value, 0x173b0);
        assert_eq!(explicit.gp.as_deref(), Some("0x1f380"));
        assert_eq!(explicit.gp_source.as_deref(), Some("explicit"));

        let err = evaluate(&path, "gp", ReadMode::None, 0, Some("off")).unwrap_err();
        assert!(err.to_string().contains("gp is not available"), "{err}");
    }

    #[test]
    fn synthetic_mips32_got_slot_reads_pointer_with_deref_provenance() {
        let bytes = build_mips32_elf();
        let image = symbol_elf::parse(bytes.clone()).unwrap();
        let expected_offset = symbol_elf::vaddr_to_file_offset(&image, 0x173b0).unwrap();
        let (_dir, path) = temp_file(&bytes);

        let report = evaluate(&path, "gp-0x7fd0", ReadMode::U32, 0, None).unwrap();
        assert_eq!(report.value, 0x173b0);
        assert_eq!(report.section.as_deref(), Some(".got"));
        assert_eq!(report.region.as_deref(), Some("writable"));
        let expected_offset_hex = format!("0x{expected_offset:x}");
        assert_eq!(
            report.file_offset.as_deref(),
            Some(expected_offset_hex.as_str())
        );
        let read = report.read.expect("read result");
        assert_eq!(read.mode, "u32");
        assert_eq!(read.u32_value.as_deref(), Some("0x000171c0"));
        let deref = read.deref.expect("deref provenance");
        assert_eq!(deref.value, "0x000171c0");
        assert_eq!(deref.section.as_deref(), Some(".data"));
        assert_eq!(deref.region.as_deref(), Some("writable"));
        assert_eq!(deref.symbol.as_deref(), Some("g_config"));
        assert_eq!(deref.cstring.as_deref(), Some("cfg"));

        let auto = evaluate(&path, "got+0x20", ReadMode::Auto, 0, None).unwrap();
        assert_eq!(auto.value, 0x173b0);
        let read = auto.read.expect("auto read result");
        assert_eq!(read.mode, "u32");
        assert_eq!(read.u32_value.as_deref(), Some("0x000171c0"));
    }

    #[test]
    fn synthetic_mips32_rodata_cstring_and_symbol_expressions() {
        let bytes = build_mips32_elf();
        let (_dir, path) = temp_file(&bytes);

        let report = evaluate(&path, "0x30000+0x4ee4", ReadMode::Cstring, 0, None).unwrap();
        assert_eq!(report.value, 0x34ee4);
        assert_eq!(report.section.as_deref(), Some(".rodata"));
        assert_eq!(report.region.as_deref(), Some("read-only"));
        assert_eq!(report.symbol.as_deref(), Some("s_bin_sh"));
        let read = report.read.expect("read result");
        assert_eq!(read.mode, "cstring");
        assert_eq!(read.cstring.as_deref(), Some("/bin/sh"));

        let auto = evaluate(&path, "0x30000+0x4ee4", ReadMode::Auto, 0, None).unwrap();
        let read = auto.read.expect("auto read result");
        assert_eq!(read.mode, "cstring");
        assert_eq!(read.cstring.as_deref(), Some("/bin/sh"));

        let symbol = evaluate(
            &path,
            "set_ssid_and_connect_to_network+0x48",
            ReadMode::None,
            0,
            None,
        )
        .unwrap();
        assert_eq!(symbol.value, 0x41a8);
        assert_eq!(symbol.section.as_deref(), Some(".text"));
        assert_eq!(symbol.region.as_deref(), Some("executable"));
        assert_eq!(
            symbol.symbol.as_deref(),
            Some("set_ssid_and_connect_to_network+0x48")
        );

        let bytes_read = evaluate(&path, "0x41a8", ReadMode::Bytes, 4, None).unwrap();
        let read = bytes_read.read.expect("bytes read result");
        assert_eq!(read.mode, "bytes");
        assert_eq!(read.hex_bytes.as_deref(), Some("ab 00 00 00"));
        assert_eq!(read.ascii_preview.as_deref(), Some("...."));

        let unmapped = evaluate(&path, "0x1f380", ReadMode::Cstring, 0, None);
        assert!(unmapped.is_err());
    }

    #[test]
    fn synthetic_elf_json_schema_version_and_rendering() {
        let bytes = build_mips32_elf();
        let (_dir, path) = temp_file(&bytes);
        let report = evaluate(&path, "gp-0x7fd0", ReadMode::U32, 0, None).unwrap();

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], "resolve-report/v1");
        assert_eq!(json["value"], 0x173b0);
        assert_eq!(json["value_hex"], "0x173b0");
        assert_eq!(json["gp"], "0x1f380");
        assert_eq!(json["gp_source"], "got_section");
        assert_eq!(json["section"], ".got");
        assert_eq!(json["read"]["mode"], "u32");
        assert_eq!(json["read"]["u32_value"], "0x000171c0");
        assert_eq!(json["read"]["deref"]["section"], ".data");

        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains('\u{1b}'), "JSON must be ANSI-free");

        let rendered = render(&report);
        assert!(rendered.contains("fat resolve"));
        assert!(rendered.contains("0x173b0"));
        assert!(rendered.contains("0x000171c0"));
        assert!(rendered.contains(".got"));
    }

    #[test]
    fn raw_non_elf_file_resolves_offsets_and_strings() {
        let (_dir, path) = temp_file(b"hello\0rest");
        let report = evaluate(&path, "0x0", ReadMode::Auto, 0, None).unwrap();
        assert_eq!(report.value, 0);
        assert!(report.section.is_none());
        assert_eq!(report.file_offset.as_deref(), Some("0x0"));
        let read = report.read.expect("read result");
        assert_eq!(read.mode, "cstring");
        assert_eq!(read.cstring.as_deref(), Some("hello"));

        let outside = evaluate(&path, "0x100", ReadMode::Auto, 0, None).unwrap();
        assert!(outside.file_offset.is_none());
        assert!(outside.read.is_none());

        let bytes = evaluate(&path, "0x0", ReadMode::Bytes, 5, None).unwrap();
        let read = bytes.read.expect("bytes read result");
        assert_eq!(read.hex_bytes.as_deref(), Some("68 65 6c 6c 6f"));
        assert_eq!(read.ascii_preview.as_deref(), Some("hello"));

        let escaped = evaluate(&path, "0x6", ReadMode::Cstring, 4, None).unwrap();
        assert_eq!(
            escaped.read.expect("read result").cstring.as_deref(),
            Some("rest")
        );
    }

    #[test]
    fn explicit_cstring_read_respects_len_bound() {
        let bytes = build_mips32_elf();
        let (_dir, path) = temp_file(&bytes);

        let full = evaluate(&path, "0x30000+0x4ee4", ReadMode::Cstring, 32, None).unwrap();
        assert_eq!(
            full.read.expect("read result").cstring.as_deref(),
            Some("/bin/sh")
        );

        let bounded = evaluate(&path, "0x30000+0x4ee4", ReadMode::Cstring, 3, None).unwrap();
        assert_eq!(
            bounded.read.expect("read result").cstring.as_deref(),
            Some("/bi")
        );

        let auto = evaluate(&path, "0x30000+0x4ee4", ReadMode::Auto, 1, None).unwrap();
        assert_eq!(
            auto.read.expect("auto read result").hex_bytes.as_deref(),
            Some("2f")
        );
    }

    #[test]
    fn raw_escaped_cstring_and_corrupt_elf_do_not_panic() {
        let (_dir, path) = temp_file(b"a\x01b\0tail");
        let report = evaluate(&path, "0", ReadMode::Cstring, 0, None).unwrap();
        assert_eq!(
            report.read.expect("read result").cstring.as_deref(),
            Some("a\\x01b")
        );

        let (_dir, truncated_path) = temp_file(b"\x7fELF\x01");
        assert!(evaluate(&truncated_path, "1+1", ReadMode::None, 0, None).is_err());

        let (_dir, garbage_elf) = temp_file(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0]);
        assert!(evaluate(&garbage_elf, "1+1", ReadMode::None, 0, None).is_err());
    }

    struct TestSection {
        name: &'static str,
        section_type: u32,
        flags: u32,
        addr: u32,
        link: u32,
        entry_size: u32,
        data: Vec<u8>,
    }

    fn add_str(table: &mut Vec<u8>, value: &str) -> u32 {
        let offset = table.len() as u32;
        table.extend_from_slice(value.as_bytes());
        table.push(0);
        offset
    }

    fn build_symtab32(entries: &[(u32, u32, u32, u8, u16)]) -> Vec<u8> {
        let mut table = Vec::with_capacity(entries.len() * 16);
        for &(name, value, size, info, shndx) in entries {
            table.extend_from_slice(&name.to_le_bytes());
            table.extend_from_slice(&value.to_le_bytes());
            table.extend_from_slice(&size.to_le_bytes());
            table.push(info);
            table.push(0);
            table.extend_from_slice(&shndx.to_le_bytes());
        }
        table
    }

    fn build_mips32_elf() -> Vec<u8> {
        let mut strtab = vec![0u8];
        let set_ssid = add_str(&mut strtab, "set_ssid_and_connect_to_network");
        let g_config = add_str(&mut strtab, "g_config");
        let s_bin_sh = add_str(&mut strtab, "s_bin_sh");

        let mut text = vec![0u8; 0x1000];
        text[0x1a8] = 0xab;

        let mut rodata = vec![0u8; 0x5000];
        rodata[0x4ee4..0x4ee4 + 8].copy_from_slice(b"/bin/sh\0");

        let mut data = vec![0u8; 0x10];
        data[..4].copy_from_slice(b"cfg\0");

        let mut got = vec![0u8; 0x40];
        got[0x20..0x24].copy_from_slice(&0x171c0u32.to_le_bytes());

        let symtab = build_symtab32(&[
            (0, 0, 0, 0, 0),
            (set_ssid, 0x4160, 0x100, 0x12, 1),
            (g_config, 0x171c0, 4, 0x11, 3),
            (s_bin_sh, 0x34ee4, 8, 0x11, 2),
        ]);

        let mut sections = vec![
            TestSection {
                name: "",
                section_type: 0,
                flags: 0,
                addr: 0,
                link: 0,
                entry_size: 0,
                data: Vec::new(),
            },
            TestSection {
                name: ".text",
                section_type: 1,
                flags: 0x6,
                addr: 0x4000,
                link: 0,
                entry_size: 0,
                data: text,
            },
            TestSection {
                name: ".rodata",
                section_type: 1,
                flags: 0x2,
                addr: 0x30000,
                link: 0,
                entry_size: 0,
                data: rodata,
            },
            TestSection {
                name: ".data",
                section_type: 1,
                flags: 0x3,
                addr: 0x171c0,
                link: 0,
                entry_size: 0,
                data,
            },
            TestSection {
                name: ".got",
                section_type: 1,
                flags: 0x3,
                addr: 0x17390,
                link: 0,
                entry_size: 0,
                data: got,
            },
            TestSection {
                name: ".strtab",
                section_type: 3,
                flags: 0,
                addr: 0,
                link: 0,
                entry_size: 0,
                data: strtab,
            },
            TestSection {
                name: ".symtab",
                section_type: 2,
                flags: 0,
                addr: 0,
                link: 5,
                entry_size: 16,
                data: symtab,
            },
            TestSection {
                name: ".shstrtab",
                section_type: 3,
                flags: 0,
                addr: 0,
                link: 0,
                entry_size: 0,
                data: Vec::new(),
            },
        ];

        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections.len());
        for section in &sections {
            if section.name.is_empty() {
                name_offsets.push(0);
            } else {
                name_offsets.push(add_str(&mut shstrtab, section.name));
            }
        }
        sections[7].data = shstrtab;

        let mut bytes = vec![0u8; 52];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&8u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
        bytes[46..48].copy_from_slice(&40u16.to_le_bytes());
        bytes[48..50].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        bytes[50..52].copy_from_slice(&7u16.to_le_bytes());

        let mut offsets = Vec::with_capacity(sections.len());
        for section in &sections {
            if section.section_type == 0 {
                offsets.push(0);
                continue;
            }
            while !bytes.len().is_multiple_of(4) {
                bytes.push(0);
            }
            let offset = bytes.len() as u32;
            bytes.extend_from_slice(&section.data);
            offsets.push(offset);
        }
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let shoff = bytes.len() as u32;
        bytes[32..36].copy_from_slice(&shoff.to_le_bytes());
        for (index, section) in sections.iter().enumerate() {
            let mut header = [0u8; 40];
            header[0..4].copy_from_slice(&name_offsets[index].to_le_bytes());
            header[4..8].copy_from_slice(&section.section_type.to_le_bytes());
            header[8..12].copy_from_slice(&section.flags.to_le_bytes());
            header[12..16].copy_from_slice(&section.addr.to_le_bytes());
            header[16..20].copy_from_slice(&offsets[index].to_le_bytes());
            header[20..24].copy_from_slice(&(section.data.len() as u32).to_le_bytes());
            header[24..28].copy_from_slice(&section.link.to_le_bytes());
            header[36..40].copy_from_slice(&section.entry_size.to_le_bytes());
            bytes.extend_from_slice(&header);
        }
        bytes
    }
}
