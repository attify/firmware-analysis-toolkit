//! Read-only inspection of LuaJIT version-1 bytecode dumps.
//!
//! Wire format from LuaJIT 2.0 `lj_bcdump.h` / `lj_bcread.c`:
//!
//! ```text
//! dump   = header proto+ 0U
//! header = ESC 'L' 'J' versionB flagsU [namelenU nameB*]
//! proto  = lengthU pdata
//! pdata  = phead bcinsW* uvdataH* kgc* knum* [debugB*]
//! phead  = flagsB numparamsB framesizeB numuvB numkgcU numknU numbcU
//!          [debuglenU [firstlineU numlineU]]
//! kgc    = kgctypeU { ktab | (loU hiU) | (rloU rhiU iloU ihiU) | strB* }
//! knum   = intU0 | (loU1 hiU)
//! ```
//!
//! Prototypes are stored child-first (a `BCDUMP_KGC_CHILD` constant refers to
//! an earlier record). This reader lists every record and skips its tables,
//! children, and debug bytes; it never decodes instructions or executes code.

use std::fmt;
use std::fs;
use std::path::Path;

use serde::Serialize;

pub const SCHEMA_VERSION: &str = "luajit-inspect/v1";

const MAGIC: [u8; 3] = [0x1b, b'L', b'J'];
const VERSION: u8 = 1;
const FLAG_BE: u32 = 0x01;
const FLAG_STRIP: u32 = 0x02;
const FLAG_FFI: u32 = 0x04;
const FLAGS_KNOWN: u32 = FLAG_BE | FLAG_STRIP | FLAG_FFI;

/// Guard against hostile counts before reserving memory.
const MAX_COUNT: usize = 1 << 20;
/// Aggregate bounds for one dump; a child-first dump must end in one root.
const MAX_PROTOTYPES: usize = 1 << 16;
const MAX_TOTAL_CONSTANTS: usize = 1 << 20;

type Result<T> = std::result::Result<T, LuaJitError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LuaJitError {
    /// Stable machine-readable category: `bad_header`, `unsupported_version`,
    /// `unsupported_flags`, `bad_varint`, `truncated`, `malformed`,
    /// `limit_exceeded`, `trailing_data`, or `io`.
    pub kind: &'static str,
    pub message: String,
    /// Byte offset in the inspected file where the problem was detected.
    pub offset: usize,
}

impl fmt::Display for LuaJitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at offset 0x{:08x}: {}",
            self.kind, self.offset, self.message
        )
    }
}

impl std::error::Error for LuaJitError {}

fn err(kind: &'static str, offset: usize, message: impl Into<String>) -> LuaJitError {
    LuaJitError {
        kind,
        message: message.into(),
        offset,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LuaJitReport {
    pub schema_version: &'static str,
    pub file: String,
    pub size: usize,
    pub version: u8,
    pub flags: u32,
    pub big_endian: bool,
    pub stripped: bool,
    pub ffi: bool,
    /// Lossy UTF-8 rendering of the chunk name; absent for stripped dumps.
    pub chunk_name: Option<String>,
    pub prototype_count: usize,
    pub prototypes: Vec<LuaJitPrototype>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LuaJitPrototype {
    pub index: usize,
    /// File offset of the `lengthU` introducing this record.
    pub offset: usize,
    /// Declared `pdata` length in bytes.
    pub size: usize,
    pub flags: u8,
    pub num_params: u8,
    pub frame_size: u8,
    pub upvalues: u8,
    /// Stored instructions: the exact `numbcU` value from the file. This is a
    /// static inspection, so no synthetic function header is added.
    pub bytecode_instructions: u32,
    /// File offset of the first stored instruction word.
    pub bytecode_offset: usize,
    pub constants: Vec<LuaJitConstant>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LuaJitConstant {
    String {
        /// File offset of the constant's type/length varint.
        offset: usize,
        /// File offset of the first string byte.
        data_offset: usize,
        bytes: usize,
        /// Lossy UTF-8 rendering; non-UTF8 bytes become U+FFFD.
        value: String,
    },
    Integer {
        offset: usize,
        /// Signed 32-bit interpretation of the stored 33-bit value.
        value: i64,
    },
    Number {
        offset: usize,
        value: LuaJitNumber,
    },
    Table {
        offset: usize,
        array_entries: usize,
        hash_entries: usize,
    },
    #[serde(rename = "cdata")]
    CData {
        offset: usize,
        subtype: &'static str,
        /// Stored ULEB128 words: two for i64/u64, four for complex.
        words: Vec<u64>,
    },
    Child {
        /// Child prototypes are separate records listed in `prototypes`.
        offset: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum LuaJitNumber {
    Float(f64),
    /// Non-finite doubles have no JSON number representation.
    Special(String),
}

impl LuaJitConstant {
    /// File offset of the constant's type/length varint.
    pub fn offset(&self) -> usize {
        match self {
            LuaJitConstant::String { offset, .. }
            | LuaJitConstant::Integer { offset, .. }
            | LuaJitConstant::Number { offset, .. }
            | LuaJitConstant::Table { offset, .. }
            | LuaJitConstant::CData { offset, .. }
            | LuaJitConstant::Child { offset, .. } => *offset,
        }
    }
}

/// Inspect an in-memory dump. `name` is only labels the report; its bytes are not parsed.
pub fn inspect(bytes: &[u8], name: &str) -> Result<LuaJitReport> {
    if bytes.len() < 4 {
        return Err(err(
            "bad_header",
            bytes.len(),
            "LuaJIT header needs 4 bytes: ESC 'L' 'J' version",
        ));
    }
    if bytes[..3] != MAGIC {
        return Err(err(
            "bad_header",
            0,
            "not a LuaJIT dump: expected ESC 'L' 'J'",
        ));
    }
    let version = bytes[3];
    if version != VERSION {
        return Err(err(
            "unsupported_version",
            3,
            format!("LuaJIT bytecode version {version}; only version {VERSION} is supported"),
        ));
    }

    let mut cursor = Cursor::new(bytes);
    cursor.pos = 4;
    let flags_offset = cursor.pos;
    let flags = cursor.uleb()?;
    if flags & !FLAGS_KNOWN != 0 {
        return Err(err(
            "unsupported_flags",
            flags_offset,
            format!("unknown LuaJIT dump flags 0x{flags:02x}"),
        ));
    }
    let stripped = flags & FLAG_STRIP != 0;
    let chunk_name = if stripped {
        None
    } else {
        let len = cursor.uleb()?;
        let len = bounded_len(len, cursor.remaining(), "chunk name", cursor.pos)?;
        Some(lossy(cursor.take(len)?))
    };

    let mut prototypes: Vec<LuaJitPrototype> = Vec::new();
    let mut constants_left = MAX_TOTAL_CONSTANTS;
    // Prototypes are read child-first; each child reference pops one record
    // and each completed prototype pushes one. Only one root may remain.
    let mut available = 0usize;
    loop {
        if cursor.pos >= cursor.limit {
            return Err(err(
                "truncated",
                cursor.pos,
                "missing end-of-dump marker (0U)",
            ));
        }
        if cursor.bytes[cursor.pos] == 0 {
            cursor.pos += 1;
            break;
        }
        if prototypes.len() >= MAX_PROTOTYPES {
            return Err(err(
                "limit_exceeded",
                cursor.pos,
                format!("prototype count exceeds limit {MAX_PROTOTYPES}"),
            ));
        }
        let (proto, children) =
            parse_proto(&mut cursor, prototypes.len(), stripped, &mut constants_left)?;
        if children > available {
            return Err(err(
                "malformed",
                proto.offset,
                "child constant refers to an unavailable prototype",
            ));
        }
        available = available - children + 1;
        prototypes.push(proto);
    }
    if prototypes.is_empty() {
        return Err(err("malformed", cursor.pos, "dump contains no prototypes"));
    }
    if available != 1 {
        let message = if available == 0 {
            "prototype stack underflow; no root prototype".to_string()
        } else {
            format!("{available} prototypes have no parent; expected one root")
        };
        return Err(err("malformed", cursor.pos, message));
    }
    if cursor.pos != bytes.len() {
        return Err(err(
            "trailing_data",
            cursor.pos,
            format!(
                "{} bytes after the end-of-dump marker",
                bytes.len() - cursor.pos
            ),
        ));
    }

    Ok(LuaJitReport {
        schema_version: SCHEMA_VERSION,
        file: name.to_string(),
        size: bytes.len(),
        version,
        flags,
        big_endian: flags & FLAG_BE != 0,
        stripped,
        ffi: flags & FLAG_FFI != 0,
        chunk_name,
        prototype_count: prototypes.len(),
        prototypes,
    })
}

/// Inspect a file path. File I/O errors use the `io` kind so callers can emit
/// the same structured error shape as parse failures.
pub fn inspect_file(path: &Path) -> Result<LuaJitReport> {
    let bytes =
        fs::read(path).map_err(|e| err("io", 0, format!("cannot read {}: {e}", path.display())))?;
    inspect(&bytes, &path.display().to_string())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    limit: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        let limit = bytes.len();
        Self {
            bytes,
            pos: 0,
            limit,
        }
    }

    fn remaining(&self) -> usize {
        self.limit - self.pos
    }

    fn byte(&mut self) -> Result<u8> {
        if self.pos >= self.limit {
            return Err(err("truncated", self.pos, "unexpected end of LuaJIT dump"));
        }
        let value = self.bytes[self.pos];
        self.pos += 1;
        Ok(value)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.remaining() {
            return Err(err(
                "truncated",
                self.pos,
                format!("need {len} bytes, only {} remain", self.remaining()),
            ));
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.bytes[start..self.pos])
    }

    fn uleb(&mut self) -> Result<u32> {
        let start = self.pos;
        let first = self.byte()?;
        Ok(self.uleb_bits(32, first, start)? as u32)
    }

    /// Read a ULEB128 with at most `bits` payload bits. The first byte is
    /// already consumed; excess payload in the final byte is rejected instead
    /// of wrapping. Shared by 32-bit counts and 33-bit `knum` words.
    fn uleb_bits(&mut self, bits: u32, first: u8, start: usize) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        let mut byte = first;
        loop {
            let payload = u64::from(byte & 0x7f);
            let left = bits.saturating_sub(shift);
            let max = if left >= 7 { 0x7f } else { (1u64 << left) - 1 };
            if payload > max {
                return Err(err(
                    "bad_varint",
                    start,
                    format!("ULEB128 value exceeds {bits} bits"),
                ));
            }
            value |= payload << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= bits {
                return Err(err("bad_varint", start, "ULEB128 varint is too long"));
            }
            byte = self.byte()?;
        }
    }

    /// `knum` uses a 33-bit ULEB128: bit 0 is the integer/double tag and the
    /// remaining bits are the value (see `bcread_uleb128_33`).
    fn uleb33(&mut self) -> Result<(u32, bool)> {
        let start = self.pos;
        let first = self.byte()?;
        let value = self.uleb_bits(33, first, start)?;
        Ok(((value >> 1) as u32, first & 1 != 0))
    }
}

fn bounded_len(value: u32, remaining: usize, what: &str, offset: usize) -> Result<usize> {
    let len = value as usize;
    if len > remaining {
        return Err(err(
            "truncated",
            offset,
            format!("{what} length {len} exceeds {remaining} remaining bytes"),
        ));
    }
    Ok(len)
}

fn bound_count(
    value: u32,
    remaining: usize,
    min_bytes: usize,
    what: &str,
    offset: usize,
) -> Result<usize> {
    let count = value as usize;
    if count > MAX_COUNT {
        return Err(err(
            "limit_exceeded",
            offset,
            format!("{what} count {count} exceeds limit {MAX_COUNT}"),
        ));
    }
    if count > remaining / min_bytes {
        return Err(err(
            "malformed",
            offset,
            format!("{what} count {count} cannot fit in {remaining} remaining bytes"),
        ));
    }
    Ok(count)
}

fn parse_proto(
    cursor: &mut Cursor<'_>,
    index: usize,
    stripped: bool,
    constants_left: &mut usize,
) -> Result<(LuaJitPrototype, usize)> {
    let offset = cursor.pos;
    let declared = cursor.uleb()?;
    let size = bounded_len(declared, cursor.remaining(), "prototype record", cursor.pos)?;
    let pdata_start = cursor.pos;
    let end = cursor.pos + size;
    let saved_limit = cursor.limit;
    cursor.limit = end;

    let flags = cursor.byte()?;
    let num_params = cursor.byte()?;
    let frame_size = cursor.byte()?;
    let upvalues = cursor.byte()?;
    let kgc_count = cursor.uleb()?;
    let knum_count = cursor.uleb()?;
    let bytecode_instructions = cursor.uleb()?;
    let debug_size = if stripped {
        0
    } else {
        let size = cursor.uleb()?;
        if size != 0 {
            let _first_line = cursor.uleb()?;
            let _num_line = cursor.uleb()?;
        }
        size
    };

    let bytecode_len = bound_count(
        bytecode_instructions,
        cursor.remaining(),
        4,
        "bytecode instructions",
        cursor.pos,
    )? * 4;
    let bytecode_offset = cursor.pos;
    cursor.take(bytecode_len)?;
    let uv_len = bound_count(
        u32::from(upvalues),
        cursor.remaining(),
        2,
        "upvalue references",
        cursor.pos,
    )? * 2;
    cursor.take(uv_len)?;
    let kgc_count = bound_count(kgc_count, cursor.remaining(), 1, "GC constants", cursor.pos)?;
    let knum_count = bound_count(
        knum_count,
        cursor.remaining(),
        1,
        "number constants",
        cursor.pos,
    )?;

    let total_constants = kgc_count.saturating_add(knum_count);
    if total_constants > *constants_left {
        return Err(err(
            "limit_exceeded",
            offset,
            format!("total constant count exceeds limit {MAX_TOTAL_CONSTANTS}"),
        ));
    }
    *constants_left -= total_constants;
    let mut constants = Vec::with_capacity(total_constants.min(64));
    for _ in 0..kgc_count {
        constants.push(parse_kgc(cursor)?);
    }
    for _ in 0..knum_count {
        constants.push(parse_knum(cursor)?);
    }
    let debug_size = bound_count(debug_size, cursor.remaining(), 1, "debug data", cursor.pos)?;
    cursor.take(debug_size)?;

    if cursor.pos != end {
        return Err(err(
            "malformed",
            cursor.pos,
            format!(
                "prototype record length {size} does not match {} consumed bytes",
                cursor.pos - pdata_start
            ),
        ));
    }
    cursor.limit = saved_limit;

    let children = constants
        .iter()
        .filter(|constant| matches!(constant, LuaJitConstant::Child { .. }))
        .count();
    Ok((
        LuaJitPrototype {
            index,
            offset,
            size,
            flags,
            num_params,
            frame_size,
            upvalues,
            bytecode_instructions,
            bytecode_offset,
            constants,
        },
        children,
    ))
}

fn parse_kgc(cursor: &mut Cursor<'_>) -> Result<LuaJitConstant> {
    let offset = cursor.pos;
    let tp = cursor.uleb()?;
    match tp {
        0 => Ok(LuaJitConstant::Child { offset }),
        1 => {
            let array_entries = cursor.uleb()?;
            let hash_entries = cursor.uleb()?;
            let array = bound_count(
                array_entries,
                cursor.remaining(),
                1,
                "table array",
                cursor.pos,
            )?;
            let hash = bound_count(
                hash_entries,
                cursor.remaining(),
                2,
                "table hash",
                cursor.pos,
            )?;
            skip_ktabk(cursor, array_entries)?;
            skip_ktabk(
                cursor,
                hash_entries.checked_mul(2).ok_or_else(|| {
                    err(
                        "limit_exceeded",
                        cursor.pos,
                        "table hash entry count overflows",
                    )
                })?,
            )?;
            Ok(LuaJitConstant::Table {
                offset,
                array_entries: array,
                hash_entries: hash,
            })
        }
        2..=4 => {
            let subtype = match tp {
                2 => "i64",
                3 => "u64",
                _ => "complex",
            };
            let words_count = if tp == 4 { 4 } else { 2 };
            let mut words = Vec::with_capacity(words_count);
            for _ in 0..words_count {
                words.push(u64::from(cursor.uleb()?));
            }
            Ok(LuaJitConstant::CData {
                offset,
                subtype,
                words,
            })
        }
        _ => {
            // BCDUMP_KGC_STR is 5; tp - 5 is the string byte length.
            let len = bounded_len(tp - 5, cursor.remaining(), "string constant", cursor.pos)?;
            let data_offset = cursor.pos;
            let raw = cursor.take(len)?;
            Ok(LuaJitConstant::String {
                offset,
                data_offset,
                bytes: len,
                value: lossy(raw),
            })
        }
    }
}

fn skip_ktabk(cursor: &mut Cursor<'_>, count: u32) -> Result<()> {
    let count = bound_count(count, cursor.remaining(), 1, "table constants", cursor.pos)?;
    for _ in 0..count {
        let tp = cursor.uleb()?;
        match tp {
            0..=2 => {}
            3 => {
                cursor.uleb()?;
            }
            4 => {
                cursor.uleb()?;
                cursor.uleb()?;
            }
            _ => {
                let len = bounded_len(tp - 5, cursor.remaining(), "table string", cursor.pos)?;
                cursor.take(len)?;
            }
        }
    }
    Ok(())
}

fn parse_knum(cursor: &mut Cursor<'_>) -> Result<LuaJitConstant> {
    let offset = cursor.pos;
    let (value, is_number) = cursor.uleb33()?;
    if !is_number {
        return Ok(LuaJitConstant::Integer {
            offset,
            // Signed 32-bit two's complement, not a zigzag encoding.
            value: i64::from(value as i32),
        });
    }
    let high = cursor.uleb()?;
    let bits = (u64::from(high) << 32) | u64::from(value);
    let number = f64::from_bits(bits);
    let value = if number.is_finite() {
        LuaJitNumber::Float(number)
    } else if number.is_nan() {
        LuaJitNumber::Special("NaN".to_string())
    } else if number.is_sign_negative() {
        LuaJitNumber::Special("-inf".to_string())
    } else {
        LuaJitNumber::Special("inf".to_string())
    };
    Ok(LuaJitConstant::Number { offset, value })
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uleb(mut value: u32, out: &mut Vec<u8>) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn uleb33(value: u32, is_number: bool, out: &mut Vec<u8>) {
        let first = ((value & 0x3f) << 1) | u32::from(is_number);
        if value >> 6 == 0 {
            out.push(first as u8);
            return;
        }
        out.push((first | 0x80) as u8);
        uleb(value >> 6, out);
    }

    fn proto(
        num_params: u8,
        frame_size: u8,
        kgc_count: u32,
        knum_count: u32,
        kgc: &[u8],
        knum: &[u8],
        debug: &[u8],
        stripped: bool,
    ) -> Vec<u8> {
        let mut p = vec![0, num_params, frame_size, 0];
        uleb(kgc_count, &mut p);
        uleb(knum_count, &mut p);
        uleb(0, &mut p);
        if !stripped {
            uleb(debug.len() as u32, &mut p);
            if !debug.is_empty() {
                uleb(1, &mut p);
                uleb(8, &mut p);
            }
        }
        p.extend_from_slice(kgc);
        p.extend_from_slice(knum);
        p.extend_from_slice(debug);
        let mut out = Vec::new();
        uleb(p.len() as u32, &mut out);
        out.extend_from_slice(&p);
        out
    }

    fn dump(protos: &[Vec<u8>], stripped: bool) -> Vec<u8> {
        let mut out = vec![0x1b, b'L', b'J', 1];
        uleb(if stripped { 2 } else { 0 }, &mut out);
        if !stripped {
            uleb(6, &mut out);
            out.extend_from_slice(b"@a.lua");
        }
        for p in protos {
            out.extend_from_slice(p);
        }
        out.push(0);
        out
    }

    fn string_constant(value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        uleb(5 + value.len() as u32, &mut out);
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn reads_named_dump_with_string_and_numeric_constants() {
        let mut kgc = string_constant(b"hello");
        kgc.extend_from_slice(&string_constant(b"world"));
        let mut knum = Vec::new();
        uleb33(u32::MAX, false, &mut knum); // -1
        uleb33(2.5f64.to_bits() as u32, true, &mut knum);
        uleb((2.5f64.to_bits() >> 32) as u32, &mut knum);
        let bytes = dump(&[proto(2, 3, 2, 2, &kgc, &knum, b"debug", false)], false);

        let report = inspect(&bytes, "@a.lua").expect("valid dump");
        assert_eq!(report.prototype_count, 1);
        assert_eq!(report.chunk_name.as_deref(), Some("@a.lua"));
        assert!(!report.stripped);
        let proto = &report.prototypes[0];
        assert_eq!((proto.num_params, proto.frame_size), (2, 3));
        assert_eq!(proto.bytecode_instructions, 0);
        let strings: Vec<_> = proto
            .constants
            .iter()
            .filter_map(|c| match c {
                LuaJitConstant::String { value, .. } => Some(value.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(strings, ["hello", "world"]);
        assert_eq!(
            proto.constants[2],
            LuaJitConstant::Integer {
                offset: proto.constants[2].offset(),
                value: -1,
            }
        );
        match &proto.constants[3] {
            LuaJitConstant::Number {
                value: LuaJitNumber::Float(value),
                ..
            } => assert_eq!(*value, 2.5),
            other => panic!("expected double, got {other:?}"),
        }
        match &proto.constants[0] {
            LuaJitConstant::String {
                offset,
                data_offset,
                bytes: byte_count,
                ..
            } => {
                assert_eq!(*data_offset, offset + 1);
                assert_eq!(*byte_count, 5);
                assert_eq!(&bytes[*data_offset..*data_offset + 5], b"hello");
            }
            other => panic!("expected string, got {other:?}"),
        }
    }

    #[test]
    fn reads_stripped_multi_prototype_dump_with_tables_and_children() {
        let mut child_kgc = vec![0]; // child reference to the first record
        child_kgc.extend_from_slice(&string_constant(b"child"));
        let mut parent_kgc = vec![0]; // child reference to the second record
        let mut table = Vec::new();
        uleb(1, &mut table); // array entries
        uleb(1, &mut table); // hash entries
        uleb(5 + 1, &mut table);
        table.push(b'k');
        uleb(3, &mut table); // integer key
        uleb(7, &mut table);
        uleb(5 + 1, &mut table);
        table.push(b'v');
        let mut parent_table = Vec::new();
        uleb(1, &mut parent_table); // BCDUMP_KGC_TAB
        parent_table.extend_from_slice(&table);
        parent_kgc.extend_from_slice(&parent_table);
        parent_kgc.extend_from_slice(&string_constant(b"parent"));
        let grandchild = proto(1, 2, 1, 0, &string_constant(b"grandchild"), &[], &[], true);
        let child = proto(2, 3, 2, 0, &child_kgc, &[], &[], true);
        let parent = proto(3, 4, 3, 0, &parent_kgc, &[], &[], true);
        let bytes = dump(&[grandchild, child, parent], true);

        let report = inspect(&bytes, "blob").expect("valid stripped dump");
        assert!(report.stripped);
        assert_eq!(report.chunk_name, None);
        assert_eq!(report.prototype_count, 3);
        assert_eq!(report.prototypes[0].constants.len(), 1);
        assert_eq!(report.prototypes[1].constants.len(), 2);
        assert_eq!(report.prototypes[2].constants.len(), 3);
        assert!(matches!(
            report.prototypes[1].constants[0],
            LuaJitConstant::Child { .. }
        ));
        assert!(matches!(
            report.prototypes[2].constants[0],
            LuaJitConstant::Child { .. }
        ));
        assert!(matches!(
            report.prototypes[2].constants[1],
            LuaJitConstant::Table {
                array_entries: 1,
                hash_entries: 1,
                ..
            }
        ));
        assert!(matches!(
            report.prototypes[2].constants[2],
            LuaJitConstant::String { .. }
        ));
    }

    #[test]
    fn rejects_invalid_prototype_parent_structure() {
        let leaf = proto(0, 0, 0, 0, &[], &[], &[], true);
        let with_child = proto(0, 0, 1, 0, &[0], &[], &[], true);
        let cases = [
            dump(std::slice::from_ref(&with_child), true), // child with no earlier record
            dump(&[leaf.clone(), leaf.clone()], true),     // two roots, neither referenced
            dump(&[leaf.clone(), leaf, with_child], true), // two roots after adoption
        ];
        for bytes in cases {
            let error = inspect(&bytes, "x").expect_err("invalid prototype tree");
            assert_eq!(error.kind, "malformed", "{error:?}");
        }
    }

    #[test]
    fn rejects_bad_header_and_unsupported_version_or_flags() {
        let cases = [
            (b"\x1bLZ\x01".as_slice(), "bad_header"),
            (b"\x1bLJ\x02".as_slice(), "unsupported_version"),
        ];
        for (bytes, kind) in cases {
            let error = inspect(bytes, "x").expect_err("must fail");
            assert_eq!(error.kind, kind);
        }
        let mut bytes = vec![0x1b, b'L', b'J', 1];
        uleb(0x40, &mut bytes);
        bytes.push(0);
        let error = inspect(&bytes, "x").expect_err("unknown flag");
        assert_eq!(error.kind, "unsupported_flags");
        assert_eq!(error.offset, 4); // version byte is 3, flags ULEB starts at 4
    }

    #[test]
    fn reads_signed_33_bit_integers_and_rejects_excess_payload() {
        let knum = [0xb0, 0xf0, 0xff, 0xff, 0x1f]; // two's complement -1000
        let bytes = dump(&[proto(0, 0, 0, 1, &[], &knum, &[], true)], true);
        let report = inspect(&bytes, "x").expect("valid dump");
        assert_eq!(
            report.prototypes[0].constants[0],
            LuaJitConstant::Integer {
                offset: report.prototypes[0].constants[0].offset(),
                value: -1000,
            }
        );

        let excess = [0x80, 0x80, 0x80, 0x80, 0x3f];
        let bytes = dump(&[proto(0, 0, 0, 1, &[], &excess, &[], true)], true);
        assert_eq!(
            inspect(&bytes, "x").expect_err("33-bit overflow").kind,
            "bad_varint"
        );
    }

    #[test]
    fn rejects_bad_varints_and_truncation() {
        let long_varint = [0x1b, b'L', b'J', 1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80];
        let error = inspect(&long_varint, "x").expect_err("bad varint");
        assert_eq!(error.kind, "bad_varint");

        for end in 4..12 {
            let mut bytes = vec![0x1b, b'L', b'J', 1];
            uleb(0, &mut bytes);
            uleb(2, &mut bytes);
            bytes.extend_from_slice(b"@a");
            let p = proto(
                0,
                0,
                1,
                0,
                &string_constant(b"long string"),
                &[],
                &[],
                false,
            );
            bytes.extend_from_slice(&p);
            bytes.push(0);
            let error = inspect(&bytes[..end.min(bytes.len())], "x").expect_err("truncated");
            assert!(
                matches!(error.kind, "truncated" | "bad_header" | "malformed"),
                "unexpected error {error:?} at cut {end}"
            );
        }
    }

    #[test]
    fn bounds_aggregate_constant_budget() {
        let bytes = dump(
            &[proto(0, 0, 2, 0, &string_constant(b"a"), &[], &[], false)],
            false,
        );
        let mut cursor = Cursor::new(&bytes);
        cursor.pos = 12; // flags, name length and "@a.lua"
        let mut budget = 1;
        assert_eq!(
            parse_proto(&mut cursor, 0, false, &mut budget)
                .expect_err("budget")
                .kind,
            "limit_exceeded"
        );
    }

    #[test]
    fn bounds_counts_before_allocation() {
        let mut p = vec![0, 0, 0, 0];
        uleb(u32::MAX, &mut p); // absurd GC constant count
        uleb(0, &mut p);
        uleb(0, &mut p);
        uleb(0, &mut p); // debug length
        let mut record = Vec::new();
        uleb(p.len() as u32, &mut record);
        record.extend_from_slice(&p);
        let bytes = dump(&[record], false);
        let error = inspect(&bytes, "x").expect_err("huge count");
        assert_eq!(error.kind, "limit_exceeded");
    }

    #[test]
    fn rejects_bad_record_lengths_and_trailing_bytes() {
        let mut bytes = dump(&[proto(0, 0, 0, 0, &[], &[], &[], false)], false);
        bytes.extend_from_slice(b"junk");
        assert_eq!(
            inspect(&bytes, "x").expect_err("trailing").kind,
            "trailing_data"
        );

        let mut p = proto(0, 0, 1, 0, &string_constant(b"ok"), &[], &[], false);
        // Inflate the declared record length while leaving the payload intact.
        let mut altered = Vec::new();
        uleb(p[0] as u32 + 4, &mut altered);
        altered.extend_from_slice(&p[1..]);
        p = altered;
        let bytes = dump(&[p], false);
        assert_eq!(inspect(&bytes, "x").expect_err("length").kind, "truncated");
    }
}
