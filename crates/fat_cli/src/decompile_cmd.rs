//! Mechanical function decompilation through radare2 and r2ghidra.

use fat_analyze::loader::{resolve_loader_hints, LoaderHints};
use serde::Serialize;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use crate::style::Palette;

type DynResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Serialize)]
struct RawDecompileReport {
    schema_version: &'static str,
    binary: String,
    function_address: String,
    decompiler: &'static str,
    scripts: Vec<String>,
    loader_hints: LoaderHintReport,
    raw_output: String,
}

#[derive(Debug, Serialize)]
struct LoaderHintReport {
    arch: Option<String>,
    bits: Option<u32>,
    base: Option<String>,
    family: Option<String>,
    cpu: Option<String>,
    raw_blob: bool,
}

impl From<&LoaderHints> for LoaderHintReport {
    fn from(hints: &LoaderHints) -> Self {
        Self {
            arch: hints.arch.clone(),
            bits: hints.bits,
            base: hints.base.map(|value| format!("0x{value:08x}")),
            family: hints.family.clone(),
            cpu: hints.cpu.clone(),
            raw_blob: hints.is_raw_blob,
        }
    }
}

pub fn run(
    file: &Path,
    function_addr: &str,
    arch: Option<&str>,
    base: Option<&str>,
    family: Option<&str>,
    scripts: &[PathBuf],
    output_dir: Option<&Path>,
    json: bool,
    context_depth: usize,
) -> DynResult<()> {
    if !file.is_file() {
        return Err(format!("file not found: {}", file.display()).into());
    }
    validate_scripts(scripts)?;

    let address = parse_hex_address(function_addr)?;
    let user_base = parse_base_address(base)?;
    let loader_hints = resolve_loader_hints(file, arch, user_base, family)
        .map_err(|error| -> Box<dyn Error> { error.into() })?;
    let raw_output = decompile_function(file, address, context_depth, &loader_hints, scripts)?;
    let address_text = format!("0x{address:08x}");
    let binary = file
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let out_dir = output_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("fat-decompile-output"));
    fs::create_dir_all(&out_dir)?;
    let raw_path = out_dir.join(format!("{binary}_{address_text}.raw.c"));
    fs::write(&raw_path, &raw_output)?;

    if json {
        let report = RawDecompileReport {
            schema_version: "fat-decompile-raw/v1",
            binary,
            function_address: address_text,
            decompiler: "r2ghidra",
            scripts: scripts
                .iter()
                .map(|script| script.display().to_string())
                .collect(),
            loader_hints: (&loader_hints).into(),
            raw_output,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let pal = Palette::stderr();
        eprintln!(
            "{} {}",
            pal.heading("fat decompile"),
            pal.info(format!("{}:{}", file.display(), address_text))
        );
        eprintln!("raw output: {}", raw_path.display());
        let code_pal = Palette::stdout();
        println!("{}", highlight_c_pseudocode(&raw_output, &code_pal));
    }
    Ok(())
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
    let file_text = file.to_str().ok_or("file path is not valid UTF-8")?;
    let spawn_args = leak_spawn_args(&build_spawn_args(loader_hints));
    let spawn_options = r2pipe::R2PipeSpawnOptions {
        args: spawn_args,
        ..Default::default()
    };
    let mut session = r2pipe::R2Pipe::spawn(file_text, Some(spawn_options))
        .map_err(|error| format!("failed to open r2 session: {error}"))?;
    session
        .cmd("aaa")
        .map_err(|error| format!("r2 analysis failed: {error}"))?;
    apply_scripts(&mut session, scripts)?;
    let output = session
        .cmd(&format!("s {address:#x}; af; pdg"))
        .map_err(|error| format!("r2ghidra decompilation failed: {error}"))?;
    session.close();

    ensure_pseudocode(address, &output)?;
    Ok(output)
}

fn ensure_pseudocode(address: u64, output: &str) -> DynResult<()> {
    let output = output.trim();
    if output.is_empty() {
        return Err(format!(
            "r2ghidra produced no output for function at {address:#x}; ensure r2ghidra is installed and provide explicit loader hints for raw firmware"
        )
        .into());
    }
    if output.starts_with("ERROR:") || output.contains("r2pm -ci r2ghidra") {
        return Err(
            format!("r2ghidra could not decompile function at {address:#x}: {output}").into(),
        );
    }
    Ok(())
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
fn apply_scripts(session: &mut r2pipe::R2Pipe, scripts: &[PathBuf]) -> DynResult<()> {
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

fn build_spawn_args(loader_hints: &LoaderHints) -> Vec<String> {
    let mut args = vec![
        "-2".to_string(),
        "-e".to_string(),
        "bin.relocs.apply=true".to_string(),
        "-e".to_string(),
        "scr.color=0".to_string(),
        "-e".to_string(),
        "scr.interactive=false".to_string(),
    ];
    if let Some(arch) = loader_hints.arch.as_deref() {
        args.extend(["-a".to_string(), arch.to_string()]);
    }
    if let Some(bits) = loader_hints.bits {
        args.extend(["-b".to_string(), bits.to_string()]);
    }
    if let Some(base) = loader_hints.base {
        args.extend(["-m".to_string(), format!("0x{base:08x}")]);
    }
    if let Some(cpu) = loader_hints.cpu.as_deref() {
        args.extend(["-e".to_string(), format!("asm.cpu={cpu}")]);
    }
    args
}

fn leak_spawn_args(args: &[String]) -> Vec<&'static str> {
    args.iter()
        .cloned()
        .map(|arg| Box::leak(arg.into_boxed_str()) as &'static str)
        .collect()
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
        };
        let args = build_spawn_args(&hints);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(args.windows(2).any(|pair| pair == ["-a", "arm"]));
        assert!(args.windows(2).any(|pair| pair == ["-b", "16"]));
        assert!(args.windows(2).any(|pair| pair == ["-m", "0x08000000"]));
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
        let error = ensure_pseudocode(
            0x4200_abd0,
            "You need to install the plugin with r2pm -ci r2ghidra\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("could not decompile"), "{error}");
        assert!(ensure_pseudocode(0x4200_abd0, "undefined4 alarm_update(void) {}").is_ok());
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
}
