//! Shell-target rootfs scanning for sink profiles that declare `target: shell`.
//!
//! The ELF string-seed discovery path in [`crate::sink_discovery`] does not
//! apply to shell scripts, so this module consumes the same `SinkProfile`
//! families via their per-family regex `pattern` and scans a rootfs directory
//! of scripts on the tree-sitter-bash AST.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::shell_match::{
    compile_shell_rules, line_of, rule_matches_command_text, sanitized_node_text,
    CompiledShellRule, REDACTED_KINDS,
};
use crate::sink_discovery::{Severity, SinkProfile};

/// Scripts larger than this are skipped during the walk.
pub const MAX_SCRIPT_BYTES: u64 = 512 * 1024;

/// JSON-serializable report for a shell-target rootfs scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShellScanReport {
    pub root: String,
    #[serde(default)]
    pub profiles: Vec<String>,
    pub summary: ShellScanSummary,
    #[serde(default)]
    pub findings: Vec<ShellFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ShellScanSummary {
    #[serde(default)]
    pub files_scanned: usize,
    #[serde(default)]
    pub findings: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub families: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellFinding {
    pub file: String,
    pub line: u32,
    pub family: String,
    pub severity: Severity,
    pub matched_text: String,
}

/// Scan a rootfs directory of shell scripts against shell-target sink profiles.
///
/// Candidate files are `*.sh` or carry a shell shebang; anything over
/// [`MAX_SCRIPT_BYTES`] is skipped. Commands are matched on the shell AST so
/// a command pattern fires on the invoked command rather than on the same word
/// inside another command's argument.
pub fn scan_rootfs(root: &Path, profiles: &[&SinkProfile]) -> Result<ShellScanReport, String> {
    let rules = compile_shell_rules(profiles)?;
    let names = profiles
        .iter()
        .map(|profile| profile.name.clone())
        .collect();

    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|err| format!("failed to load the bash grammar: {err}"))?;

    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|err| format!("walking '{}': {err}", root.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if entry
            .metadata()
            .map_err(|err| format!("stat '{}': {err}", path.display()))?
            .len()
            > MAX_SCRIPT_BYTES
        {
            continue;
        }
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        if !is_shell_script(path, &bytes) {
            continue;
        }
        files_scanned += 1;
        let text = String::from_utf8_lossy(&bytes);
        let display = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        let tree = parser
            .parse(text.as_bytes(), None)
            .ok_or_else(|| format!("tree-sitter failed to parse '{display}'"))?;
        let mut seen = HashSet::new();
        scan_node(
            tree.root_node(),
            text.as_bytes(),
            &text,
            &rules,
            &display,
            &mut findings,
            &mut seen,
        );
    }

    findings.sort_by(|a, b| (&a.file, a.line, &a.family).cmp(&(&b.file, b.line, &b.family)));

    let mut families = BTreeMap::new();
    for finding in &findings {
        *families.entry(finding.family.clone()).or_insert(0) += 1;
    }

    Ok(ShellScanReport {
        root: root.display().to_string(),
        profiles: names,
        summary: ShellScanSummary {
            files_scanned,
            findings: findings.len(),
            families,
        },
        findings,
    })
}

fn scan_node(
    node: Node<'_>,
    src: &[u8],
    text: &str,
    rules: &[CompiledShellRule],
    file: &str,
    findings: &mut Vec<ShellFinding>,
    seen: &mut HashSet<(u32, String)>,
) {
    if REDACTED_KINDS.contains(&node.kind()) {
        return;
    }
    match node.kind() {
        "command" => {
            let sanitized = sanitized_node_text(src, node);
            for rule in rules {
                if rule_matches_command_text(rule, node, src, &sanitized) {
                    push_finding(node, rule, file, text, findings, seen);
                }
            }
        }
        "command_substitution" => {
            // Families without a command anchor describe the substitution
            // itself (`$(...)` / backticks) rather than an invoked command.
            let sanitized = sanitized_node_text(src, node);
            for rule in rules.iter().filter(|rule| rule.command_pattern.is_none()) {
                if rule.pattern.is_match(&sanitized) {
                    push_finding(node, rule, file, text, findings, seen);
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    for child in children {
        scan_node(child, src, text, rules, file, findings, seen);
    }
}

fn push_finding(
    node: Node<'_>,
    rule: &CompiledShellRule,
    file: &str,
    text: &str,
    findings: &mut Vec<ShellFinding>,
    seen: &mut HashSet<(u32, String)>,
) {
    let line = line_of(node);
    if !seen.insert((line, rule.family.clone())) {
        return;
    }
    let matched_text = text
        .lines()
        .nth(line.saturating_sub(1) as usize)
        .unwrap_or_default()
        .trim()
        .to_string();
    findings.push(ShellFinding {
        file: file.to_string(),
        line,
        family: rule.family.clone(),
        severity: rule.severity,
        matched_text,
    });
}

/// The matched line travels with shebang evidence so callers never reparse it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "evidence", rename_all = "lowercase")]
pub enum ScriptEvidence {
    Extension,
    Shebang { shebang: String },
}

impl ScriptEvidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Extension => "extension",
            Self::Shebang { .. } => "shebang",
        }
    }
}

fn has_shell_extension(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "sh")
}

/// Inventory only needs the first line. Avoid reading script bodies or scanning
/// through large binaries that cannot start with a shebang.
pub fn read_script_evidence(path: &Path) -> io::Result<Option<ScriptEvidence>> {
    let mut line = Vec::new();
    if !has_shell_extension(path) {
        let mut reader =
            BufReader::with_capacity(512, fs::File::open(path)?.take(MAX_SCRIPT_BYTES + 1));
        // Five bytes cover the optional UTF-8 BOM and "#!".
        reader.by_ref().take(5).read_until(b'\n', &mut line)?;
        if !without_bom(&line).starts_with(b"#!") {
            return Ok(None);
        }
        if !line.ends_with(b"\n") {
            reader.read_until(b'\n', &mut line)?;
        }
        // A newline at limit + 1 terminates a complete line exactly at the limit.
        if line.len() as u64 > MAX_SCRIPT_BYTES && !line.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shell shebang exceeds scan limit",
            ));
        }
    }
    Ok(script_evidence(path, &line))
}

fn without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

/// Classify from the path and a complete first line or the whole file.
pub fn script_evidence(path: &Path, bytes: &[u8]) -> Option<ScriptEvidence> {
    if has_shell_extension(path) {
        return Some(ScriptEvidence::Extension);
    }
    shell_shebang_line(bytes).map(|line| ScriptEvidence::Shebang {
        shebang: String::from_utf8_lossy(line).into_owned(),
    })
}

fn shell_shebang_line(bytes: &[u8]) -> Option<&[u8]> {
    if !without_bom(bytes).starts_with(b"#!") {
        return None;
    }
    let line = bytes.split(|&b| b == b'\n').next()?;
    if line.len() as u64 > MAX_SCRIPT_BYTES {
        return None;
    }
    let line = without_bom(line).trim_ascii_end();
    let body = line.strip_prefix(b"#!")?.trim_ascii_start();
    let end = body
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(body.len());
    let (program, args) = body.split_at(end);
    let is_shell = if shell_basename(program) == b"env" {
        env_shell(args)
    } else {
        let applet = args
            .trim_ascii_start()
            .split(|b| b.is_ascii_whitespace())
            .next();
        shell_command(program, applet)
    };
    is_shell.then_some(line)
}

fn shell_basename(token: &[u8]) -> &[u8] {
    token.rsplit(|byte| *byte == b'/').next().unwrap_or(token)
}

fn shell_command(program: &[u8], applet: Option<&[u8]>) -> bool {
    match shell_basename(program) {
        b"busybox" | b"toybox" => applet.is_some_and(is_shell_interpreter),
        name => is_shell_interpreter(name),
    }
}

// Parse argv as data only. The variable after -u or directory after -C
// can itself be named "sh", so consume option operands before the command.
fn env_shell(args: &[u8]) -> bool {
    let args = String::from_utf8_lossy(args);
    let args = args.trim_start();
    let args = args
        .strip_prefix("-S")
        .or_else(|| args.strip_prefix("--split-string="))
        .unwrap_or(args);
    let Ok(words) = shell_words::split(args) else {
        return false;
    };
    let mut words = words.iter().map(String::as_str).peekable();
    while let Some(option) = words.next_if(|word| word.starts_with('-')) {
        match option {
            "--" => break,
            "-u" | "--unset" | "-C" | "--chdir" | "-a" | "--argv0" => {
                words.next();
            }
            "-S" | "--split-string" | "-i" | "--ignore-environment" | "-" | "-v" | "--debug" => {}
            _ if ["-u", "-C", "-a", "--unset=", "--chdir=", "--argv0="]
                .iter()
                .any(|prefix| option.starts_with(prefix)) => {}
            _ => return false,
        }
    }
    let Some(command) = words.find(|word| !word.contains('=')) else {
        return false;
    };
    shell_command(command.as_bytes(), words.next().map(str::as_bytes))
}

fn is_shell_interpreter(name: &[u8]) -> bool {
    matches!(
        name,
        b"sh" | b"bash" | b"ash" | b"dash" | b"hush" | b"ksh" | b"mksh" | b"zsh"
    )
}

/// A file is a scan candidate when its extension is `.sh` or its first line
/// is a shell shebang.
pub fn is_shell_script(path: &Path, bytes: &[u8]) -> bool {
    script_evidence(path, bytes).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink_discovery::{parse_sink_profile, SHELL_COMMAND_EXEC_PROFILE_YAML};

    fn write_script(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn scan(root: &Path) -> ShellScanReport {
        let profile = parse_sink_profile(SHELL_COMMAND_EXEC_PROFILE_YAML).unwrap();
        scan_rootfs(root, &[&profile]).unwrap()
    }

    #[test]
    fn scanner_reports_expected_families_and_lines() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "etc/wifi.sh",
            "#!/bin/sh\nfwver=$(nvram get ver)\nsed -i \"s/old/$fwver/g\" /etc/config\n",
        );
        write_script(
            dir.path(),
            "etc/init.d/mod.sh",
            "#!/bin/sh\nmod=xt_multiport\ninsmod $mod\n",
        );
        write_script(
            dir.path(),
            "tmp-stage.sh",
            "#!/bin/sh\ncp /tmp/updater /tmp/run.sh\nsh /tmp/run.sh\n",
        );

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 3);
        assert_eq!(report.summary.findings, 3);

        let sed = report
            .findings
            .iter()
            .find(|f| f.family == "sed-var-injection")
            .expect("sed-var-injection finding");
        assert_eq!(sed.file, "etc/wifi.sh");
        assert_eq!(sed.line, 3);
        assert_eq!(sed.severity, Severity::High);

        let insmod = report
            .findings
            .iter()
            .find(|f| f.family == "insmod-var-path")
            .expect("insmod-var-path finding");
        assert_eq!(insmod.file, "etc/init.d/mod.sh");
        assert_eq!(insmod.line, 3);
        assert_eq!(insmod.severity, Severity::Medium);

        let staged = report
            .findings
            .iter()
            .find(|f| f.family == "tmpfs-staged-exec")
            .expect("tmpfs-staged-exec finding");
        assert_eq!(staged.file, "tmp-stage.sh");
        assert_eq!(staged.line, 3);
        assert_eq!(staged.severity, Severity::High);
    }

    /// Regression on the `fat sink-discovery --rootfs` path.
    #[test]
    fn scanner_flags_digit_suffixed_mkfs_variants() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "sbin/format.sh",
            concat!(
                "#!/bin/sh\n",
                "dev=$1\n",
                "mkfs.ext4 $dev\n",
                "mkfs.ext2 $dev\n",
                "mkfs.f2fs $dev\n",
                "mkfs.vfat $dev\n",
                "mount $dev /mnt/usb\n",
                "mountpoint -q $dev\n",
            ),
        );

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 1);
        let lines: Vec<u32> = report
            .findings
            .iter()
            .filter(|f| f.family == "unquoted-var-as-path")
            .map(|f| f.line)
            .collect();
        // Lines 3-7 are sinks; line 8 (`mountpoint`) must not be flagged.
        assert_eq!(lines, vec![3, 4, 5, 6, 7], "{:?}", report.findings);
        assert!(report
            .findings
            .iter()
            .all(|f| f.family == "unquoted-var-as-path"));
    }

    /// Regression on the `fat sink-discovery --rootfs` path:
    /// the four command-anchored families used to fire on any longer word
    /// ending in the command name, and must keep firing on the plain and
    /// absolute-path invocations.
    #[test]
    fn scanner_ignores_command_names_embedded_in_longer_words() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "etc/boundary.sh",
            concat!(
                "#!/bin/sh\n",
                "ver=$1\n",
                // Lines 3-6: longer words that merely end in the command name.
                "parsed -i \"s/old/$ver/g\" /etc/config\n",
                "xinsmod $ver\n",
                "flush -c \"$ver\"\n",
                "flash /tmp/$ver\n",
                // Lines 7-10: the real invocations, plain and absolute-path.
                "sed -i \"s/old/$ver/g\" /etc/config\n",
                "/sbin/insmod $ver\n",
                "/bin/sh -c \"$ver\"\n",
                "/bin/sh /tmp/run.sh\n",
            ),
        );

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 1);
        let mut hits: Vec<(u32, &str)> = report
            .findings
            .iter()
            .map(|f| (f.line, f.family.as_str()))
            .collect();
        hits.sort_unstable();
        assert_eq!(
            hits,
            vec![
                (7, "sed-var-injection"),
                (8, "insmod-var-path"),
                (9, "sh-c-var"),
                (10, "tmpfs-staged-exec"),
            ],
            "{:?}",
            report.findings
        );
    }

    /// Shell-alternation regression on the `fat sink-discovery
    /// --rootfs` path: every shell the two families name must be flagged, in
    /// plain, absolute-path and busybox-applet form, and words that merely end
    /// in a shell name must not be.
    #[test]
    fn scanner_flags_every_named_shell_but_no_longer_word() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "etc/shells.sh",
            concat!(
                "#!/bin/sh\n",
                "c=$1\n",
                // Lines 3-8: sh-c-var across the alternation.
                "ash -c \"$c\"\n",
                "/bin/bash -c \"$c\"\n",
                "busybox dash -c \"$c\"\n",
                "/system/bin/mksh -c \"$c\"\n",
                "hush -c \"$c\"\n",
                "ksh -c \"$c\"\n",
                // Lines 9-11: tmpfs-staged-exec across the alternation.
                "ash /tmp/run.sh\n",
                "/bin/bash /tmp/run.sh\n",
                "busybox hush /tmp/run.sh\n",
                // Lines 12-14: words that merely end in a shell name.
                "flush -c \"$c\"\n",
                "refresh -c \"$c\"\n",
                "flash /tmp/run.sh\n",
            ),
        );

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 1);
        let mut hits: Vec<(u32, &str)> = report
            .findings
            .iter()
            .map(|f| (f.line, f.family.as_str()))
            .collect();
        hits.sort_unstable();
        assert_eq!(
            hits,
            vec![
                (3, "sh-c-var"),
                (4, "sh-c-var"),
                (5, "sh-c-var"),
                (6, "sh-c-var"),
                (7, "sh-c-var"),
                (8, "sh-c-var"),
                (9, "tmpfs-staged-exec"),
                (10, "tmpfs-staged-exec"),
                (11, "tmpfs-staged-exec"),
            ],
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn scanner_picks_up_shebang_files_without_sh_extension() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "etc/init.d/S01setup",
            "#!/bin/sh\nsh -c \"$CMD\"\n",
        );

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 1);
        let hit = report
            .findings
            .iter()
            .find(|f| f.family == "sh-c-var")
            .expect("sh-c-var finding");
        assert_eq!(hit.line, 2);
    }

    #[test]
    fn scanner_skips_clean_scripts_and_non_scripts() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "bin/clean.sh",
            "#!/bin/sh\necho hello\nfwver=1.0\necho $fwver\nmount \"$part\" /mnt/usb\n",
        );
        write_script(dir.path(), "etc/version", "1.0.2 build 42\n");

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 1);
        assert_eq!(report.summary.findings, 0);
        assert!(report.findings.is_empty());
        assert!(report.summary.families.is_empty());
    }

    #[test]
    fn scanner_skips_oversize_files() {
        let dir = tempfile::tempdir().unwrap();
        let big = "eval \"$x\"\n".repeat(60_000); // ~720 KiB, above the cap
        write_script(dir.path(), "big.sh", &big);
        write_script(dir.path(), "small.sh", "eval \"$cmd\"\n");

        let report = scan(dir.path());

        assert_eq!(report.summary.files_scanned, 1);
        assert_eq!(report.summary.findings, 1);
        assert_eq!(report.findings[0].file, "small.sh");
    }

    #[test]
    fn scanner_report_serializes_to_json() {
        let dir = tempfile::tempdir().unwrap();
        write_script(dir.path(), "run.sh", "sh -c \"$CMD\"\n");

        let report = scan(dir.path());
        let json = serde_json::to_value(&report).unwrap();

        assert_eq!(json["findings"][0]["family"], "sh-c-var");
        assert_eq!(json["findings"][0]["severity"], "high");
        assert_eq!(json["findings"][0]["line"], 1);
        assert_eq!(json["summary"]["files_scanned"], 1);
    }

    #[test]
    fn script_evidence_prefers_extension_and_accepts_shell_shebangs() {
        let root = Path::new("/rootfs");
        assert_eq!(
            script_evidence(&root.join("bin/format_sd.sh"), b"#!/usr/bin/python\n"),
            Some(ScriptEvidence::Extension)
        );
        for line in [
            "#!/bin/sh",
            "#!/usr/bin/env bash -e",
            "#!/bin/busybox ash",
            "#!/bin/ash",
        ] {
            for ending in ["", "\n"] {
                assert_eq!(
                    script_evidence(&root.join("etc/rcS"), format!("{line}{ending}").as_bytes()),
                    Some(ScriptEvidence::Shebang {
                        shebang: line.to_owned()
                    })
                );
            }
        }
    }

    #[test]
    fn script_evidence_rejects_non_shell_shebangs() {
        let root = Path::new("/rootfs");
        assert_eq!(
            script_evidence(&root.join("usr/bin/tool"), b"#!/usr/bin/python3\n"),
            None
        );
        assert_eq!(
            script_evidence(&root.join("usr/bin/fishy"), b"#!/usr/bin/fish\n"),
            None
        );
        assert_eq!(
            script_evidence(
                &root.join("usr/local/share/php"),
                b"#!/usr/local/share/php\n"
            ),
            None
        );
        assert_eq!(
            script_evidence(&root.join("etc/version"), b"1.0.2 build 42\n"),
            None
        );
    }

    #[test]
    fn shell_shebang_line_strips_bom_and_trailing_cr() {
        assert_eq!(
            shell_shebang_line(b"\xEF\xBB\xBF#!/bin/bash\r\nset -e\n"),
            Some(&b"#!/bin/bash"[..])
        );
    }

    #[test]
    fn env_options_consume_their_operands_before_selecting_the_command() {
        for line in [
            "#!/usr/bin/env -S -u HOME bash",
            "#!/usr/bin/env -S -C /tmp sh",
            "#!/usr/bin/env -S --unset HOME --chdir /tmp /bin/bash",
            "#!/usr/bin/env -S -i FOO=bar /bin/busybox ash",
            "#!/usr/bin/env -S -- toybox sh",
            "#!/usr/bin/env -S -uHOME mksh",
            "#!/usr/bin/env --split-string=--unset=HOME zsh",
            "#!/usr/bin/env -S -C '/tmp/a b' toybox sh",
        ] {
            assert!(
                is_shell_script(Path::new("init"), line.as_bytes()),
                "{line}"
            );
        }
        for line in [
            "#!/usr/bin/env -S -u sh python3",
            "#!/usr/bin/env -S --unset bash python3",
            "#!/usr/bin/env -S -C /bin/sh python3",
            "#!/usr/bin/env -S -u sh",
            "#!/usr/bin/env -S busybox echo sh",
            "#!/usr/bin/env -S python3 bash",
            "#!/usr/bin/env --help sh",
            "#!/usr/bin/env -S -C 'unterminated sh",
        ] {
            assert!(
                !is_shell_script(Path::new("init"), line.as_bytes()),
                "{line}"
            );
        }
    }

    #[test]
    fn scanner_ignores_sink_words_inside_another_commands_argument() {
        let dir = tempfile::tempdir().unwrap();
        write_script(
            dir.path(),
            "init/config_repair.sh",
            concat!(
                "#!/bin/sh\n",
                "RESULT=$1\n",
                "echo \"(T _ T) kback can not mount! result:[$RESULT] retry...\"\n",
                "cp \"$RESULT\" /tmp/out\n",
                "cp $RESULT /tmp/out\n",
            ),
        );

        let report = scan(dir.path());
        let hits: Vec<(u32, &str)> = report
            .findings
            .iter()
            .map(|f| (f.line, f.family.as_str()))
            .collect();
        assert_eq!(hits, vec![(5, "unquoted-var-as-path")], "{hits:?}");
    }
}
