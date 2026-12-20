//! Shared shell sink matching for `shell_scan` and `shell_taint`.
//!
//! Shell sink families are regexes over a command, but a line-oriented regex
//! cannot tell a command from the same word inside another command's argument
//! (`echo "cannot mount! [$RESULT]"`). The profile can therefore declare a
//! `command_pattern` and request an unquoted argument expansion. Both shell
//! passes apply those constraints to tree-sitter-bash command nodes so the
//! audit join and the taint pass agree on what counts as a sink.

use regex::Regex;
use tree_sitter::Node;

use crate::sink_discovery::{Severity, SinkProfile};

/// Node kinds whose bytes are blanked before sink patterns are applied. These
/// are the constructs a line-oriented regex scan cannot tell apart from real
/// commands.
pub(crate) const REDACTED_KINDS: [&str; 3] = ["raw_string", "heredoc_body", "comment"];

/// One compiled shell-target sink family.
#[derive(Debug, Clone)]
pub(crate) struct CompiledShellRule {
    pub family: String,
    pub severity: Severity,
    pub pattern: Regex,
    pub command_pattern: Option<Regex>,
    pub requires_unquoted_argument: bool,
}

/// Compile the shell-target families from the selected sink profiles.
pub(crate) fn compile_shell_rules(
    profiles: &[&SinkProfile],
) -> Result<Vec<CompiledShellRule>, String> {
    let mut rules = Vec::new();
    for profile in profiles {
        for (family, definition) in &profile.families {
            let Some(pattern) = &definition.pattern else {
                // Families without a `pattern` are ELF-only seeds; they
                // contribute nothing to a shell scan.
                continue;
            };
            let regex = Regex::new(pattern).map_err(|err| {
                format!(
                    "profile '{}': family '{family}': invalid pattern: {err}",
                    profile.name
                )
            })?;
            let command_pattern = match &definition.command_pattern {
                Some(command) => Some(Regex::new(&format!("^(?:{command})$")).map_err(|err| {
                    format!(
                        "profile '{}': family '{family}': invalid command_pattern: {err}",
                        profile.name
                    )
                })?),
                None => None,
            };
            rules.push(CompiledShellRule {
                family: family.clone(),
                severity: definition.severity.unwrap_or(Severity::Medium),
                pattern: regex,
                command_pattern,
                requires_unquoted_argument: definition.requires_unquoted_argument,
            });
        }
    }
    if rules.is_empty() {
        return Err("no shell sink families carry a pattern; nothing to match".to_string());
    }
    rules.sort_by(|a, b| a.family.cmp(&b.family));
    Ok(rules)
}

/// Node text with single-quoted strings, heredoc bodies, and comments blanked.
pub(crate) fn sanitized_node_text(src: &[u8], node: Node<'_>) -> String {
    let start = node.start_byte();
    let mut bytes = src[start..node.end_byte()].to_vec();
    let mut ranges = Vec::new();
    collect_kind_ranges(node, &REDACTED_KINDS, &mut ranges);
    for (from, to) in ranges {
        for byte in bytes
            .iter_mut()
            .take(to.saturating_sub(start))
            .skip(from.saturating_sub(start))
        {
            *byte = b' ';
        }
    }
    String::from_utf8_lossy(&bytes).trim().to_string()
}

/// Apply a compiled rule to a command node. `text` must already be
/// [`sanitized_node_text`] for the same node.
pub(crate) fn rule_matches_command_text(
    rule: &CompiledShellRule,
    command: Node<'_>,
    src: &[u8],
    text: &str,
) -> bool {
    if text.is_empty() || !rule.pattern.is_match(text) {
        return false;
    }
    if let Some(command_pattern) = &rule.command_pattern {
        let names = command_names(src, command);
        if !names.iter().any(|name| command_pattern.is_match(name)) {
            return false;
        }
    }
    if rule.requires_unquoted_argument && !has_unquoted_argument_expansion(command) {
        return false;
    }
    true
}

/// Command names that can describe an invocation: the command token's basename
/// and, for BusyBox/ToyBox applet dispatch, the applet token.
pub(crate) fn command_names(src: &[u8], command: Node<'_>) -> Vec<String> {
    let Some(name_node) = command.child_by_field_name("name") else {
        return Vec::new();
    };
    let raw = truncate(&String::from_utf8_lossy(
        &src[name_node.start_byte()..name_node.end_byte()],
    ));
    let mut names = Vec::new();
    let basename = raw.rsplit('/').next().unwrap_or(&raw);
    if !basename.is_empty() {
        names.push(basename.to_string());
    }
    if matches!(basename, "busybox" | "toybox") {
        if let Some(applet) = command_argument_nodes(command).first() {
            let applet = String::from_utf8_lossy(&src[applet.start_byte()..applet.end_byte()]);
            let applet = applet.trim_matches(|c| c == '"' || c == '\'');
            let applet = applet.rsplit('/').next().unwrap_or(applet);
            if !applet.is_empty() && !applet.starts_with('-') && !names.iter().any(|n| n == applet)
            {
                names.push(applet.to_string());
            }
        }
    }
    names
}

/// Argument nodes of a shell command in source order.
pub(crate) fn command_argument_nodes<'tree>(command: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = command.walk();
    command
        .children_by_field_name("argument", &mut cursor)
        .collect()
}

/// Whether any argument contains a variable expansion outside a quoted string.
pub(crate) fn has_unquoted_argument_expansion(command: Node<'_>) -> bool {
    command_argument_nodes(command)
        .iter()
        .any(|argument| contains_unquoted_expansion(*argument))
}

fn contains_unquoted_expansion(node: Node<'_>) -> bool {
    if REDACTED_KINDS.contains(&node.kind()) {
        return false;
    }
    match node.kind() {
        // A double-quoted string prevents word splitting and globbing; its
        // interior expansions are not unquoted environment words.
        "string" | "raw_string" | "heredoc_body" | "comment" => false,
        "simple_expansion" | "expansion" => true,
        _ => {
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
            children
                .into_iter()
                .any(|child| contains_unquoted_expansion(child))
        }
    }
}

pub(crate) fn line_of(node: Node<'_>) -> u32 {
    node.start_position().row as u32 + 1
}

fn collect_kind_ranges(node: Node<'_>, kinds: &[&str], out: &mut Vec<(usize, usize)>) {
    if kinds.contains(&node.kind()) {
        out.push((node.start_byte(), node.end_byte()));
        return;
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    for child in children {
        collect_kind_ranges(child, kinds, out);
    }
}

/// Keep shell command labels readable across reports.
pub(crate) fn truncate(value: &str) -> String {
    const MAX_LABEL_CHARS: usize = 120;
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_LABEL_CHARS {
        return collapsed;
    }
    let head: String = collapsed.chars().take(MAX_LABEL_CHARS).collect();
    format!("{head}…")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink_discovery::{parse_sink_profile, SHELL_COMMAND_EXEC_PROFILE_YAML};

    fn parsed(text: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .unwrap();
        parser.parse(text, None).unwrap()
    }

    fn first_command<'a>(tree: &'a tree_sitter::Tree) -> Node<'a> {
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "command" {
                return node;
            }
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
            stack.extend(children.into_iter().rev());
        }
        panic!("no command node");
    }

    fn rule(family: &str) -> CompiledShellRule {
        let profile = parse_sink_profile(SHELL_COMMAND_EXEC_PROFILE_YAML).unwrap();
        let rules = compile_shell_rules(&[&profile]).unwrap();
        rules.into_iter().find(|r| r.family == family).unwrap()
    }

    #[test]
    fn command_pattern_rejects_words_inside_arguments() {
        let tree = parsed("echo \"cannot mount! [$RESULT]\"\n");
        let command = first_command(&tree);
        let src = "echo \"cannot mount! [$RESULT]\"\n".as_bytes();
        let text = sanitized_node_text(src, command);
        assert!(!rule_matches_command_text(
            &rule("unquoted-var-as-path"),
            command,
            src,
            &text
        ));
    }

    #[test]
    fn busybox_and_absolute_paths_match_the_command_pattern() {
        for line in [
            "busybox sed -i \"s/a/$x/g\" f",
            "/bin/sed -i \"s/a/$x/g\" f",
        ] {
            let tree = parsed(line);
            let command = first_command(&tree);
            let names = command_names(line.as_bytes(), command);
            assert!(names.iter().any(|n| n == "sed"), "{names:?}");
        }
    }

    #[test]
    fn unquoted_argument_requires_an_unquoted_expansion() {
        let quoted = "cp \"$src\" /tmp/out\n";
        let quoted_tree = parsed(quoted);
        assert!(!has_unquoted_argument_expansion(first_command(
            &quoted_tree
        )));

        let unquoted = "cp $src /tmp/out\n";
        let unquoted_tree = parsed(unquoted);
        assert!(has_unquoted_argument_expansion(first_command(
            &unquoted_tree
        )));

        let partial = "cp \"/mnt/$src\" /tmp/out\n";
        let partial_tree = parsed(partial);
        assert!(!has_unquoted_argument_expansion(first_command(
            &partial_tree
        )));
    }
}
