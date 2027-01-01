//! Fail-closed allowlist and fixed-prefix guards for the Bash taint engine.

use super::{
    bash_taint_path_sinks, bash_taint_url_sinks, command_name, guarded_variable_name,
    last_named_child, node_text, only_named_child, NodeMatcher, TaintSpec,
};
use std::collections::HashSet;
use tree_sitter::Node;

/// What a guard proved about a variable on the path that continues past it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum GuardFact {
    /// The value is exactly one of a fixed set of literal strings.
    Literal,
    /// The value starts with a fixed absolute directory prefix (`/a/b/*`).
    PathPrefix,
    /// The value starts with a fixed `http(s)://host/` prefix.
    UrlPrefix,
    /// The value contains no `..` (rejected by `*..*`).
    NoDotDot,
}

type GuardFacts = std::collections::HashSet<(String, GuardFact)>;

/// Which fixed-prefix proofs the current rule can honour. A literal allowlist
/// is a complete proof for every rule; a prefix only bounds a path or a URL
/// host, so it never clears a command-execution sink (`eval "$v"` with
/// `v=/tmp/x/a; rm -rf ~` still runs).
struct GuardScope {
    path: bool,
    url: bool,
}

fn call_names(matchers: &[NodeMatcher]) -> Vec<&str> {
    matchers
        .iter()
        .filter_map(|m| match m {
            NodeMatcher::Call { canonical, .. } => Some(canonical.as_str()),
            _ => None,
        })
        .collect()
}

fn guard_scope(spec: &TaintSpec) -> GuardScope {
    let sinks = call_names(&spec.sinks);
    let all_in = |set: Vec<NodeMatcher>| {
        let set = call_names(&set)
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        !sinks.is_empty()
            && sinks.len() == spec.sinks.len()
            && sinks.iter().all(|n| set.iter().any(|s| s == n))
    };
    GuardScope {
        path: all_in(bash_taint_path_sinks()),
        url: all_in(bash_taint_url_sinks()),
    }
}

/// The variables a fail-closed guard clears for the statements after it.
///
/// Only a guard that sits directly in the scope body counts: inside an `if`,
/// loop or subshell, `exit`/`return` does not stop the statements after the
/// enclosing block. Recognised shapes (the reject branch must end in `exit` or
/// `return`):
///
/// ```bash
/// [[ "$v" == /fixed/dir/* && "$v" != *..* ]] || return 1
/// if [[ "$v" != /fixed/dir/* ]]; then exit 1; fi
/// case "$v" in a|b|c) ;; *) exit 1 ;; esac
/// ```
pub(super) fn scope_guard_clears(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    resolved: &ResolvedPaths,
) -> Vec<String> {
    if !matches!(node.kind(), "list" | "if_statement" | "case_statement") || !in_scope_body(node) {
        return Vec::new();
    }
    let Some(facts) = guard_facts(node, source) else {
        return Vec::new();
    };
    let scope = guard_scope(spec);
    let mut cleared: Vec<String> = Vec::new();
    for (var, fact) in &facts {
        let proven = match fact {
            GuardFact::Literal => true,
            // A resolved path has no `..` or symlink left, so the prefix is the
            // whole proof. Any other value also needs the `..` rejection.
            GuardFact::PathPrefix => {
                scope.path
                    && (resolved.holds(var) || facts.contains(&(var.clone(), GuardFact::NoDotDot)))
            }
            GuardFact::UrlPrefix => scope.url,
            GuardFact::NoDotDot => false,
        };
        if proven && !cleared.contains(var) {
            cleared.push(var.clone());
        }
    }
    cleared
}

/// True when `node` is a direct statement of the program or of a function body.
fn in_scope_body(node: Node<'_>) -> bool {
    match node.parent() {
        Some(p) if p.kind() == "program" => true,
        Some(p) if p.kind() == "compound_statement" => p
            .parent()
            .is_some_and(|g| g.kind() == "function_definition"),
        _ => false,
    }
}

fn guard_facts(node: Node<'_>, source: &str) -> Option<GuardFacts> {
    match node.kind() {
        // `[[ C ]] || exit`: the rest runs only when C held.
        "list" => {
            if node.named_child_count() != 2 {
                return None;
            }
            let mut cursor = node.walk();
            let ops: Vec<&str> = node
                .children(&mut cursor)
                .filter(|c| !c.is_named())
                .map(|c| node_text(c, source))
                .collect();
            if ops != ["||"] || !is_terminator_block(node.named_child(1)?, source) {
                return None;
            }
            Some(expr_facts(node.named_child(0)?, source, true))
        }
        // `if C; then …exit; fi`: the rest runs only when C failed.
        "if_statement" => {
            let condition = node.child_by_field_name("condition")?;
            let mut cursor = node.walk();
            let mut last_body = None;
            for (i, child) in node.children(&mut cursor).enumerate() {
                if node.field_name_for_child(i as u32) == Some("condition") || !child.is_named() {
                    continue;
                }
                if child.kind() != "command" {
                    // `elif` / `else` or a nested compound form.
                    return None;
                }
                last_body = Some(child);
            }
            if !is_terminator_block(last_body?, source) {
                return None;
            }
            Some(expr_facts(condition, source, false))
        }
        "case_statement" => case_facts(node, source),
        _ => None,
    }
}

fn is_terminator_block(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "command" => matches!(
            command_name(node, source).as_deref(),
            Some("exit" | "return")
        ),
        "compound_statement" => last_named_child(node)
            .is_some_and(|last| last.kind() == "command" && is_terminator_block(last, source)),
        _ => false,
    }
}

/// Facts that hold after evaluating `node` when it came out `truth`.
fn expr_facts(node: Node<'_>, source: &str, truth: bool) -> GuardFacts {
    let empty = GuardFacts::new();
    match node.kind() {
        "test_command" | "parenthesized_expression" => match only_named_child(node) {
            Some(inner) => expr_facts(inner, source, truth),
            None => empty,
        },
        "unary_expression" => {
            let negation = node
                .child_by_field_name("operator")
                .is_some_and(|op| node_text(op, source) == "!");
            match (negation, last_named_child(node)) {
                (true, Some(inner)) => expr_facts(inner, source, !truth),
                _ => empty,
            }
        }
        "binary_expression" => {
            let (Some(op), Some(left), Some(right)) = (
                node.child_by_field_name("operator"),
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return empty;
            };
            match node_text(op, source) {
                oper @ ("&&" | "||") => {
                    let l = expr_facts(left, source, truth);
                    let r = expr_facts(right, source, truth);
                    // `a && b` true and `a || b` false hold both sides; the
                    // other two only hold what both sides share.
                    if (oper == "&&") == truth {
                        l.union(&r).cloned().collect()
                    } else {
                        l.intersection(&r).cloned().collect()
                    }
                }
                cmp @ ("==" | "=" | "!=") => {
                    let matched = (cmp != "!=") == truth;
                    let Some(var) = guarded_variable_name(left) else {
                        return empty;
                    };
                    let var = node_text(var, source).to_string();
                    pattern_facts(right, source, matched)
                        .into_iter()
                        .map(|f| (var.clone(), f))
                        .collect()
                }
                _ => empty,
            }
        }
        _ => empty,
    }
}

/// Facts from a value matching (`matched`) or not matching a glob pattern.
fn pattern_facts(pattern: Node<'_>, source: &str, matched: bool) -> Vec<GuardFact> {
    let Some(segments) = pattern_segments(pattern, source) else {
        return Vec::new();
    };
    if !matched {
        return if is_bare_pattern(&Some(segments), "*..*") {
            vec![GuardFact::NoDotDot]
        } else {
            Vec::new()
        };
    }
    segments_facts(&segments)
}

fn segments_facts(segments: &[(String, bool)]) -> Vec<GuardFact> {
    match literal_or_prefix(segments) {
        Some((_, false)) => vec![GuardFact::Literal],
        Some((prefix, true)) => prefix_facts(&prefix),
        None => Vec::new(),
    }
}

fn is_bare_pattern(segments: &Option<Vec<(String, bool)>>, text: &str) -> bool {
    segments
        .as_ref()
        .is_some_and(|v| v.len() == 1 && !v[0].1 && v[0].0 == text)
}

fn prefix_facts(prefix: &str) -> Vec<GuardFact> {
    let mut facts = Vec::new();
    if prefix.len() > 1
        && prefix.starts_with('/')
        && prefix.ends_with('/')
        && !prefix.split('/').any(|c| c == "..")
    {
        facts.push(GuardFact::PathPrefix);
    }
    if let Some(rest) = prefix
        .strip_prefix("https://")
        .or_else(|| prefix.strip_prefix("http://"))
    {
        if let Some((host, _)) = rest.split_once('/') {
            let host_ok = !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
            if host_ok && prefix.ends_with('/') {
                facts.push(GuardFact::UrlPrefix);
            }
        }
    }
    facts
}

/// Split a pattern operand into `(text, quoted)` segments. Anything with an
/// expansion, escape or substitution is not a fixed pattern.
fn pattern_segments(node: Node<'_>, source: &str) -> Option<Vec<(String, bool)>> {
    match node.kind() {
        "word" | "extglob_pattern" | "number" => {
            let text = node_text(node, source);
            (!text.contains('\\')).then(|| vec![(text.to_string(), false)])
        }
        "string" => {
            let text = node_text(node, source);
            let inner = text.strip_prefix('"')?.strip_suffix('"')?;
            (!inner.contains(['\\', '$', '`'])).then(|| vec![(inner.to_string(), true)])
        }
        "raw_string" => {
            let text = node_text(node, source);
            let inner = text.strip_prefix('\'')?.strip_suffix('\'')?;
            Some(vec![(inner.to_string(), true)])
        }
        "concatenation" => {
            let mut out = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                out.extend(pattern_segments(child, source)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// `(text, true)` for `literal-prefix*`, `(text, false)` for a pure literal.
fn literal_or_prefix(segments: &[(String, bool)]) -> Option<(String, bool)> {
    let mut text = String::new();
    let last = segments.len().checked_sub(1)?;
    for (i, (seg, quoted)) in segments.iter().enumerate() {
        if *quoted {
            text.push_str(seg);
            continue;
        }
        let mut chars = seg.chars().peekable();
        while let Some(c) = chars.next() {
            if c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '/' | ':' | '@' | '%' | '+' | '=' | ',' | '-')
            {
                text.push(c);
            } else if c == '*' && i == last && chars.peek().is_none() && !text.is_empty() {
                return Some((text, true));
            } else {
                return None;
            }
        }
    }
    (!text.is_empty()).then_some((text, false))
}

/// Variables that currently hold the output of `realpath` or `readlink -f`.
///
/// The output is an absolute path with every `..` and symlink resolved, so a
/// fixed-prefix check on it bounds the file the value names. Recording is
/// conservative: only an assignment that always runs (a direct statement of the
/// scope body, `local`/`export` of it, or the left side of `|| …`) counts, and
/// any other write to the name forgets it.
#[derive(Default)]
pub(super) struct ResolvedPaths(HashSet<String>);

impl ResolvedPaths {
    fn holds(&self, var: &str) -> bool {
        self.0.contains(var)
    }

    /// Update for `name=value`.
    pub(super) fn assigned(&mut self, node: Node<'_>, source: &str) {
        let Some(name) = node
            .child_by_field_name("name")
            .filter(|n| n.kind() == "variable_name")
            .map(|n| node_text(n, source))
        else {
            return;
        };
        let resolves = node
            .child_by_field_name("value")
            .is_some_and(|v| is_resolver_output(v, source));
        if resolves && always_runs(node) {
            self.0.insert(name.to_string());
        } else {
            self.0.remove(name);
        }
    }

    /// Forget every name a builtin may write (`read p`, `mapfile p`, `getopts o p`,
    /// `printf -v p`, `unset p`). Over-forgetting only costs a finding.
    pub(super) fn written_by_command(&mut self, node: Node<'_>, source: &str) {
        if !matches!(
            command_name(node, source).as_deref(),
            Some("read" | "mapfile" | "readarray" | "getopts" | "printf" | "unset")
        ) {
            return;
        }
        let mut cursor = node.walk();
        for (i, child) in node.children(&mut cursor).enumerate() {
            if node.field_name_for_child(i as u32) == Some("argument") && child.kind() == "word" {
                self.0.remove(node_text(child, source));
            }
        }
    }

    /// Forget the loop variable of `for p in …`.
    pub(super) fn looped(&mut self, node: Node<'_>, source: &str) {
        if let Some(var) = node.child_by_field_name("variable") {
            self.0.remove(node_text(var, source));
        }
    }
}

/// True when the assignment runs on every pass through the scope body.
fn always_runs(assignment: Node<'_>) -> bool {
    let mut node = assignment;
    while let Some(parent) = node.parent() {
        let first_of_list = parent.kind() == "list" && parent.named_child(0) == Some(node);
        if parent.kind() != "declaration_command" && !first_of_list {
            break;
        }
        node = parent;
    }
    in_scope_body(node)
}

/// `$(realpath -- "$x")`, `"$(readlink -f "$x")"` and the backtick forms: one
/// command whose single operand is canonicalised and whose output is not
/// rewritten (`-s`, `--relative-to`, a pipeline) before it is assigned.
fn is_resolver_output(value: Node<'_>, source: &str) -> bool {
    let subst = match value.kind() {
        "command_substitution" => value,
        "string" => {
            let Some(inner) = only_named_child(value) else {
                return false;
            };
            let exact = format!("\"{}\"", node_text(inner, source));
            if inner.kind() != "command_substitution" || node_text(value, source) != exact {
                return false;
            }
            inner
        }
        _ => return false,
    };
    let Some(body) = only_named_child(subst) else {
        return false;
    };
    let command = if body.kind() == "redirected_statement" {
        // `p=$(realpath -- "$1" 2>/dev/null)`: only discarding stderr keeps
        // captured stdout intact. Redirecting stdout drops the value; `2>&1`,
        // `/dev/stdout`, or process substitutions can pollute captured stdout.
        if !redirects_stderr_to_dev_null(body, source) {
            return false;
        }
        let Some(cmd) = body.child_by_field_name("body") else {
            return false;
        };
        cmd
    } else {
        body
    };
    command.kind() == "command"
        && command.child_by_field_name("redirect").is_none()
        && canonicalises_one_operand(command, source)
}

/// True when every redirect on `node` sends fd 2 to `/dev/null`, leaving stdout
/// (the value the substitution captures) untouched.
fn redirects_stderr_to_dev_null(node: Node<'_>, source: &str) -> bool {
    let mut cursor = node.walk();
    let mut seen = false;
    for (i, child) in node.children(&mut cursor).enumerate() {
        if !child.is_named() || node.field_name_for_child(i as u32) == Some("body") {
            continue;
        }
        seen = true;
        if node.field_name_for_child(i as u32) != Some("redirect")
            || child.kind() != "file_redirect"
            || child
                .child_by_field_name("descriptor")
                .is_none_or(|d| node_text(d, source) != "2")
        {
            return false;
        }
        let mut op_cursor = child.walk();
        let mut ops = child
            .children(&mut op_cursor)
            .filter(|c| !c.is_named())
            .map(|c| node_text(c, source));
        let mut dest_cursor = child.walk();
        let mut dests = child.children_by_field_name("destination", &mut dest_cursor);
        let single_dev_null = match (dests.next(), dests.next()) {
            (Some(dest), None) => is_dev_null(dest, source),
            _ => false,
        };
        if !matches!((ops.next(), ops.next()), (Some(">" | ">>"), None)) || !single_dev_null {
            return false;
        }
    }
    seen
}

fn is_dev_null(node: Node<'_>, source: &str) -> bool {
    let text = node_text(node, source);
    match node.kind() {
        "word" => text == "/dev/null",
        "string" => text == "\"/dev/null\"",
        "raw_string" => text == "'/dev/null'",
        _ => false,
    }
}

fn canonicalises_one_operand(command: Node<'_>, source: &str) -> bool {
    // (command, short flags that keep the output a resolved path, long flags
    // likewise, short and long flags that actually do the resolving)
    let (short, long, resolving_short, resolving_long): (&str, &[&str], &str, &[&str]) =
        match command_name(command, source).as_deref() {
            Some("realpath") => (
                "emqP",
                &[
                    "--canonicalize-existing",
                    "--canonicalize-missing",
                    "--quiet",
                    "--physical",
                ],
                "",
                &[],
            ),
            Some("readlink") => (
                "femnqsv",
                &[
                    "--canonicalize",
                    "--canonicalize-existing",
                    "--canonicalize-missing",
                    "--no-newline",
                    "--quiet",
                    "--silent",
                    "--verbose",
                ],
                "fem",
                &[
                    "--canonicalize",
                    "--canonicalize-existing",
                    "--canonicalize-missing",
                ],
            ),
            _ => return false,
        };
    let needs_flag = !resolving_short.is_empty();
    let mut resolves = !needs_flag;
    let mut operands = 0;
    let mut options_ended = false;
    let mut cursor = command.walk();
    for (i, arg) in command.children(&mut cursor).enumerate() {
        if command.field_name_for_child(i as u32) != Some("argument") {
            continue;
        }
        let text = node_text(arg, source);
        if options_ended || arg.kind() != "word" || !text.starts_with('-') || text == "-" {
            operands += 1;
        } else if text == "--" {
            options_ended = true;
        } else if let Some(flags) = text.strip_prefix("--") {
            let flag = format!("--{}", flags.split('=').next().unwrap_or(flags));
            if !long.contains(&flag.as_str()) || flags.contains('=') {
                return false;
            }
            resolves |= resolving_long.contains(&flag.as_str());
        } else {
            let flags = &text[1..];
            if !flags.chars().all(|c| short.contains(c)) {
                return false;
            }
            resolves |= flags.chars().any(|c| resolving_short.contains(c));
        }
    }
    resolves && operands == 1
}

/// `case "$v" in … esac` where every arm that lets execution continue proves
/// the same fact and the catch-all arm rejects.
fn case_facts(node: Node<'_>, source: &str) -> Option<GuardFacts> {
    let var = node_text(
        guarded_variable_name(node.child_by_field_name("value")?)?,
        source,
    )
    .to_string();
    let mut cursor = node.walk();
    let mut default_rejects = false;
    let mut dotdot_rejected = false;
    let mut continuing: Vec<Vec<GuardFact>> = Vec::new();
    for item in node.named_children(&mut cursor) {
        if item.kind() != "case_item" {
            continue;
        }
        let text = node_text(item, source).trim_end();
        if text.ends_with(";&") || text.ends_with(";;&") {
            return None;
        }
        let mut c2 = item.walk();
        let mut patterns = Vec::new();
        let mut last_cmd = None;
        for (i, child) in item.children(&mut c2).enumerate() {
            if item.field_name_for_child(i as u32) == Some("value") {
                patterns.push(child);
            } else if child.is_named() {
                last_cmd = Some(child);
            }
        }
        let rejects = last_cmd.is_some_and(|c| is_terminator_block(c, source));
        let segs: Vec<Option<Vec<(String, bool)>>> = patterns
            .iter()
            .map(|p| pattern_segments(*p, source))
            .collect();
        if rejects {
            default_rejects |= segs.iter().any(|s| is_bare_pattern(s, "*"));
            if continuing.is_empty() && segs.iter().any(|s| is_bare_pattern(s, "*..*")) {
                dotdot_rejected = true;
            }
        } else {
            // The arm's guarantee is the weakest of its patterns.
            let mut arm: Option<Vec<GuardFact>> = None;
            for s in &segs {
                let f = s.as_deref().map(segments_facts).unwrap_or_default();
                arm = Some(match arm {
                    None => f,
                    Some(prev) => prev.into_iter().filter(|x| f.contains(x)).collect(),
                });
            }
            continuing.push(arm.unwrap_or_default());
        }
    }
    if !default_rejects || continuing.is_empty() {
        return None;
    }
    let mut common = continuing[0].clone();
    for arm in &continuing[1..] {
        common.retain(|x| arm.contains(x));
    }
    let mut facts: GuardFacts = common.into_iter().map(|f| (var.clone(), f)).collect();
    if dotdot_rejected {
        facts.insert((var, GuardFact::NoDotDot));
    }
    Some(facts)
}

pub(super) fn rewrites_positional_parameters(node: Node<'_>, source: &str) -> bool {
    match command_name(node, source).as_deref() {
        Some("shift") => true,
        Some("set") => node
            .child_by_field_name("argument")
            .is_some_and(|a| node_text(a, source) == "--"),
        _ => false,
    }
}
