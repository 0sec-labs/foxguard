//! Intraprocedural, flow-insensitive taint analysis for Bash / shell scripts.
//!
//! # Scope
//!
//! Mirrors the other language engines (`ruby_taint`, `php_taint`) in spirit,
//! but Bash has no rich expression grammar — taint flows through *shell
//! variables* and *command substitutions*:
//!
//! - **Per scope.** The top-level program body and each `function_definition`
//!   body are analyzed independently as a scope. (Bash command-injection rules
//!   apply to both top-level scripts and functions.)
//! - **Per file.** No cross-file analysis.
//! - **Flow-insensitive.** Statements are processed in source order.
//!
//! # Bash grammar node kinds used here (tree-sitter-bash)
//!
//! - `program` — the file root; top-level statements are direct children.
//! - `function_definition` — fields: `name` (`word`), `body`
//!   (`compound_statement`).
//! - `variable_assignment` — fields: `name` (`variable_name`), `value`
//!   (a `command_substitution`, `string`, `word`, `simple_expansion`, …).
//! - `command` — fields: `name` (`command_name`), and repeated `argument`
//!   children (`word`, `string`, `simple_expansion`, `raw_string`).
//! - `command_substitution` — `$(...)`; wraps a `command` or `pipeline`.
//!   Backtick substitution parses to the same `command_substitution` kind.
//! - `pipeline` — `cmd | cmd | …`; children are `command` nodes.
//! - `simple_expansion` — `$var`; child `variable_name`.
//! - `expansion` — `${var}` / `${var:-default}`; child `variable_name`.
//! - `string` — `"..."`; carries `simple_expansion` / `expansion` children for
//!   interpolation.
//!
//! # Matcher interpretation
//!
//! The Semgrep bridge compiles Bash command shapes to [`NodeMatcher::Call`]
//! matchers keyed by *command name*:
//!
//! - A **source** `Call { canonical }` matches a `command_substitution` whose
//!   relevant command name equals `canonical` (e.g. `$(curl ...)` → `curl`,
//!   `$(cat | jq ...)` → `jq`).
//! - A **sink** `Call { canonical }` matches a `command` whose command name
//!   equals `canonical` and one of whose arguments expands a tainted variable
//!   (e.g. `eval "$x"`, `bash -c "$x"`, `cat $x`).
//! - A **sanitizer** `Call { canonical }` matches a `command` whose command
//!   name equals `canonical`; a variable assigned from such a command (e.g.
//!   `safe=$(realpath "$x")`) is treated as clean.

use crate::rules::common::{walk_tree, AliasTable};
use crate::rules::taint_engine::{node_text, taint_finding_for_node, TaintState};
pub use crate::rules::taint_engine::{NodeMatcher, TaintFinding, TaintSpec};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

mod guards;
use guards::{rewrites_positional_parameters, scope_guard_clears, ResolvedPaths};

// ─── Public API ──────────────────────────────────────────────────────────────

/// Run the Bash taint engine over the top-level program scope and every
/// `function_definition` body inside `root`, returning one [`TaintFinding`]
/// per source→sink flow discovered.
pub fn analyze_tree(
    root: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    _aliases: Option<&AliasTable>,
) -> Vec<TaintFinding> {
    analyze_with_calls(root, source, spec, None)
}

// Recheck local call evidence separately so strict and external rules keep
// the original flows, including those with hypothetical indirect callers.
pub(super) fn analyze_with_calls(
    root: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    mut review_tags: Option<&mut HashMap<usize, &'static str>>,
) -> Vec<TaintFinding> {
    let mut findings = Vec::new();

    // Scope 1: the top-level program body (statements not inside any function).
    let mut top_state = TaintState::default();
    seed_parameter_sources(root, spec, &mut top_state);
    let mut top_resolved = ResolvedPaths::default();
    walk_scope(
        root,
        source,
        spec,
        &mut top_state,
        &mut top_resolved,
        &mut findings,
        true,
    );

    // Scope 2..n: each function body, analyzed independently.
    let mut fixed_args = None;
    let paths = path_sinks_only(spec);
    let urls = !spec.sinks.is_empty() && spec.sinks.iter().all(|m| {
        matches!(m, NodeMatcher::Call { canonical, .. } if matches!(canonical.as_str(), "curl" | "wget"))
    });
    collect_function_defs(root, &mut |func| {
        if let Some(body) = func.child_by_field_name("body") {
            let mut state = TaintState::default();
            seed_parameter_sources(func, spec, &mut state);
            let calls = fixed_args.get_or_insert_with(|| {
                if source.starts_with("#!")
                    && !root.has_error()
                    && (paths || (urls && review_tags.is_some()))
                {
                    literal_call_arguments(root, source)
                } else {
                    HelperCalls::default()
                }
            });
            let fixed = func
                .child_by_field_name("name")
                .and_then(|n| calls.arguments.get(node_text(n, source)))
                .copied()
                .unwrap_or_default();
            let strict = if paths && !calls.configured_dispatch {
                fixed.prefix
            } else {
                0
            };
            let clear_fixed = |state: &mut TaintState, mask: u16| {
                for (i, param) in ["1", "2", "3", "4", "5", "6", "7", "8", "9"]
                    .iter()
                    .enumerate()
                {
                    if mask & (1 << i) != 0 {
                        state.clear(param);
                    }
                }
            };
            clear_fixed(&mut state, strict);
            let start = findings.len();
            let mut resolved = ResolvedPaths::default();
            walk_scope(
                body,
                source,
                spec,
                &mut state,
                &mut resolved,
                &mut findings,
                false,
            );
            if fixed.positions != strict && findings.len() > start {
                if let Some(review) = review_tags.as_deref_mut() {
                    // Re-evaluate just this helper: a second tainted operand,
                    // shift, read, or reassignment must still win.
                    let mut direct = Vec::new();
                    let mut state = TaintState::default();
                    seed_parameter_sources(func, spec, &mut state);
                    clear_fixed(&mut state, fixed.positions);
                    walk_scope(
                        body,
                        source,
                        spec,
                        &mut state,
                        &mut ResolvedPaths::default(),
                        &mut direct,
                        false,
                    );
                    for hit in &findings[start..] {
                        if !direct
                            .iter()
                            .any(|other| other.sink_start_byte == hit.sink_start_byte)
                        {
                            review.insert(
                                hit.sink_start_byte,
                                if calls.configured_dispatch {
                                    "indirect-helper"
                                } else {
                                    "fixed-helper"
                                },
                            );
                        }
                    }
                }
            }
        }
    });

    findings
}

#[derive(Clone, Copy, Default)]
struct FixedArguments {
    // Bit i denotes argument i+1. Keep the original path-only literal prefix
    // separate from the additional positional evidence used by default.
    prefix: u16,
    positions: u16,
}

#[derive(Default)]
struct HelperCalls<'a> {
    arguments: HashMap<&'a str, FixedArguments>,
    configured_dispatch: bool,
}

// Only a literal EXIT cleanup, not a trap that could invoke a helper.
fn cleanup_trap(command: Node<'_>, source: &str) -> bool {
    let mut cursor = command.walk();
    let mut args = command.children_by_field_name("argument", &mut cursor);
    let Some(body) = args.next().filter(|n| n.kind() == "raw_string") else {
        return false;
    };
    let text = node_text(body, source);
    let Some(var) = text
        .strip_prefix(r#"'rm -rf "$"#)
        .and_then(|s| s.strip_suffix(r#""'"#))
    else {
        return false;
    };
    !var.is_empty()
        && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && args
            .next()
            .is_some_and(|signal| node_text(signal, source) == "EXIT")
        && args.next().is_none()
}

// One quoted scalar preserves subsequent positions. Unquoted expansions,
// globs and "$@" can shift later words, so stop at the first uncertain width.
fn fixed_arguments(command: Node<'_>, source: &str) -> FixedArguments {
    let mut fixed = FixedArguments::default();
    let mut cursor = command.walk();
    for (i, arg) in command
        .children_by_field_name("argument", &mut cursor)
        .take(9)
        .enumerate()
    {
        let text = node_text(arg, source);
        let word = match arg.kind() {
            "word" | "number" => text,
            "string" | "raw_string" if text.len() >= 2 => &text[1..text.len() - 1],
            _ => break,
        };
        if !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
        {
            fixed.positions |= 1 << i;
            if !word.contains(':') && fixed.prefix == (1 << i) - 1 {
                fixed.prefix |= 1 << i;
            }
        } else {
            let scalar = arg.kind() == "string"
                && word.strip_prefix('$').is_some_and(|v| {
                    !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                });
            if arg.kind() != "raw_string" && !scalar {
                break;
            }
        }
    }
    fixed
}

fn literal_call_arguments<'a>(root: Node<'_>, source: &'a str) -> HelperCalls<'a> {
    let mut calls = HelperCalls::default();
    let mut tools = HashMap::new();
    let mut defaults = HashSet::new();
    let mut indirect = false;
    walk_tree(root, source, &mut |node, _| {
        if indirect {
            return;
        }
        if node.kind() == "variable_assignment" {
            if let Some(var) = node.child_by_field_name("name") {
                let key = node_text(var, source);
                tools.remove(key);
                if node.parent() == Some(root) {
                    if let Some(value) = node.child_by_field_name("value") {
                        if let Some(tool) = configured_tool(node_text(value, source)) {
                            tools.insert(key, tool);
                        }
                    }
                }
            }
        }
        if node.kind() == "declaration_command" {
            let text = node_text(node, source);
            if text.starts_with("export ") && text.contains("-f") {
                indirect = true;
            }
        }
        if node.kind() != "command" {
            return;
        }
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name, source);
        if name == "trap" && cleanup_trap(node, source) {
            return;
        }
        if let Some(&tool) = name
            .strip_prefix(r#""$"#)
            .and_then(|n| n.strip_suffix('"'))
            .and_then(|n| tools.get(n))
        {
            defaults.insert(tool);
            calls.configured_dispatch = true;
            return;
        }
        if matches!(name, "eval" | "source" | "." | "alias" | "trap")
            || name.contains(['$', '`', '"', '\'', '\\'])
        {
            indirect = true;
            return;
        }
        let fixed = fixed_arguments(node, source);
        calls
            .arguments
            .entry(name)
            .and_modify(|existing| {
                existing.prefix &= fixed.prefix;
                existing.positions &= fixed.positions;
            })
            .or_insert(fixed);
    });
    if indirect {
        calls.arguments.clear();
    } else {
        calls.arguments.retain(|name, _| !defaults.contains(name));
    }
    calls
}

// Recognize a configured executable, never positional input, command
// substitution or an arbitrary variable selected by the script's caller.
fn configured_tool(text: &str) -> Option<&str> {
    let inner = text.strip_prefix(r#""${"#)?.strip_suffix(r#"}""#)?;
    let (var, fallback) = inner.split_once(":-")?;
    if !var.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let name = fallback.rsplit('/').next()?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || fallback.contains(['`', ';', '\n', ' ', '(', ')'])
    {
        return None;
    }
    Some(name)
}

/// Seed a scope's taint state from `ParamName` sources.
///
/// Bash positional/special parameters (`$1`…`$9`, `$@`, `$*`, `$REPLY`) carry
/// untrusted script input. A `ParamName` source compiles each such name into a
/// pre-tainted variable so a later expansion (`eval "$1"`) is recognised as a
/// flow without an intervening assignment. The seed line is the scope's first
/// line (the parameters are "introduced" at scope entry).
fn seed_parameter_sources(scope_node: Node<'_>, spec: &TaintSpec, state: &mut TaintState) {
    let line = scope_node.start_position().row + 1;
    for matcher in &spec.sources {
        if let NodeMatcher::ParamName { names, description } = matcher {
            for name in names {
                state.taint(name.clone(), description.clone(), line);
            }
        }
    }
}

// ─── Built-in specs ──────────────────────────────────────────────────────────

/// All Bash taint rule IDs paired with their specs.
pub fn bash_taint_rule_specs() -> Vec<(&'static str, TaintSpec)> {
    vec![
        ("bash/taint-command-injection", command_injection_spec()),
        ("bash/taint-path-traversal", path_traversal_spec()),
        ("bash/taint-ssrf", ssrf_spec()),
    ]
}

pub(super) const PARAM_SOURCE: &str = "shell parameter ($1, $@, $REPLY, …)";

/// Shared sources for Bash taint rules.
///
/// Two source shapes the engine actually fires on:
///
/// * `ParamName` — positional/special parameters (`$1`…`$9`, `$@`, `$*`,
///   `$REPLY`) seeded as pre-tainted at scope entry (see
///   [`seed_parameter_sources`]).
/// * `Call` — a value that introduces untrusted data, matched either against a
///   command name inside a `$(…)` substitution (`$(curl …)`, `$(cat …)`) or, for
///   the stdin-reader builtins, against the command that writes a variable
///   (`read VAR`) (see [`handle_read_source`]).
pub fn bash_taint_sources() -> Vec<NodeMatcher> {
    let mut sources = vec![NodeMatcher::ParamName {
        names: [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "@", "*", "REPLY",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
        description: PARAM_SOURCE.into(),
    }];
    // Stdin reader builtin: `read VAR` taints VAR.
    sources.push(NodeMatcher::Call {
        canonical: "read".into(),
        description: "read (stdin)".into(),
    });
    // Command-substitution sources: `var=$(curl …)`, `var=$(cat …)`.
    for (cmd, desc) in [
        ("curl", "$(curl …)"),
        ("wget", "$(wget …)"),
        ("cat", "$(cat …)"),
    ] {
        sources.push(NodeMatcher::Call {
            canonical: cmd.into(),
            description: desc.into(),
        });
    }
    sources
}

/// Shared sanitizers for Bash taint rules. `printf %q` shell-quotes its input,
/// so a value assigned from `$(printf %q "$x")` is treated as clean.
pub fn bash_taint_sanitizers() -> Vec<NodeMatcher> {
    vec![NodeMatcher::Call {
        canonical: "printf".into(),
        description: "printf %q (shell-quoted)".into(),
    }]
}

/// Command-execution sinks: a tainted value expanded into the arguments of one
/// of these commands is a shell command-injection.
pub fn bash_taint_sinks() -> Vec<NodeMatcher> {
    [
        ("eval", "eval"),
        ("bash", "bash -c"),
        ("sh", "sh -c"),
        ("source", "source"),
        (".", ". (source)"),
        ("system", "system"),
    ]
    .iter()
    .map(|(cmd, desc)| NodeMatcher::Call {
        canonical: (*cmd).into(),
        description: (*desc).into(),
    })
    .collect()
}

fn command_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: bash_taint_sources(),
        sinks: bash_taint_sinks(),
        sanitizers: bash_taint_sanitizers(),
    }
}

/// File-operation sinks: a tainted value expanded into the path argument of one
/// of these commands lets an attacker read, overwrite, or delete an arbitrary
/// path (directory/path traversal). Each is matched by *command name* exactly
/// like the command-injection sinks — the engine scans the command's word
/// arguments for a tainted expansion (`cat "$f"`, `rm "$1"`).
pub fn bash_taint_path_sinks() -> Vec<NodeMatcher> {
    PATH_SINKS
        .iter()
        .map(|(cmd, desc)| NodeMatcher::Call {
            canonical: (*cmd).into(),
            description: (*desc).into(),
        })
        .collect()
}

const PATH_SINKS: &[(&str, &str)] = &[
    ("cat", "cat <tainted path>"),
    ("head", "head <tainted path>"),
    ("tail", "tail <tainted path>"),
    ("rm", "rm <tainted path>"),
    ("cp", "cp <tainted path>"),
    ("mv", "mv <tainted path>"),
    ("tee", "tee <tainted path>"),
];

fn path_sinks_only(spec: &TaintSpec) -> bool {
    !spec.sinks.is_empty() && spec.sinks.iter().all(|m| {
        matches!(m, NodeMatcher::Call { canonical, .. } if PATH_SINKS.iter().any(|(name, _)| canonical == name))
    })
}

fn path_traversal_spec() -> TaintSpec {
    TaintSpec {
        sources: bash_taint_sources(),
        sinks: bash_taint_path_sinks(),
        sanitizers: Vec::new(),
    }
}

/// Network-fetch sinks: a tainted value expanded into the URL argument of
/// `curl`/`wget` lets an attacker point the request at an arbitrary host
/// (server-side request forgery).
pub fn bash_taint_url_sinks() -> Vec<NodeMatcher> {
    [
        ("curl", "curl <tainted URL>"),
        ("wget", "wget <tainted URL>"),
    ]
    .iter()
    .map(|(cmd, desc)| NodeMatcher::Call {
        canonical: (*cmd).into(),
        description: (*desc).into(),
    })
    .collect()
}

fn ssrf_spec() -> TaintSpec {
    TaintSpec {
        sources: bash_taint_sources(),
        sinks: bash_taint_url_sinks(),
        sanitizers: Vec::new(),
    }
}

// ─── Scope walking ─────────────────────────────────────────────────────────

/// The exact release-version allowlist used before interpolating a version into
/// a GitHub release URL. It excludes URL delimiters, so a value accepted by it
/// cannot change the URL's scheme, host, path hierarchy, query, or fragment.
const RELEASE_VERSION_ALLOWLIST: &str = r"^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$";

/// Return the variable protected by the action's fail-closed release-version
/// guard. This intentionally recognises one narrow shape rather than treating
/// arbitrary Bash regex tests as sanitizers:
///
/// ```bash
/// if [[ ! "${VERSION}" =~ ^v…$ ]]; then
///     # direct diagnostic commands
///     exit 1
/// fi
/// ```
///
/// The regex must be the exact restrictive release allowlist, the check must
/// reject non-matches, and the rejection branch must end in a direct `exit`.
/// Callers clear taint only after walking that branch so a sink in the rejected
/// path remains visible.
fn fail_closed_release_version_guard<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if node.kind() != "if_statement" {
        return None;
    }

    let condition = node.child_by_field_name("condition")?;
    if condition.kind() != "test_command" {
        return None;
    }
    let expression = only_named_child(condition)?;
    if expression.kind() != "binary_expression"
        || expression.named_child_count() != 2
        || node_text(expression.child_by_field_name("operator")?, source) != "=~"
    {
        return None;
    }

    let negated = expression.child_by_field_name("left")?;
    if negated.kind() != "unary_expression"
        || negated.named_child_count() != 1
        || node_text(negated.child_by_field_name("operator")?, source) != "!"
    {
        return None;
    }
    let variable = guarded_variable_name(only_named_child(negated)?)?;

    let allowlist = expression.child_by_field_name("right")?;
    if allowlist.kind() != "regex" || node_text(allowlist, source) != RELEASE_VERSION_ALLOWLIST {
        return None;
    }

    direct_final_exit(node, source).then_some(variable)
}

/// Return the sole variable expanded by a guard operand such as `"${VERSION}"`.
fn guarded_variable_name(node: Node<'_>) -> Option<Node<'_>> {
    let expansion = match node.kind() {
        "simple_expansion" | "expansion" => node,
        "string" => only_named_child(node)?,
        _ => return None,
    };
    if !matches!(expansion.kind(), "simple_expansion" | "expansion")
        || expansion.named_child_count() != 1
    {
        return None;
    }
    find_variable_name(expansion)
}

/// Return `true` only when an `if` rejection branch consists of direct commands
/// and its final command is `exit`. `elif`/`else` clauses and nested compound
/// forms are deliberately not accepted as proof that invalid input cannot
/// continue to a later sink.
fn direct_final_exit(node: Node<'_>, source: &str) -> bool {
    let mut saw_body_command = false;
    let mut final_command_is_exit = false;
    let mut cursor = node.walk();
    for (index, child) in node.children(&mut cursor).enumerate() {
        if node.field_name_for_child(index as u32) == Some("condition") {
            continue;
        }
        if !child.is_named() || child.kind() != "command" {
            if child.is_named() {
                return false;
            }
            continue;
        }
        saw_body_command = true;
        final_command_is_exit = command_name(child, source).as_deref() == Some("exit");
    }
    saw_body_command && final_command_is_exit
}

/// Return a node's last named child.
fn last_named_child(node: Node<'_>) -> Option<Node<'_>> {
    let n = node.named_child_count();
    n.checked_sub(1).and_then(|i| node.named_child(i as u32))
}

/// Return a node's only named child.
fn only_named_child(node: Node<'_>) -> Option<Node<'_>> {
    if node.named_child_count() == 1 {
        node.named_child(0)
    } else {
        None
    }
}

/// Walk a scope (program root or function body) in source order, propagating
/// taint through assignments and reporting sink hits.
///
/// When `skip_functions` is true (top-level scope) we do NOT descend into
/// `function_definition` nodes — they are analyzed as their own scopes.
fn walk_scope(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &mut TaintState,
    resolved: &mut ResolvedPaths,
    findings: &mut Vec<TaintFinding>,
    skip_functions: bool,
) {
    if skip_functions && node.kind() == "function_definition" {
        return;
    }

    // A rejected value stays tainted while its rejection branch is walked.
    // Only a strict, direct exit guard may clear it for statements after the
    // complete `if` statement.
    let release_version_guard = if node.kind() == "if_statement" {
        fail_closed_release_version_guard(node, source)
    } else {
        None
    };

    // A fail-closed allowlist / fixed-prefix guard directly in the scope body.
    let guard_clears = scope_guard_clears(node, source, spec, resolved);

    match node.kind() {
        "variable_assignment" => {
            handle_assignment(node, source, spec, state);
            resolved.assigned(node, source);
        }
        "for_statement" => resolved.looped(node, source),
        "command" => {
            resolved.written_by_command(node, source);
            // `read VAR` / `mapfile VAR` reads untrusted stdin into VAR. When the
            // spec lists the builtin as a source, taint the variables it writes
            // before treating the node as a possible sink.
            handle_read_source(node, source, spec, state);
            handle_command(node, source, spec, state, findings);
            // `shift` and `set --` rewrite the positional parameters, so a value
            // cleared by an earlier guard is untrusted input again.
            if rewrites_positional_parameters(node, source) {
                seed_parameter_sources(node, spec, state);
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_scope(
            child,
            source,
            spec,
            state,
            resolved,
            findings,
            skip_functions,
        );
    }

    if let Some(variable) = release_version_guard {
        state.clear(node_text(variable, source));
    }
    for variable in guard_clears {
        state.clear(&variable);
    }
}

/// Handle `name=value`: taint the LHS variable if the RHS introduces taint or
/// references a tainted variable; clear it (sanitized) otherwise.
fn handle_assignment(node: Node<'_>, source: &str, spec: &TaintSpec, state: &mut TaintState) {
    let (Some(name_node), value) = (
        node.child_by_field_name("name"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    if name_node.kind() != "variable_name" {
        return;
    }
    let lhs = node_text(name_node, source).to_string();

    let Some(value) = value else {
        // `name=` (empty) — clears any taint.
        state.clear(&lhs);
        return;
    };

    // A value assigned from a sanitizer command is explicitly clean.
    if value_is_sanitized(value, source, spec) {
        state.clear(&lhs);
        return;
    }

    if let Some((desc, line)) = value_taint(value, source, spec, state) {
        state.taint(lhs, desc, line);
    } else {
        state.clear(&lhs);
    }
}

/// Handle a `command` node: if its command name matches a sink and an argument
/// expands a tainted variable, emit a finding.
fn handle_command(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &mut TaintState,
    findings: &mut Vec<TaintFinding>,
) {
    let Some(name) = command_name(node, source) else {
        return;
    };
    let Some(sink_desc) = sink_for_command(&name, spec) else {
        return;
    };

    // A quoted scalar consumed by the leading count option is not a path.
    // Unquoted expansions and "$@" may supply additional operands.
    let mut cursor = node.walk();
    let mut count_option = false;
    for (i, child) in node
        .children_by_field_name("argument", &mut cursor)
        .enumerate()
    {
        if i == 0 && matches!(name.as_str(), "head" | "tail") && path_sinks_only(spec) {
            count_option = matches!(
                node_text(child, source),
                "-n" | "-c" | "--lines" | "--bytes"
            );
        }
        if i == 1
            && count_option
            && child.kind() == "string"
            && guarded_variable_name(child).is_some_and(|v| node_text(v, source) != "@")
        {
            continue;
        }
        if let Some((src_desc, src_line)) = expansion_taint(child, source, state) {
            findings.push(taint_finding_for_node(
                node, src_desc, sink_desc, src_line, None, 1,
            ));
            return;
        }
    }
}

/// Bash builtins that read untrusted input from stdin into the variables named
/// by their (non-flag) word arguments.
const STDIN_READER_BUILTINS: [&str; 3] = ["read", "mapfile", "readarray"];

/// If `node` is a `read`/`mapfile`/`readarray` command AND the spec lists that
/// builtin as a `Call` source, taint each variable it writes. Unlike a command
/// substitution source (`$(curl …)`, which *reads* its args), a reader builtin
/// *writes* its plain word arguments, so those become tainted.
fn handle_read_source(node: Node<'_>, source: &str, spec: &TaintSpec, state: &mut TaintState) {
    let Some(name) = command_name(node, source) else {
        return;
    };
    if !STDIN_READER_BUILTINS.contains(&name.as_str()) {
        return;
    }
    let Some(desc) = spec.sources.iter().find_map(|m| match m {
        NodeMatcher::Call {
            canonical,
            description,
        } if *canonical == name => Some(description.clone()),
        _ => None,
    }) else {
        return;
    };

    let line = node.start_position().row + 1;
    let mut cursor = node.walk();
    for (i, child) in node.children(&mut cursor).enumerate() {
        if node.field_name_for_child(i as u32) != Some("argument") {
            continue;
        }
        // Skip flags (`-r`, `-a name`) — only plain word names receive input.
        if child.kind() == "word" {
            let text = node_text(child, source);
            if text.starts_with('-') {
                continue;
            }
            state.taint(text.to_string(), desc.clone(), line);
        }
    }
}

// ─── Taint evaluation ──────────────────────────────────────────────────────

/// Returns `(description, line)` if the assignment value `value` introduces
/// taint — either via a source command substitution or by referencing an
/// already-tainted variable.
fn value_taint(
    value: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
) -> Option<(String, usize)> {
    let line = value.start_position().row + 1;

    match value.kind() {
        // `$(...)` / backtick: a source if its command name matches.
        "command_substitution" => {
            if let Some(desc) = command_substitution_source(value, source, spec) {
                return Some((desc, line));
            }
            // Otherwise, taint propagates if any expansion inside refers to a
            // tainted variable.
            expansion_taint(value, source, state)
        }
        // `$var` referencing a tainted variable.
        "simple_expansion" | "expansion" => expansion_taint(value, source, state),
        // `"...$var..."` interpolation.
        "string" => expansion_taint(value, source, state),
        // `a$(...)` / concatenations parse as `concatenation`.
        "concatenation" => {
            let mut cursor = value.walk();
            for child in value.children(&mut cursor) {
                if let Some(r) = value_taint(child, source, spec, state) {
                    return Some(r);
                }
            }
            None
        }
        _ => None,
    }
}

/// Returns `(description, line)` if `node` (or any expansion inside it) expands
/// a tainted variable.
fn expansion_taint(node: Node<'_>, source: &str, state: &TaintState) -> Option<(String, usize)> {
    if matches!(node.kind(), "simple_expansion" | "expansion") {
        if let Some(var) = find_variable_name(node) {
            let name = node_text(var, source);
            if let Some(info) = state.info(name) {
                return Some((info.description.clone(), info.line));
            }
        }
        // A fixed $1 does not fix the value substituted by ${1:+$2}.
        if node.named_child_count() <= 1 {
            return None;
        }
    }
    // Strings / concatenations / substitutions may carry nested expansions.
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(r) = expansion_taint(child, source, state) {
            return Some(r);
        }
    }
    None
}

/// If `subst` is a `command_substitution` whose relevant command name matches a
/// source `Call` matcher, return the source description.
fn command_substitution_source(subst: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    let names: Vec<String> = substitution_commands(subst)
        .into_iter()
        .filter_map(|cmd| command_name(cmd, source))
        .collect();
    for matcher in &spec.sources {
        if let NodeMatcher::Call {
            canonical,
            description,
        } = matcher
        {
            if names.iter().any(|n| n == canonical) {
                return Some(description.clone());
            }
        }
    }
    None
}

/// True if `value` is a `command_substitution` consisting of a single command
/// matching a sanitizer `Call` matcher (e.g. `$(printf '%q' "$x")` for command injection).
fn value_is_sanitized(value: Node<'_>, source: &str, spec: &TaintSpec) -> bool {
    if value.kind() != "command_substitution" {
        return false;
    }
    let cmds = substitution_commands(value);
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    let Some(name) = command_name(*cmd, source) else {
        return false;
    };
    spec.sanitizers.iter().any(|m| match m {
        NodeMatcher::Call { canonical, .. } if canonical == &name => {
            if canonical == "printf" {
                printf_uses_percent_q(*cmd, source)
            } else {
                true
            }
        }
        _ => false,
    })
}

fn printf_uses_percent_q(cmd: Node<'_>, source: &str) -> bool {
    let mut cursor = cmd.walk();
    for child in cmd.named_children(&mut cursor) {
        if child.kind() == "command_name" || child.kind() == "variable_assignment" {
            continue;
        }
        let raw = node_text(child, source).trim();
        if raw.starts_with('-') && raw != "--" {
            continue;
        }
        if raw == "--" {
            continue;
        }
        let unquoted = raw.trim_matches(|c| c == '\'' || c == '"');
        let specifiers = unquoted.replace("%%", "");
        return specifiers.contains("%q") && !specifiers.replace("%q", "").contains('%');
    }
    false
}

/// Find a sink description for a command whose name is `cmd`.
fn sink_for_command(cmd: &str, spec: &TaintSpec) -> Option<String> {
    spec.sinks.iter().find_map(|m| match m {
        NodeMatcher::Call {
            canonical,
            description,
        } if canonical == cmd => Some(description.clone()),
        _ => None,
    })
}

// ─── AST helpers ────────────────────────────────────────────────────────────

/// All `command` nodes appearing inside a command substitution (`$(cmd ...)`).
fn substitution_commands(subst: Node<'_>) -> Vec<Node<'_>> {
    let mut cmds = Vec::new();
    collect_commands(subst, &mut cmds);
    cmds
}

fn collect_commands<'a>(node: Node<'a>, out: &mut Vec<Node<'a>>) {
    if node.kind() == "command" {
        out.push(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_commands(child, out);
    }
}

/// The command name of a `command` node, e.g. `eval` for `eval "$x"`.
fn command_name(node: Node<'_>, source: &str) -> Option<String> {
    let name_node = node.child_by_field_name("name")?;
    // `command_name` wraps a `word`.
    let word = if name_node.kind() == "command_name" {
        name_node.named_child(0).unwrap_or(name_node)
    } else {
        name_node
    };
    Some(node_text(word, source).to_string())
}

/// Find the `variable_name` / `special_variable_name` child of a
/// `simple_expansion` / `expansion`. Positional/special parameters such as
/// `$@` and `$*` parse to a `special_variable_name` child (not `variable_name`),
/// so both kinds are accepted.
fn find_variable_name(node: Node<'_>) -> Option<Node<'_>> {
    let count = node.child_count();
    (0..count)
        .filter_map(|i| node.child(i))
        .find(|child| matches!(child.kind(), "variable_name" | "special_variable_name"))
}

/// Collect every `function_definition` node in the tree.
fn collect_function_defs<'tree, F>(node: Node<'tree>, visit: &mut F)
where
    F: FnMut(Node<'tree>),
{
    if node.kind() == "function_definition" {
        visit(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_function_defs(child, visit);
    }
}

#[cfg(test)]
mod tests;
