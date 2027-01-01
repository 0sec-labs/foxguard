//! Java taint families that need more than a sink list: XXE (per-factory
//! hardening), reflected XSS (writer sinks plus HTML encoders) and open
//! redirect (sinks plus a dominating allow-list check).
//!
//! The specs live here, next to the guards that qualify their sinks, so the
//! rest of `java_taint.rs` only gains one registry line per family and one
//! hook call in the sink walk. Policy (see `docs/precision.md`): a guard may
//! suppress a finding only when it dominates the sink, every suppression has
//! an unsafe-twin fixture, and anything the guards cannot prove stays a
//! finding (XXE excepted: an unresolvable factory is not reported at all, as
//! the file-level `java/no-xxe` rule covers the creation site).

mod xxe_creation;
pub(super) use xxe_creation::xxe_creation_unhardened;

use super::html_values::creation_wraps_response;
pub(super) use super::html_values::{is_numeric_accessor, NUMERIC_ACCESSOR};
use super::*;

pub(super) const XXE_RULE: &str = "java/taint-xxe";
pub(super) const XSS_RULE: &str = "java/taint-xss";
pub(super) const OPEN_REDIRECT_RULE: &str = "java/taint-open-redirect";

/// Marker carried by every XXE sink description; selects the hardening guard.
const XXE_MARK: &str = "no XXE hardening on its factory";
const D_XSS_WRITER: &str = "servlet response writer with unencoded tainted output";
const D_SEND_REDIRECT: &str = "sendRedirect() with tainted target";
const D_REDIRECT_VIEW: &str = "RedirectView() with tainted target";
const D_MODEL_AND_VIEW: &str = "ModelAndView(\"redirect:...\") with tainted target";
const D_LOCATION_HEADER: &str = "Location header set from a tainted value";
const D_LOCATION_SETTER: &str = "Location set from a tainted URI";
const D_RETURN_REDIRECT: &str = "returned \"redirect:\" view with tainted target";
/// Sentinel sink handled by [`check_return_redirect`] (a `return` statement).
const RETURN_REDIRECT_SINK: &str = "return redirect:";

// ─── Specs ────────────────────────────────────────────────────────────────

fn xxe_sink(types: &[&str], hints: &[&str], methods: &[&str], idx: &[usize]) -> NodeMatcher {
    let ty = types.first().copied().unwrap_or("XML parser");
    NodeMatcher::TypedReceiverCall {
        receiver_types: strings(types),
        receiver_hints: strings(hints),
        methods: strings(methods),
        arg_indices: idx.to_vec(),
        fixed_program_safe: false,
        description: format!("{ty} on tainted XML with {XXE_MARK}"),
    }
}

pub(super) fn xxe_spec() -> TaintSpec {
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            xxe_sink(
                &["DocumentBuilder"],
                &["newdocumentbuilder()"],
                &["parse"],
                &[],
            ),
            xxe_sink(&["SAXParser"], &["newsaxparser()"], &["parse"], &[]),
            xxe_sink(
                &["XMLReader"],
                &["getxmlreader()", "createxmlreader("],
                &["parse"],
                &[],
            ),
            xxe_sink(&["Transformer"], &["newtransformer("], &["transform"], &[0]),
            xxe_sink(&["Validator"], &["newvalidator()"], &["validate"], &[0]),
            xxe_sink(&["SchemaFactory"], &[], &["newSchema"], &[]),
            xxe_sink(
                &["XMLInputFactory"],
                &[],
                &["createXMLStreamReader", "createXMLEventReader"],
                &[],
            ),
            xxe_sink(
                &["TransformerFactory"],
                &[],
                &["newTransformer", "newTemplates"],
                &[0],
            ),
        ],
        sanitizers: vec![],
    }
}

pub(super) fn drops_numeric_taint(spec: &TaintSpec) -> bool {
    spec.sinks.iter().any(|s| {
        matches!(
            s.description(),
            D_XSS_WRITER | D_SEND_REDIRECT | "log call with tainted message"
        )
    })
}

pub(super) fn xss_spec() -> TaintSpec {
    let html_encoders = [
        "Encode.forHtml",
        "Encode.forHtmlContent",
        "Encode.forHtmlAttribute",
        "Encode.forHtmlUnquotedAttribute",
        "Encode.forXml",
        "Encode.forXmlContent",
        "Encode.forXmlAttribute",
        "encoder.encodeForHTML",
        "encoder.encodeForHTMLAttribute",
        "StringEscapeUtils.escapeHtml",
        "StringEscapeUtils.escapeHtml3",
        "StringEscapeUtils.escapeHtml4",
        "StringEscapeUtils.escapeXml10",
        "StringEscapeUtils.escapeXml11",
        "HtmlUtils.htmlEscape",
        "HtmlUtils.htmlEscapeDecimal",
        "HtmlUtils.htmlEscapeHex",
    ];
    let mut sanitizers: Vec<NodeMatcher> = html_encoders
        .iter()
        .map(|c| NodeMatcher::Call {
            canonical: (*c).into(),
            description: format!("{c}()"),
        })
        .collect();
    sanitizers.extend(super::numeric_or_boolean_sanitizers());
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![NodeMatcher::TypedReceiverCall {
            receiver_types: strings(&["PrintWriter", "JspWriter", "ServletOutputStream"]),
            receiver_hints: strings(&["getwriter()", "getoutputstream()"]),
            methods: strings(&["print", "println", "write", "printf", "format", "append"]),
            arg_indices: vec![],
            fixed_program_safe: false,
            description: D_XSS_WRITER.into(),
        }],
        sanitizers,
    }
}

pub(super) fn open_redirect_spec() -> TaintSpec {
    let response_types = ["HttpServletResponse", "HttpServletResponseWrapper"];
    let header_types = [
        "HttpServletResponse",
        "HttpServletResponseWrapper",
        "HttpHeaders",
        "BodyBuilder",
        "HeadersBuilder",
        "ResponseEntity",
    ];
    TaintSpec {
        sources: java_taint_sources(),
        sinks: vec![
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&response_types),
                receiver_hints: strings(&["response", "resp"]),
                methods: strings(&["sendRedirect"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: D_SEND_REDIRECT.into(),
            },
            NodeMatcher::TypedConstructorSink {
                type_names: strings(&["RedirectView"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: D_REDIRECT_VIEW.into(),
            },
            NodeMatcher::TypedConstructorSink {
                type_names: strings(&["ModelAndView"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: D_MODEL_AND_VIEW.into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&header_types),
                receiver_hints: strings(&["response", "resp", "headers", "responseentity"]),
                methods: strings(&["header", "setHeader", "addHeader", "add", "set"]),
                arg_indices: vec![1],
                fixed_program_safe: false,
                description: D_LOCATION_HEADER.into(),
            },
            NodeMatcher::TypedReceiverCall {
                receiver_types: strings(&["HttpHeaders", "BodyBuilder", "ResponseEntity"]),
                receiver_hints: strings(&["responseentity", "headers"]),
                methods: strings(&["location", "setLocation", "created"]),
                arg_indices: vec![0],
                fixed_program_safe: false,
                description: D_LOCATION_SETTER.into(),
            },
            NodeMatcher::Call {
                canonical: RETURN_REDIRECT_SINK.into(),
                description: D_RETURN_REDIRECT.into(),
            },
        ],
        sanitizers: super::numeric_or_boolean_sanitizers(),
    }
}

// ─── Hook called for every typed sink that matched with a tainted argument ─

/// Whether `description` names the reflected-XSS response writer sink.
pub(super) fn is_xss_sink(description: &str) -> bool {
    description == D_XSS_WRITER
}

/// Whether a typed sink that matched shape and taint is still a finding.
pub(super) fn sink_allowed(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
    description: &str,
    args: Node<'_>,
) -> bool {
    if description.contains(XXE_MARK) {
        return xxe_unhardened(node, source);
    }
    if description == D_XSS_WRITER {
        return writer_is_response(node, source);
    }
    match description {
        D_SEND_REDIRECT | D_REDIRECT_VIEW | D_LOCATION_SETTER => {}
        D_MODEL_AND_VIEW => {
            let first = {
                let mut c = args.walk();
                let first = args.named_children(&mut c).next();
                first
            };
            if !first.is_some_and(|a| starts_with_redirect(a, source)) {
                return false;
            }
        }
        D_LOCATION_HEADER => {
            let first = {
                let mut c = args.walk();
                let first = args.named_children(&mut c).next();
                first
            };
            if !first.is_some_and(|a| is_location_name(node_text(a, source))) {
                return false;
            }
        }
        _ => return true,
    }
    !allow_list_guards(node, args, source, spec, state)
}

fn is_location_name(text: &str) -> bool {
    let t = text.trim_matches('"').to_ascii_lowercase();
    t == "location" || text.ends_with("LOCATION")
}

// ─── Return of a `redirect:` view ─────────────────────────────────────────

pub(super) fn check_return_redirect(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    policy: Option<&LabelPolicy>,
    state: &TaintState,
    out: &mut Vec<TaintFinding>,
) {
    let Some(description) = spec.sinks.iter().find_map(|m| match m {
        NodeMatcher::Call {
            canonical,
            description,
        } if canonical == RETURN_REDIRECT_SINK => Some(description),
        _ => None,
    }) else {
        return;
    };
    let mut c = node.walk();
    let Some(expr) = node.named_children(&mut c).next() else {
        return;
    };
    if !starts_with_redirect(expr, source) {
        return;
    }
    let Some(info) = expression_taint(expr, source, spec, policy, state) else {
        return;
    };
    if allow_list_guards(node, expr, source, spec, state) {
        return;
    }
    out.push(taint_finding_for_node(node, info, description.clone()));
}

/// True when the leftmost operand of a string expression is a literal that
/// begins with the Spring `redirect:` view prefix.
fn starts_with_redirect(expr: Node<'_>, source: &str) -> bool {
    match expr.kind() {
        "string_literal" => node_text(expr, source).starts_with("\"redirect:"),
        "binary_expression" => expr
            .child_by_field_name("left")
            .is_some_and(|l| starts_with_redirect(l, source)),
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|i| starts_with_redirect(i, source)),
        "method_invocation" => match call_method_name(expr, source) {
            Some("format") => call_arguments(expr)
                .and_then(|a| a.named_child(0))
                .is_some_and(|f| starts_with_redirect(f, source)),
            Some("concat") => expr
                .child_by_field_name("object")
                .is_some_and(|o| starts_with_redirect(o, source)),
            _ => false,
        },
        _ => false,
    }
}

// ─── Reflected XSS: the writer must be the response's ─────────────────────

/// `PrintWriter` is also how files and logs are written. A receiver variable
/// whose local initializer is known and is not the response writer or output
/// stream is not an XSS sink. Unknown provenance (parameter, field, chain)
/// stays a sink.
fn writer_is_response(node: Node<'_>, source: &str) -> bool {
    let Some(receiver) = node.child_by_field_name("object") else {
        return true;
    };
    if receiver.kind() == "object_creation_expression" {
        return creation_wraps_response(receiver, source, 0);
    }
    if receiver.kind() != "identifier" {
        return true;
    }
    match local_initializer(receiver, node_text(receiver, source), source) {
        Some(init) => {
            let t = node_text(init, source).to_ascii_lowercase();
            t.contains("getwriter") || t.contains("getoutputstream")
        }
        None => true,
    }
}

// ─── Dominance helpers ────────────────────────────────────────────────────

fn is_conditional_construct(n: Node<'_>, source: &str) -> bool {
    match n.kind() {
        "if_statement"
        | "for_statement"
        | "enhanced_for_statement"
        | "while_statement"
        | "do_statement"
        | "switch_expression"
        | "switch_statement"
        | "switch_block_statement_group"
        | "switch_rule"
        | "ternary_expression"
        | "try_statement"
        | "try_with_resources_statement"
        | "catch_clause"
        | "finally_clause"
        | "lambda_expression"
        | "class_body" => true,
        "binary_expression" => n
            .child_by_field_name("operator")
            .is_some_and(|o| matches!(node_text(o, source), "&&" | "||")),
        _ => false,
    }
}

/// Whether every `catch` of `try_node` ends in `return` or `throw`, so
/// reaching the code after the `try` means its body ran to completion.
fn catches_all_exit(try_node: Node<'_>) -> bool {
    let mut c = try_node.walk();
    let catches: Vec<Node<'_>> = try_node
        .children(&mut c)
        .filter(|n| n.kind() == "catch_clause")
        .collect();
    catches
        .iter()
        .all(|cc| cc.child_by_field_name("body").is_some_and(block_exits))
}

/// The conditional constructs around `node` below `scope`, each paired with
/// the child that contains `node`. A guard in the body of a `try` whose
/// handlers all exit does not make the code after the `try` conditional.
fn conditional_path(
    node: Node<'_>,
    scope: Node<'_>,
    source: &str,
    is_guard: bool,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut child = node;
    while let Some(parent) = child.parent() {
        if parent.id() == scope.id() {
            break;
        }
        if is_conditional_construct(parent, source) {
            let transparent_try = is_guard
                && matches!(
                    parent.kind(),
                    "try_statement" | "try_with_resources_statement"
                )
                && parent
                    .child_by_field_name("body")
                    .is_some_and(|b| b.id() == child.id())
                && catches_all_exit(parent);
            if !transparent_try {
                out.push((parent.id(), child.id()));
            }
        }
        child = parent;
    }
    out
}

/// `guard` runs on every path to `sink`: it ends before the sink starts and
/// sits in no conditional construct the sink is not also in, on the same
/// branch.
fn dominates(guard: Node<'_>, sink: Node<'_>, scope: Node<'_>, source: &str) -> bool {
    if guard.end_byte() > sink.start_byte() {
        return false;
    }
    let sink_path = conditional_path(sink, scope, source, false);
    conditional_path(guard, scope, source, true)
        .iter()
        .all(|c| sink_path.contains(c))
}

pub(super) fn walk_all<'t>(node: Node<'t>, f: &mut dyn FnMut(Node<'t>)) {
    f(node);
    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk_all(child, f);
    }
}

fn block_exits(block: Node<'_>) -> bool {
    let last = if block.kind() == "block" {
        let mut c = block.walk();
        let last = block.named_children(&mut c).last();
        last
    } else {
        Some(block)
    };
    last.is_some_and(|l| matches!(l.kind(), "return_statement" | "throw_statement"))
}

/// The initializer of the local `name` visible at `use_site`: declared with a
/// value in an enclosing block before the use, and never reassigned in the
/// enclosing method.
pub(super) fn local_initializer<'a>(
    use_site: Node<'a>,
    name: &str,
    source: &str,
) -> Option<Node<'a>> {
    let scope = enclosing_scope(use_site)?;
    let mut found = None;
    let mut up = use_site.parent();
    while let Some(block) = up {
        if matches!(block.kind(), "block" | "constructor_body") {
            let mut c = block.walk();
            for stmt in block.named_children(&mut c) {
                if stmt.start_byte() >= use_site.start_byte() {
                    break;
                }
                if stmt.kind() != "local_variable_declaration" {
                    continue;
                }
                let mut d = stmt.walk();
                for decl in stmt.children(&mut d) {
                    if decl.kind() == "variable_declarator"
                        && decl
                            .child_by_field_name("name")
                            .is_some_and(|n| node_text(n, source) == name)
                    {
                        found = decl.child_by_field_name("value");
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        if block.id() == scope.id() {
            break;
        }
        up = block.parent();
    }
    let init = found?;
    let mut reassigned = false;
    walk_all(scope, &mut |n| {
        if n.kind() == "assignment_expression"
            && n.child_by_field_name("left")
                .is_some_and(|l| node_text(l, source) == name)
        {
            reassigned = true;
        }
    });
    (!reassigned).then_some(init)
}

// ─── XXE: per-factory hardening ───────────────────────────────────────────

const DERIVED_FROM_FACTORY: &[&str] = &[
    "newDocumentBuilder",
    "newSAXParser",
    "getXMLReader",
    "newTransformer",
    "newTemplates",
    "newSchema",
    "newValidator",
    "newSAXTransformerHandler",
];

/// Walk from a parser object back to the `...Factory.newInstance()` that made
/// it, collecting every local variable on the way (factory, parser, schema).
/// False when the origin is not a local creation: a parameter, a field or a
/// helper's return value cannot be judged here.
fn resolve_factory_chain(expr: Node<'_>, source: &str, names: &mut Vec<String>, depth: u8) -> bool {
    if depth > 8 {
        return false;
    }
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|i| resolve_factory_chain(i, source, names, depth + 1)),
        "cast_expression" => expr
            .child_by_field_name("value")
            .is_some_and(|i| resolve_factory_chain(i, source, names, depth + 1)),
        "method_invocation" => {
            let Some(method) = call_method_name(expr, source) else {
                return false;
            };
            let receiver = expr.child_by_field_name("object");
            let receiver_text = receiver.map(|r| node_text(r, source)).unwrap_or("");
            let last = receiver_text.rsplit('.').next().unwrap_or("");
            if matches!(method, "newInstance" | "newDefaultInstance" | "newFactory")
                && last.ends_with("Factory")
            {
                return true;
            }
            if method == "createXMLReader" && last == "XMLReaderFactory" {
                return true;
            }
            if DERIVED_FROM_FACTORY.contains(&method) {
                return receiver
                    .is_some_and(|r| resolve_factory_chain(r, source, names, depth + 1));
            }
            false
        }
        "identifier" => {
            let name = node_text(expr, source);
            let Some(init) = local_initializer(expr, name, source) else {
                return false;
            };
            names.push(name.to_string());
            resolve_factory_chain(init, source, names, depth + 1)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Hardening {
    /// One setting that closes external entities and DTD loading on its own.
    Full,
    General,
    Parameter,
}

fn literal_arg<'a>(args: &[Node<'_>], i: usize, source: &'a str) -> &'a str {
    args.get(i).map_or("", |n| node_text(*n, source))
}

fn classify_hardening(call: Node<'_>, source: &str, strict: bool) -> Option<Hardening> {
    let method = call_method_name(call, source)?;
    if !matches!(method, "setFeature" | "setProperty" | "setAttribute") {
        return None;
    }
    let args = call_arguments(call)?;
    let mut c = args.walk();
    let list: Vec<Node<'_>> = args.named_children(&mut c).collect();
    let key = literal_arg(&list, 0, source);
    let value = literal_arg(&list, 1, source);
    let has = |s: &str| key.contains(s);
    match (method, value) {
        ("setFeature", "true") => {
            if has("disallow-doctype-decl")
                || (!strict
                    && (has("feature/secure-processing") || has("FEATURE_SECURE_PROCESSING")))
            {
                return Some(Hardening::Full);
            }
        }
        ("setFeature", "false") => {
            if has("external-general-entities") {
                return Some(Hardening::General);
            }
            if has("external-parameter-entities") {
                return Some(Hardening::Parameter);
            }
        }
        ("setProperty" | "setAttribute", "\"\"") => {
            if has("ACCESS_EXTERNAL_DTD") || has("accessExternalDTD") {
                return Some(Hardening::Full);
            }
        }
        ("setProperty", "false") => {
            if has("SUPPORT_DTD")
                || has("supportDTD")
                || (!strict
                    && (has("IS_SUPPORTING_EXTERNAL_ENTITIES")
                        || has("isSupportingExternalEntities")))
            {
                return Some(Hardening::Full);
            }
        }
        // `setFeature(FEATURE_SECURE_PROCESSING, true)` is also spelled
        // `setProperty` on none of the JAXP factories, so nothing else counts.
        _ => {}
    }
    None
}

/// True when the sink's parser traces back to a locally created factory and
/// no hardening on any object of that chain dominates the sink.
fn xxe_unhardened(sink: Node<'_>, source: &str) -> bool {
    let Some(receiver) = sink.child_by_field_name("object") else {
        return false;
    };
    let mut names = Vec::new();
    if !resolve_factory_chain(receiver, source, &mut names, 0) {
        return false;
    }
    let Some(scope) = enclosing_scope(sink) else {
        return false;
    };
    let mut seen = Vec::new();
    walk_all(scope, &mut |n| {
        if n.kind() != "method_invocation" {
            return;
        }
        let on_chain = n
            .child_by_field_name("object")
            .is_some_and(|o| names.iter().any(|name| node_text(o, source) == name));
        if !on_chain || !dominates(n, sink, scope, source) {
            return;
        }
        if let Some(kind) = classify_hardening(n, source, false) {
            seen.push(kind);
        }
    });
    let hardened = seen.contains(&Hardening::Full)
        || (seen.contains(&Hardening::General) && seen.contains(&Hardening::Parameter));
    !hardened
}

// ─── Open redirect: dominating allow-list check ───────────────────────────

/// Whether `cond == truth` implies `allow-list.contains(name)` where
/// `allow-list` is a fixed literal collection (inline or a `static final`
/// `UPPER_SNAKE` field of this file with read-only uses).
fn implies_allowed(cond: Node<'_>, name: &str, truth: bool, source: &str, root: Node<'_>) -> bool {
    match cond.kind() {
        "parenthesized_expression" => cond
            .named_child(0)
            .is_some_and(|i| implies_allowed(i, name, truth, source, root)),
        "unary_expression" => {
            let is_not = cond
                .child_by_field_name("operator")
                .is_some_and(|o| node_text(o, source) == "!");
            is_not
                && cond
                    .child_by_field_name("operand")
                    .is_some_and(|i| implies_allowed(i, name, !truth, source, root))
        }
        "binary_expression" => {
            let op = cond
                .child_by_field_name("operator")
                .map_or("", |o| node_text(o, source));
            let (Some(l), Some(r)) = (
                cond.child_by_field_name("left"),
                cond.child_by_field_name("right"),
            ) else {
                return false;
            };
            match (op, truth) {
                ("&&", true) | ("||", false) => {
                    implies_allowed(l, name, truth, source, root)
                        || implies_allowed(r, name, truth, source, root)
                }
                _ => false,
            }
        }
        "method_invocation" => {
            truth
                && matches!(
                    call_method_name(cond, source),
                    Some("contains" | "containsKey")
                )
                && cond
                    .child_by_field_name("object")
                    .is_some_and(|o| is_fixed_collection(o, source, root))
                && call_arguments(cond)
                    .and_then(|a| a.named_child(0))
                    .is_some_and(|a| node_text(a, source) == name)
        }
        _ => false,
    }
}

fn assigned_between(scope: Node<'_>, name: &str, from: usize, to: usize, source: &str) -> bool {
    let mut hit = false;
    walk_all(scope, &mut |n| {
        if n.kind() == "assignment_expression"
            && n.start_byte() >= from
            && n.start_byte() < to
            && n.child_by_field_name("left")
                .is_some_and(|l| node_text(l, source) == name)
        {
            hit = true;
        }
    });
    hit
}

/// Collect the identifiers that carry taint into `expr`. False when taint
/// also arrives some other way (a source call, a ternary, ...), which no
/// check on a variable can cover.
fn tainted_names(
    expr: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
    out: &mut Vec<String>,
) -> bool {
    if expression_taint(expr, source, spec, None, state).is_none() {
        return true;
    }
    match expr.kind() {
        "identifier" => {
            out.push(node_text(expr, source).to_string());
            true
        }
        "binary_expression"
        | "parenthesized_expression"
        | "argument_list"
        | "object_creation_expression"
        | "method_invocation" => {
            if classify_source_expr(expr, source, spec).is_some() {
                return false;
            }
            let name_id = expr.child_by_field_name("name").map(|n| n.id());
            let mut c = expr.walk();
            let children: Vec<Node<'_>> = expr.named_children(&mut c).collect();
            children
                .into_iter()
                .filter(|ch| Some(ch.id()) != name_id)
                .all(|ch| tainted_names(ch, source, spec, state, out))
        }
        _ => false,
    }
}

/// True when every tainted variable reaching `args` is covered by an
/// allow-list check that dominates `sink`.
fn allow_list_guards(
    sink: Node<'_>,
    args: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
) -> bool {
    let mut names = Vec::new();
    if !tainted_names(args, source, spec, state, &mut names) || names.is_empty() {
        return false;
    }
    let Some(scope) = enclosing_scope(sink) else {
        return false;
    };
    let mut root = scope;
    while let Some(p) = root.parent() {
        root = p;
    }
    names
        .iter()
        .all(|name| name_is_checked(sink, scope, root, name, source))
}

fn name_is_checked(
    sink: Node<'_>,
    scope: Node<'_>,
    root: Node<'_>,
    name: &str,
    source: &str,
) -> bool {
    // `if (allowed.contains(name)) { ...sink... }`
    let mut up = sink.parent();
    let mut child = sink;
    while let Some(p) = up {
        if p.id() == scope.id() {
            break;
        }
        if p.kind() == "if_statement"
            && p.child_by_field_name("consequence")
                .is_some_and(|c| c.id() == child.id())
            && p.child_by_field_name("condition")
                .is_some_and(|c| implies_allowed(c, name, true, source, root))
            && !assigned_between(scope, name, p.start_byte(), sink.start_byte(), source)
        {
            return true;
        }
        child = p;
        up = p.parent();
    }
    // `if (!allowed.contains(name)) { return; }` before the sink.
    let mut found = false;
    walk_all(scope, &mut |n| {
        if found || n.kind() != "if_statement" || n.child_by_field_name("alternative").is_some() {
            return;
        }
        let exits = n
            .child_by_field_name("consequence")
            .is_some_and(block_exits);
        let negative = n
            .child_by_field_name("condition")
            .is_some_and(|c| implies_allowed(c, name, false, source, root));
        if exits
            && negative
            && dominates(n, sink, scope, source)
            && !assigned_between(scope, name, n.end_byte(), sink.start_byte(), source)
        {
            found = true;
        }
    });
    found
}

// --- Expression-language, JNDI and log injection guards (issue #642) ---
//
// Guards and sanitisers for the Java expression-language, JNDI and log
// injection taint families.
//
// The shared taint engine only knows "a sanitiser call yields a clean value"
// and "a flow-sensitive veto proves the argument constant". These three
// families also need checks that depend on the shape of the surrounding code,
// so they live here. Every check follows the recall-first policy in
// `docs/precision.md`: a guard suppresses a sink only when it provably
// dominates it, and anything the check cannot read keeps the finding. Each
// suppression has an unsafe-twin fixture under `tests/fixtures/`.
//
// * SpEL: the parsed expression is only ever evaluated with a
//   `SimpleEvaluationContext`.
// * JNDI: the name was checked against a fixed allow-list, an equality with a
//   literal, or a constant prefix, on every path to the lookup.
// * Log injection: a value was passed through a CR/LF neutraliser.

/// Marker description of the sanitiser matcher that routes to
/// [`is_crlf_neutraliser`] instead of the generic call matching.
pub(super) const CRLF_NEUTRALISER: &str = "CR/LF neutraliser";
/// Sink descriptions of the SpEL parse sinks start with this; only they take the
/// `SimpleEvaluationContext` guard.
pub(super) const SPEL_SINK_PREFIX: &str = "SpEL ";
/// Sink descriptions of the JNDI sinks start with this; all take the name guard.
pub(super) const JNDI_SINK_PREFIX: &str = "JNDI ";

/// True when `sink` (a call that already has a tainted argument) is dominated by
/// the mitigation of its family.
pub(super) fn sink_is_guarded(sink: Node<'_>, source: &str, description: &str) -> bool {
    if description.starts_with(SPEL_SINK_PREFIX) {
        spel_evaluated_in_simple_context(sink, source)
    } else if description.starts_with(JNDI_SINK_PREFIX) {
        jndi_name_is_checked(sink, source)
    } else {
        false
    }
}

fn same(a: Node<'_>, b: Node<'_>) -> bool {
    a.id() == b.id()
}

fn descendants(root: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        out.push(node);
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    out
}

fn named_args(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    let list: Vec<Node<'_>> = args.named_children(&mut cursor).collect();
    list
}

/// Content of a plain (non text-block) string literal.
fn literal_content<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let text = node_text(node, source);
    if text.starts_with("\"\"\"") {
        return None;
    }
    text.strip_prefix('"')?.strip_suffix('"')
}

fn is_assigned(scope: Node<'_>, name: &str, source: &str) -> bool {
    descendants(scope).into_iter().any(|n| {
        let target = match n.kind() {
            "assignment_expression" => n.child_by_field_name("left"),
            "update_expression" => n.named_child(0),
            _ => None,
        };
        target.is_some_and(|t| t.kind() == "identifier" && node_text(t, source) == name)
    })
}

// ─── SpEL: SimpleEvaluationContext ──────────────────────────────────────────

const SPEL_EVAL_METHODS: &[&str] = &[
    "getValue",
    "setValue",
    "getValueType",
    "getValueTypeDescriptor",
    "isWritable",
];

/// The parsed expression is evaluated only with a `SimpleEvaluationContext`:
/// either chained straight into an evaluation call, or held in a local that is
/// used for nothing but evaluation calls that all pass such a context. Any other
/// use of the expression (returned, passed on, reassigned, evaluated without a
/// context or with another one) keeps the finding.
fn spel_evaluated_in_simple_context(sink: Node<'_>, source: &str) -> bool {
    let (Some(parent), Some(scope)) = (sink.parent(), enclosing_scope(sink)) else {
        return false;
    };
    if parent.kind() == "method_invocation"
        && parent
            .child_by_field_name("object")
            .is_some_and(|o| same(o, sink))
    {
        return is_simple_eval_call(parent, scope, source);
    }
    if parent.kind() == "variable_declarator"
        && parent
            .child_by_field_name("value")
            .is_some_and(|v| same(v, sink))
    {
        let Some(name) = parent.child_by_field_name("name") else {
            return false;
        };
        let name = node_text(name, source);
        let mut evaluations = 0;
        for id in descendants(scope) {
            if id.kind() != "identifier" || node_text(id, source) != name {
                continue;
            }
            let Some(p) = id.parent() else {
                return false;
            };
            if p.kind() == "variable_declarator"
                && p.child_by_field_name("name").is_some_and(|n| same(n, id))
            {
                continue;
            }
            if p.kind() == "method_invocation"
                && p.child_by_field_name("object").is_some_and(|o| same(o, id))
                && is_simple_eval_call(p, scope, source)
            {
                evaluations += 1;
                continue;
            }
            return false;
        }
        return evaluations > 0;
    }
    false
}

fn is_simple_eval_call(call: Node<'_>, scope: Node<'_>, source: &str) -> bool {
    call_method_name(call, source).is_some_and(|m| SPEL_EVAL_METHODS.contains(&m))
        && named_args(call)
            .first()
            .is_some_and(|arg| is_simple_context(*arg, scope, source))
}

/// `SimpleEvaluationContext.forReadOnlyDataBinding()...build()` chain.
fn rooted_at_simple_context(node: Node<'_>, source: &str) -> bool {
    // Only `build()` yields the context; the builder or any other result is
    // not an evaluation context (it would be taken as a root object).
    if call_method_name(node, source) != Some("build") {
        return false;
    }
    let mut current = node;
    while current.kind() == "method_invocation" {
        let Some(object) = current.child_by_field_name("object") else {
            return false;
        };
        current = object;
    }
    type_final_segment(node_text(current, source)) == "SimpleEvaluationContext"
}

fn is_simple_context(arg: Node<'_>, scope: Node<'_>, source: &str) -> bool {
    if arg.kind() == "method_invocation" {
        return rooted_at_simple_context(arg, source);
    }
    if arg.kind() != "identifier" {
        return false;
    }
    let name = node_text(arg, source);
    // A variable of the type `SimpleEvaluationContext` cannot hold another
    // context, whatever it is assigned.
    if declared_type_of(arg, name, source).as_deref() == Some("SimpleEvaluationContext") {
        return true;
    }
    // Otherwise (`EvaluationContext ctx = ...`) it must have exactly one
    // declaration, initialised from the builder, and never be assigned again.
    let declarators: Vec<Node<'_>> = descendants(scope)
        .into_iter()
        .filter(|n| {
            n.kind() == "variable_declarator"
                && n.child_by_field_name("name")
                    .is_some_and(|nm| node_text(nm, source) == name)
        })
        .collect();
    let [declarator] = declarators.as_slice() else {
        return false;
    };
    // Declared as a context (or `var`): `Object root = ...build()` would make
    // `getValue(root)` the root-object overload with the default context.
    let context_typed = declarator
        .parent()
        .and_then(|decl| decl.child_by_field_name("type"))
        .is_some_and(|ty| {
            matches!(
                type_final_segment(node_text(ty, source)),
                "EvaluationContext" | "SimpleEvaluationContext" | "var"
            )
        });
    context_typed
        && declarator
            .child_by_field_name("value")
            .is_some_and(|value| rooted_at_simple_context(value, source))
        && !is_assigned(scope, name, source)
}

// ─── JNDI: allow-list / constant-prefix check ──────────────────────────────

/// The looked-up name is a plain variable that was checked, on every path to the
/// call, against a fixed allow-list, an equality with a literal or a constant
/// prefix, and is never reassigned in the method.
fn jndi_name_is_checked(sink: Node<'_>, source: &str) -> bool {
    let args = named_args(sink);
    let Some(arg) = args.first().filter(|a| a.kind() == "identifier") else {
        return false;
    };
    let name = node_text(*arg, source);
    // The method (or constructor) the sink sits in bounds the search.
    let mut boundary = sink;
    while let Some(parent) = boundary.parent() {
        boundary = parent;
        if matches!(
            parent.kind(),
            "method_declaration" | "constructor_declaration"
        ) {
            break;
        }
    }
    if is_assigned(boundary, name, source) {
        return false;
    }
    let root = {
        let mut r = sink;
        while let Some(p) = r.parent() {
            r = p;
        }
        r
    };

    let mut child = sink;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            // Guard clause earlier in an enclosing block.
            "block" => {
                let mut cursor = parent.walk();
                for stmt in parent.named_children(&mut cursor) {
                    if same(stmt, child) {
                        break;
                    }
                    if stmt.kind() == "if_statement" && is_guard_clause(stmt, name, source, root) {
                        return true;
                    }
                }
            }
            // The call sits in the branch the check selects.
            "if_statement" => {
                let cond = parent.child_by_field_name("condition");
                let in_consequence = parent
                    .child_by_field_name("consequence")
                    .is_some_and(|c| same(c, child));
                let in_alternative = parent
                    .child_by_field_name("alternative")
                    .is_some_and(|a| same(a, child));
                if let Some(cond) = cond {
                    if in_consequence && holds_when_true(cond, name, source, root) {
                        return true;
                    }
                    if in_alternative && implies_check_when_false(cond, name, source, root) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        if parent.id() == boundary.id() {
            break;
        }
        child = parent;
    }
    false
}

fn is_guard_clause(stmt: Node<'_>, name: &str, source: &str, root: Node<'_>) -> bool {
    if stmt.child_by_field_name("alternative").is_some() {
        return false;
    }
    let (Some(cond), Some(consequence)) = (
        stmt.child_by_field_name("condition"),
        stmt.child_by_field_name("consequence"),
    ) else {
        return false;
    };
    ends_in_jump(consequence) && implies_check_when_false(cond, name, source, root)
}

fn ends_in_jump(stmt: Node<'_>) -> bool {
    let last = if stmt.kind() == "block" {
        let mut cursor = stmt.walk();
        let last = stmt
            .named_children(&mut cursor)
            .filter(|n| !n.kind().ends_with("comment"))
            .last();
        match last {
            Some(n) => n,
            None => return false,
        }
    } else {
        stmt
    };
    matches!(
        last.kind(),
        "return_statement" | "throw_statement" | "continue_statement" | "break_statement"
    )
}

fn unwrap_parens(node: Node<'_>) -> Node<'_> {
    let mut current = node;
    while current.kind() == "parenthesized_expression" {
        match current.named_child(0) {
            Some(inner) => current = inner,
            None => break,
        }
    }
    current
}

fn binary_operator<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    node.child_by_field_name("operator")
        .map(|o| node_text(o, source))
}

/// The condition is a check of `name`, or a conjunction with one.
fn holds_when_true(cond: Node<'_>, name: &str, source: &str, root: Node<'_>) -> bool {
    let cond = unwrap_parens(cond);
    match cond.kind() {
        "binary_expression" if binary_operator(cond, source) == Some("&&") => [
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        ]
        .into_iter()
        .flatten()
        .any(|side| holds_when_true(side, name, source, root)),
        "method_invocation" => is_fixed_check(cond, name, source, root),
        _ => false,
    }
}

/// When the condition is false the name has passed a check: `!check`, or a
/// disjunction with such a term.
fn implies_check_when_false(cond: Node<'_>, name: &str, source: &str, root: Node<'_>) -> bool {
    let cond = unwrap_parens(cond);
    match cond.kind() {
        "unary_expression"
            if cond
                .child_by_field_name("operator")
                .is_some_and(|o| node_text(o, source) == "!") =>
        {
            cond.child_by_field_name("operand")
                .is_some_and(|operand| holds_when_true(operand, name, source, root))
        }
        "binary_expression" if binary_operator(cond, source) == Some("||") => [
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        ]
        .into_iter()
        .flatten()
        .any(|side| implies_check_when_false(side, name, source, root)),
        _ => false,
    }
}

fn is_identifier_named(node: Node<'_>, name: &str, source: &str) -> bool {
    node.kind() == "identifier" && node_text(node, source) == name
}

/// `ALLOWED.contains(name)`, `"lit".equals(name)`, `name.equals("lit")` or
/// `name.startsWith("<constant prefix>")`.
fn is_fixed_check(call: Node<'_>, name: &str, source: &str, root: Node<'_>) -> bool {
    let Some(method) = call_method_name(call, source) else {
        return false;
    };
    let Some(receiver) = call.child_by_field_name("object") else {
        return false;
    };
    let args = named_args(call);
    let [arg] = args.as_slice() else {
        return false;
    };
    match method {
        "contains" => {
            is_identifier_named(*arg, name, source) && is_fixed_collection(receiver, source, root)
        }
        "equals" | "equalsIgnoreCase" => {
            (literal_content(receiver, source).is_some() && is_identifier_named(*arg, name, source))
                || (is_identifier_named(receiver, name, source)
                    && literal_content(*arg, source).is_some())
        }
        "startsWith" => {
            is_identifier_named(receiver, name, source)
                && literal_content(*arg, source).is_some_and(is_pinning_prefix)
        }
        _ => false,
    }
}

/// A prefix that fixes where the lookup goes: not empty and not just a scheme
/// (`ldap://`, `java:`), which leaves the host to the attacker.
fn is_pinning_prefix(prefix: &str) -> bool {
    !prefix.is_empty() && !prefix.ends_with(':') && !prefix.ends_with("//")
}

fn is_upper_snake(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A collection built only from string literals: inline, or a `static final`
/// UPPER_SNAKE field of this file that nothing else touches.
fn is_fixed_collection(receiver: Node<'_>, source: &str, root: Node<'_>) -> bool {
    let receiver = unwrap_parens(receiver);
    if receiver.kind() != "identifier" {
        return is_literal_collection(receiver, source);
    }
    let name = node_text(receiver, source);
    if !is_upper_snake(name) {
        return false;
    }
    let mut field_inits = 0;
    let mut literal_init = false;
    for node in descendants(root) {
        if node.kind() != "identifier" || node_text(node, source) != name {
            continue;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        match parent.kind() {
            "variable_declarator"
                if parent
                    .child_by_field_name("name")
                    .is_some_and(|n| same(n, node)) =>
            {
                field_inits += 1;
                let is_static_final_field = parent.parent().is_some_and(|decl| {
                    decl.kind() == "field_declaration" && {
                        let mut cursor = decl.walk();
                        let modifiers = decl
                            .children(&mut cursor)
                            .find(|c| c.kind() == "modifiers")
                            .map(|m| node_text(m, source))
                            .unwrap_or_default();
                        modifiers.split_whitespace().any(|w| w == "static")
                            && modifiers.split_whitespace().any(|w| w == "final")
                    }
                });
                literal_init = is_static_final_field
                    && parent
                        .child_by_field_name("value")
                        .is_some_and(|v| is_literal_collection(v, source));
            }
            // Read-only uses of the collection.
            "method_invocation"
                if parent
                    .child_by_field_name("object")
                    .is_some_and(|o| same(o, node))
                    && call_method_name(parent, source).is_some_and(|m| {
                        matches!(m, "contains" | "containsKey" | "isEmpty" | "size")
                    }) => {}
            _ => return false,
        }
    }
    field_inits == 1 && literal_init
}

fn is_literal_collection(expr: Node<'_>, source: &str) -> bool {
    match expr.kind() {
        "string_literal" => literal_content(expr, source).is_some(),
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|inner| is_literal_collection(inner, source)),
        "method_invocation" => {
            let (Some(receiver), Some(method)) = (
                expr.child_by_field_name("object"),
                call_method_name(expr, source),
            ) else {
                return false;
            };
            let receiver = type_final_segment(node_text(receiver, source));
            let known = matches!(
                (receiver, method),
                ("Set" | "List", "of" | "copyOf")
                    | ("ImmutableSet" | "ImmutableList" | "Map", "of")
                    | ("Arrays", "asList")
                    | (
                        "Collections",
                        "unmodifiableSet" | "unmodifiableList" | "unmodifiableCollection"
                    )
            );
            let args = named_args(expr);
            known && !args.is_empty() && args.iter().all(|a| is_literal_collection(*a, source))
        }
        "object_creation_expression" => {
            let Some(ty) = expr.child_by_field_name("type") else {
                return false;
            };
            let ty = type_final_segment(node_text(ty, source).split('<').next().unwrap_or(""));
            let args = named_args(expr);
            matches!(
                ty,
                "HashSet" | "LinkedHashSet" | "TreeSet" | "ArrayList" | "LinkedList"
            ) && !args.is_empty()
                && args.iter().all(|a| is_literal_collection(*a, source))
        }
        _ => false,
    }
}

// ─── Log injection: CR/LF neutralisers ─────────────────────────────────────

/// Names of the repo helpers that are trusted to neutralise CR and LF. A helper
/// of this name that is defined in the same file is trusted only when its body
/// does neutralise them; one defined elsewhere is assumed to.
const LOG_HELPER_NAMES: &[&str] = &[
    "sanitizeforlog",
    "sanitizelog",
    "sanitizeloginput",
    "sanitizelogmessage",
    "neutralizeforlog",
    "neutralizecrlf",
    "escapeforlog",
    "stripcrlf",
    "removecrlf",
    "cleanforlog",
];

/// Escapers that turn CR and LF into escape sequences.
const ESCAPE_CALLS: &[&str] = &[
    "escapeJava",
    "escapeJson",
    "escapeEcmaScript",
    "forJava",
    "forJavaScript",
    "encodeForJavaScript",
];

/// True when the call yields a value without raw CR/LF: a `replace` /
/// `replaceAll` chain that removes both (`[\r\n]`, `\R`, `\s`, `\p{Cntrl}`, or
/// one call for each), an escaper such as `StringEscapeUtils.escapeJava`, or a
/// log-sanitising helper.
pub(super) fn is_crlf_neutraliser(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "method_invocation" {
        return false;
    }
    let Some(method) = call_method_name(node, source) else {
        return false;
    };
    if ESCAPE_CALLS.contains(&method) {
        return true;
    }
    if LOG_HELPER_NAMES.contains(&method.to_ascii_lowercase().as_str()) {
        return helper_neutralises(node, method, source);
    }
    replace_chain_covers_crlf(node, source)
}

/// A `sanitizeForLog(..)` style helper is trusted unless this file defines it
/// without neutralising CR and LF.
fn helper_neutralises(call: Node<'_>, name: &str, source: &str) -> bool {
    let mut root = call;
    while let Some(p) = root.parent() {
        root = p;
    }
    let nodes = descendants(root);
    for def in nodes
        .iter()
        .filter(|n| n.kind() == "method_declaration")
        .filter(|n| {
            n.child_by_field_name("name")
                .is_some_and(|nm| node_text(nm, source) == name)
        })
    {
        let ok = descendants(*def).into_iter().any(|n| {
            n.kind() == "method_invocation"
                && call_method_name(n, source).is_some_and(|m| m != name)
                && is_crlf_neutraliser(n, source)
        });
        if !ok {
            return false;
        }
    }
    true
}

fn replace_chain_covers_crlf(node: Node<'_>, source: &str) -> bool {
    let (mut lf, mut cr) = (false, false);
    let mut current = node;
    while current.kind() == "method_invocation" {
        let Some(method) = call_method_name(current, source) else {
            break;
        };
        if method != "replace" && method != "replaceAll" {
            break;
        }
        let args = named_args(current);
        if let [pattern, replacement] = args.as_slice() {
            let pattern = node_text(*pattern, source);
            let replacement = node_text(*replacement, source);
            let reintroduces = has_escape(replacement, 'n') || has_escape(replacement, 'r');
            if !reintroduces {
                let (l, c) = if method == "replaceAll" {
                    regex_coverage(pattern)
                } else {
                    literal_coverage(pattern)
                };
                lf |= l;
                cr |= c;
            }
        }
        match current.child_by_field_name("object") {
            Some(object) => current = object,
            None => break,
        }
    }
    lf && cr
}

fn has_escape(text: &str, letter: char) -> bool {
    text.contains(&format!("\\{letter}"))
}

/// `replaceAll` pattern source text. `\n` is a Java escape for LF or a regex
/// escape for it; after collapsing doubled backslashes both read `\n`. A
/// pattern removes both CR and LF only when it is a class or an alternation of
/// single characters (`[\r\n]`, `\r|\n`) or a class such as `\R`, `\s`,
/// `\p{Cntrl}`. A sequence like `\r\n` leaves a lone LF or CR, and a negated
/// class keeps the listed characters, so neither counts.
fn regex_coverage(pattern: &str) -> (bool, bool) {
    let text = pattern.replace("\\\\", "\\");
    if text.contains("[^") {
        return (false, false);
    }
    let classes = ["\\R", "\\s", "\\p{Cntrl}", "\\p{Cc}"];
    if classes.iter().any(|c| text.contains(c)) {
        return (true, true);
    }
    if let Some(start) = text.find('[') {
        let body = text[start + 1..].split(']').next().unwrap_or("");
        return (has_escape(body, 'n'), has_escape(body, 'r'));
    }
    let inner = text.trim_matches('"');
    let alternatives: Vec<&str> = inner.split('|').collect();
    if alternatives.len() > 1 && alternatives.iter().all(|a| *a == "\\n" || *a == "\\r") {
        return (has_escape(inner, 'n'), has_escape(inner, 'r'));
    }
    (inner == "\\n", inner == "\\r")
}

/// `replace` pattern source text: only a Java escape of the character works;
/// `"\\n"` replaces a backslash followed by `n`.
fn literal_coverage(pattern: &str) -> (bool, bool) {
    let plain = pattern.replace("\\\\", "");
    (has_escape(&plain, 'n'), has_escape(&plain, 'r'))
}

/// The taint walk's HTML-encoder sanitisers (`Encode.forHtml`, `StringEscapeUtils.escapeHtml4`,
/// `HtmlUtils.htmlEscape`) match the receiver text loosely (a substring test). This narrows
/// them to the real libraries: a package-qualified receiver is trusted only when that exact
/// name is a known encoder class (`com.acme.web.Encode` and `org.owasp.fake.Encode` are not),
/// a simple type name is trusted unless the file imports it from a different package or
/// declares a class of that name, and a variable receiver is left to the loose match.
pub(super) fn html_encoder_receiver_is_library(receiver: &str, source: &str) -> bool {
    let text: String = receiver.split_whitespace().collect();
    let path = text.split(['(', '[']).next().unwrap_or("");
    let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    let Some(at) = segs
        .iter()
        .position(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
    else {
        return true;
    };
    let simple = segs[at];
    let fqns = crate::rules::java_flow::encoders::ENCODER_FQNS;
    if at > 0 {
        return fqns.contains(&segs[..=at].join(".").as_str());
    }
    let suffix = format!(".{simple}");
    let mut imported = None;
    for line in source.lines() {
        if let Some(rest) = line.trim().strip_prefix("import ") {
            let rest = rest.trim().trim_end_matches(';').trim();
            if !rest.starts_with("static ") && rest.ends_with(&suffix) {
                imported = Some(rest.to_string());
            }
        }
    }
    if let Some(full) = imported {
        return fqns.contains(&full.as_str());
    }
    !source
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .collect::<Vec<_>>()
        .windows(2)
        .any(|w| matches!(w[0], "class" | "interface" | "enum") && w[1] == simple)
}
