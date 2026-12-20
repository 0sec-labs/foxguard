//! Object tracking for Java rules about a deserializer that is created and
//! used without the configuration that makes it safe (`java/insecure-deserializer-config`
//! in `java_deser.rs`), plus `java/xxe-jaxb-unmarshal`.
//!
//! A creation site (`new XStream()`) is bound to a variable; every call on
//! that variable is collected from the enclosing method, or from the whole file
//! for a field. The object is reported only when no sufficient configuration
//! is seen. Anything that cannot be read from the source is "unknown" and
//! reported at lower confidence instead of being assumed safe: a call inside a
//! branch or loop, and an object handed to a method we cannot see. A helper
//! defined in the same file is read.

use tree_sitter::Node;

use crate::rules::common::make_finding;
use crate::rules::java_primitives::{args_of, enclosing_scope, simple_name, text, walk};
use crate::rules::java_scope::declared_type_at;
use crate::rules::Rule;
use crate::{Finding, Language, Severity};

// ─── Shared object-tracking engine ───────────────────────────────────────────

/// What the source says about one tracked object.
#[derive(Default, Clone, Debug)]
pub(super) struct Facts {
    /// Something we cannot read may have configured the object.
    pub(super) unknown: bool,
    /// XStream: an allowlist (`allowTypes`, `addPermission`, security setup).
    pub(super) allow: bool,
    /// XStream: only a denylist.
    pub(super) deny: bool,
}

pub(super) struct Spec {
    /// Methods that return a parser derived from the tracked object and share
    /// its configuration.
    pub(super) derive: &'static [&'static str],
    /// Methods that parse or deserialize with the tracked object.
    pub(super) uses: &'static [&'static str],
    /// Allow and deny calls that configure the tracked object (XStream).
    pub(super) configure: &'static [&'static str],
}

pub(super) struct Acc<'t> {
    pub(super) facts: Facts,
    pub(super) used: Vec<Node<'t>>,
    pub(super) returned: bool,
}

impl Acc<'_> {
    pub(super) fn new() -> Self {
        Acc {
            facts: Facts::default(),
            used: Vec::new(),
            returned: false,
        }
    }
}

/// Root identifier of a receiver chain and the method names crossed to reach
/// it: `f.newSAXParser().getXMLReader()` gives (`f`, [`getXMLReader`,
/// `newSAXParser`]). A `this.x` or `Type.x` field access gives `x`.
pub(super) fn chain_root<'a>(start: Node<'_>, src: &'a str) -> Option<(String, Vec<&'a str>)> {
    let mut names = Vec::new();
    let mut n = start;
    loop {
        match n.kind() {
            "cast_expression" => n = n.child_by_field_name("value")?,
            "parenthesized_expression" => n = n.named_child(0)?,
            "method_invocation" => {
                names.push(text(n.child_by_field_name("name")?, src));
                n = n.child_by_field_name("object")?;
            }
            "identifier" => return Some((text(n, src).to_string(), names)),
            "field_access" => {
                return Some((
                    text(n.child_by_field_name("field")?, src).to_string(),
                    names,
                ))
            }
            _ => return None,
        }
    }
}

pub(super) fn assignment_target(n: Node, src: &str) -> Option<String> {
    let left = n.child_by_field_name("left")?;
    match left.kind() {
        "identifier" => Some(text(left, src).to_string()),
        "field_access" => Some(text(left.child_by_field_name("field")?, src).to_string()),
        _ => None,
    }
}

fn grow_aliases(scope: Node, src: &str, aliases: &mut Vec<String>, spec: &Spec) {
    for _ in 0..4 {
        let mut found: Vec<String> = Vec::new();
        walk(scope, &mut |n| {
            let (name, value) = match n.kind() {
                "variable_declarator" => (
                    n.child_by_field_name("name")
                        .map(|x| text(x, src).to_string()),
                    n.child_by_field_name("value"),
                ),
                "assignment_expression" => {
                    (assignment_target(n, src), n.child_by_field_name("right"))
                }
                _ => return,
            };
            let (Some(name), Some(value)) = (name, value) else {
                return;
            };
            if aliases.contains(&name) || found.contains(&name) {
                return;
            }
            if let Some((root, names)) = chain_root(value, src) {
                if aliases.contains(&root) && names.iter().all(|m| spec.derive.contains(m)) {
                    found.push(name);
                }
            }
        });
        if found.is_empty() {
            return;
        }
        aliases.extend(found);
    }
}

/// True when `node` runs only under some condition relative to `scope`.
pub(super) fn is_conditional(node: Node, scope: Node) -> bool {
    let mut cur = node;
    while let Some(p) = cur.parent() {
        if p.id() == scope.id() {
            return false;
        }
        if matches!(
            p.kind(),
            "if_statement"
                | "ternary_expression"
                | "while_statement"
                | "do_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "switch_expression"
                | "switch_statement"
                | "catch_clause"
                | "finally_clause"
                | "lambda_expression"
        ) {
            return true;
        }
        cur = p;
    }
    false
}

fn declared_locally(scope: Node, src: &str, name: &str) -> bool {
    let mut found = false;
    walk(scope, &mut |n| {
        if matches!(n.kind(), "variable_declarator" | "formal_parameter")
            && n.child_by_field_name("name")
                .is_some_and(|id| text(id, src) == name)
        {
            found = true;
        }
    });
    found
}

/// Same-file methods called `name` taking `arity` arguments.
fn helper_methods<'t>(root: Node<'t>, src: &str, name: &str, arity: usize) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    walk(root, &mut |n| {
        if n.kind() == "method_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|id| text(id, src) == name)
            && n.child_by_field_name("parameters")
                .is_some_and(|p| p.named_child_count() == arity)
        {
            out.push(n);
        }
    });
    out
}

const XSTREAM_ALLOW: &[&str] = &[
    "allowTypes",
    "allowTypeHierarchy",
    "allowTypesByWildcard",
    "allowTypesByRegExp",
    "addPermission",
];
const XSTREAM_DENY: &[&str] = &[
    "denyTypes",
    "denyTypeHierarchy",
    "denyTypesByWildcard",
    "denyTypesByRegExp",
    "denyPermission",
];

/// Walk `scope` and record every configuration call, parse call and escape of
/// the object bound to `aliases`.
#[allow(clippy::too_many_arguments)]
fn collect<'t>(
    scope: Node<'t>,
    src: &str,
    root: Node<'t>,
    mut aliases: Vec<String>,
    spec: &Spec,
    cond_ctx: bool,
    depth: u8,
    acc: &mut Acc<'t>,
) {
    grow_aliases(scope, src, &mut aliases, spec);
    walk(scope, &mut |n| match n.kind() {
        "method_invocation" => {
            let Some(name_node) = n.child_by_field_name("name") else {
                return;
            };
            let name = text(name_node, src);
            let args = args_of(n);
            let conditional = cond_ctx || is_conditional(n, scope);

            let on_alias = n
                .child_by_field_name("object")
                .and_then(|o| chain_root(o, src))
                .is_some_and(|(r, names)| {
                    aliases.contains(&r) && names.iter().all(|m| spec.derive.contains(m))
                });
            if on_alias {
                if spec.configure.contains(&name) && XSTREAM_ALLOW.contains(&name) {
                    if conditional {
                        acc.facts.unknown = true;
                    } else {
                        acc.facts.allow = true;
                    }
                } else if spec.configure.contains(&name) && XSTREAM_DENY.contains(&name) {
                    if !conditional {
                        acc.facts.deny = true;
                    }
                } else if spec.uses.contains(&name) {
                    acc.used.push(n);
                }
            }

            // `XStream.setupDefaultSecurity(x)`
            let alias_arg = |a: &Node| {
                chain_root(*a, src).is_some_and(|(r, ns)| ns.is_empty() && aliases.contains(&r))
            };
            if name == "setupDefaultSecurity"
                && n.child_by_field_name("object")
                    .is_some_and(|o| simple_name(text(o, src)) == "XStream")
                && args.first().is_some_and(alias_arg)
            {
                if conditional {
                    acc.facts.unknown = true;
                } else {
                    acc.facts.allow = true;
                }
                return;
            }

            // The object is handed to another method.
            for (i, a) in args.iter().enumerate() {
                let Some((r, names)) = chain_root(*a, src) else {
                    continue;
                };
                if !aliases.contains(&r) || !names.iter().all(|m| spec.derive.contains(m)) {
                    continue;
                }
                let local_call = match n.child_by_field_name("object") {
                    None => true,
                    Some(o) => text(o, src) == "this",
                };
                let helpers = if local_call && depth < 2 {
                    helper_methods(root, src, name, args.len())
                } else {
                    Vec::new()
                };
                if helpers.is_empty() {
                    acc.facts.unknown = true;
                    continue;
                }
                for h in helpers {
                    let param = h
                        .child_by_field_name("parameters")
                        .and_then(|p| p.named_child(i as u32))
                        .and_then(|p| p.child_by_field_name("name"))
                        .map(|p| text(p, src).to_string());
                    let (Some(param), Some(body)) = (param, h.child_by_field_name("body")) else {
                        acc.facts.unknown = true;
                        continue;
                    };
                    collect(
                        body,
                        src,
                        root,
                        vec![param],
                        spec,
                        conditional,
                        depth + 1,
                        acc,
                    );
                }
            }
        }
        "return_statement" => {
            if let Some((r, names)) = n.named_child(0).and_then(|e| chain_root(e, src)) {
                if aliases.contains(&r) && names.iter().all(|m| spec.derive.contains(m)) {
                    acc.returned = true;
                }
            }
        }
        "object_creation_expression" => {
            if args_of(n).iter().any(|a| {
                chain_root(*a, src).is_some_and(|(r, ns)| ns.is_empty() && aliases.contains(&r))
            }) {
                acc.facts.unknown = true;
            }
        }
        "assignment_expression" => {
            // `this.factory = f` hands the object to code that may configure
            // it elsewhere; a plain local copy is already an alias.
            let copies_alias = n.child_by_field_name("right").is_some_and(|r| {
                chain_root(r, src).is_some_and(|(x, ns)| ns.is_empty() && aliases.contains(&x))
            });
            if copies_alias {
                if let Some(target) = assignment_target(n, src) {
                    if !declared_locally(scope, src, &target) {
                        acc.facts.unknown = true;
                    }
                }
            }
        }
        _ => {}
    });
}

// ─── Binding of a creation expression ───────────────────────────────────────

enum BindingKind {
    /// Held in a local variable or field.
    Var {
        name: String,
        field: bool,
    },
    /// Used straight away: `X.newInstance().newDocumentBuilder().parse(..)`.
    Inline,
    Returned,
    Passed,
    Escapes,
}

/// The expression that holds the created object, after climbing through casts
/// and derive calls, and how it is bound.
fn binding_of<'t>(creation: Node<'t>, src: &str, spec: &Spec) -> (Node<'t>, BindingKind) {
    let mut top = creation;
    while let Some(p) = top.parent() {
        let climb = match p.kind() {
            "cast_expression" | "parenthesized_expression" => true,
            "method_invocation" => {
                p.child_by_field_name("object").map(|o| o.id()) == Some(top.id())
                    && p.child_by_field_name("name")
                        .is_some_and(|nm| spec.derive.contains(&text(nm, src)))
            }
            _ => false,
        };
        if !climb {
            break;
        }
        top = p;
    }
    let kind = match top.parent() {
        Some(p) if p.kind() == "variable_declarator" => {
            let field = p.parent().is_some_and(|d| d.kind() == "field_declaration");
            match p.child_by_field_name("name") {
                Some(nm) => BindingKind::Var {
                    name: text(nm, src).to_string(),
                    field,
                },
                None => BindingKind::Escapes,
            }
        }
        Some(p) if p.kind() == "assignment_expression" => match assignment_target(p, src) {
            Some(name) => BindingKind::Var { name, field: false },
            None => BindingKind::Escapes,
        },
        Some(p)
            if p.kind() == "method_invocation"
                && p.child_by_field_name("object").map(|o| o.id()) == Some(top.id()) =>
        {
            BindingKind::Inline
        }
        Some(p) if p.kind() == "return_statement" => BindingKind::Returned,
        Some(p) if p.kind() == "argument_list" => BindingKind::Passed,
        _ => BindingKind::Escapes,
    };
    (top, kind)
}

/// Collect facts for a creation expression according to how it is bound.
/// Returns false when the binding is not analysable (the creation is skipped).
pub(super) fn analyse_creation<'t>(
    creation: Node<'t>,
    src: &str,
    root: Node<'t>,
    spec: &Spec,
    acc: &mut Acc<'t>,
) -> bool {
    let (top, binding) = binding_of(creation, src, spec);
    let method_scope = enclosing_scope(creation);
    match binding {
        BindingKind::Var { name, field } => {
            let is_field = field
                || (!declared_locally(method_scope, src, &name) && method_scope.id() != root.id());
            let scope = if is_field { root } else { method_scope };
            collect(scope, src, root, vec![name], spec, false, 0, acc);
            true
        }
        BindingKind::Inline => {
            // The chain above the creation is the use.
            let call_on = |p: Node, o: Node| {
                p.kind() == "method_invocation"
                    && p.child_by_field_name("object").map(|x| x.id()) == Some(o.id())
            };
            let mut cur = top.parent().filter(|p| call_on(*p, top));
            while let Some(c) = cur {
                let nm = c
                    .child_by_field_name("name")
                    .map(|n| text(n, src))
                    .unwrap_or("");
                if spec.uses.contains(&nm) {
                    acc.used.push(c);
                }
                cur = c.parent().filter(|p| call_on(*p, c));
            }
            true
        }
        BindingKind::Returned => {
            acc.returned = true;
            true
        }
        BindingKind::Passed => {
            acc.facts.unknown = true;
            true
        }
        BindingKind::Escapes => false,
    }
}

const REQUEST_TYPES: &[&str] = &[
    "HttpServletRequest",
    "ServletRequest",
    "MultipartHttpServletRequest",
    "MultipartFile",
    "Part",
    "HttpExchange",
    "ContainerRequestContext",
];
const REQUEST_READERS: &[&str] = &[
    "getInputStream",
    "getReader",
    "getParameter",
    "getParameterValues",
    "getHeader",
    "getQueryString",
    "getRequestBody",
    "getBytes",
    "getPart",
    "getEntityStream",
];
const REQUEST_ANNOTATIONS: &[&str] = &[
    "@RequestBody",
    "@RequestParam",
    "@RequestPart",
    "@PathVariable",
    "@RequestHeader",
];

/// True when `node` reads from a request: a call on a request-typed object, a
/// request-typed or annotated parameter, or a local variable initialised from
/// one (followed through a few single assignments).
fn is_request_derived(node: Node, src: &str, scope: Node, depth: u8) -> bool {
    match node.kind() {
        "method_invocation" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| text(n, src))
                .unwrap_or("");
            if REQUEST_READERS.contains(&name) {
                if let Some((root, _)) = node
                    .child_by_field_name("object")
                    .and_then(|o| chain_root(o, src))
                {
                    let at = node.child_by_field_name("object").unwrap_or(node);
                    if declared_type_at(at, &root, src)
                        .is_some_and(|t| REQUEST_TYPES.contains(&t.as_str()))
                    {
                        return true;
                    }
                }
            }
        }
        "identifier" => {
            let name = text(node, src);
            if declared_type_at(node, name, src)
                .is_some_and(|t| REQUEST_TYPES.contains(&t.as_str()))
            {
                return true;
            }
            let mut annotated = false;
            let mut inits: Vec<Node> = Vec::new();
            walk(scope, &mut |n| match n.kind() {
                "formal_parameter" => {
                    if n.child_by_field_name("name")
                        .is_some_and(|id| text(id, src) == name)
                        && REQUEST_ANNOTATIONS.iter().any(|a| text(n, src).contains(a))
                    {
                        annotated = true;
                    }
                }
                "variable_declarator"
                    if n.child_by_field_name("name")
                        .is_some_and(|id| text(id, src) == name) =>
                {
                    if let Some(v) = n.child_by_field_name("value") {
                        inits.push(v);
                    }
                }
                _ => {}
            });
            if annotated {
                return true;
            }
            if depth < 3 && inits.len() == 1 {
                return is_request_derived(inits[0], src, scope, depth + 1);
            }
            return false;
        }
        _ => {}
    }
    let mut cursor = node.walk();
    let children: Vec<Node> = node.named_children(&mut cursor).collect();
    children
        .into_iter()
        .any(|c| is_request_derived(c, src, scope, depth))
}

/// `unmarshaller.unmarshal(<stream, reader, file or URL>)`: JAXB parses that
/// source with a parser nobody can configure, so the only safe input is an
/// already-hardened `XMLStreamReader`, `Node` or `SAXSource`.
fn unmarshal_findings(rule: &JaxbUnmarshalXxe, root: Node, src: &str) -> Vec<Finding> {
    const RAW_SOURCES: &[&str] = &[
        "StreamSource",
        "InputSource",
        "File",
        "FileInputStream",
        "ByteArrayInputStream",
        "StringReader",
        "FileReader",
        "InputStreamReader",
        "BufferedReader",
        "BufferedInputStream",
        "URL",
        "InputStream",
        "Reader",
    ];
    let mut out = Vec::new();
    walk(root, &mut |n| {
        if n.kind() != "method_invocation" {
            return;
        }
        let (Some(name), Some(obj)) = (
            n.child_by_field_name("name"),
            n.child_by_field_name("object"),
        ) else {
            return;
        };
        if text(name, src) != "unmarshal" {
            return;
        }
        let obj_text = text(obj, src);
        let is_jaxb_static = simple_name(obj_text) == "JAXB";
        let is_unmarshaller = obj_text.contains("createUnmarshaller")
            || chain_root(obj, src)
                .and_then(|(r, _)| declared_type_at(obj, &r, src))
                .is_some_and(|t| t == "Unmarshaller");
        if !is_jaxb_static && !is_unmarshaller {
            return;
        }
        let args = args_of(n);
        let Some(first) = args.first() else { return };
        let raw = match first.kind() {
            "object_creation_expression" => first
                .child_by_field_name("type")
                .is_some_and(|t| RAW_SOURCES.contains(&simple_name(text(t, src)))),
            "identifier" => declared_type_at(*first, text(*first, src), src)
                .is_some_and(|t| RAW_SOURCES.contains(&t.as_str())),
            "method_invocation" => first.child_by_field_name("name").is_some_and(|m| {
                matches!(text(m, src), "getInputStream" | "getReader" | "openStream")
            }),
            _ => false,
        };
        if !raw {
            return;
        }
        let request = is_request_derived(*first, src, enclosing_scope(n), 0);
        let mut f = make_finding(
            rule.id(),
            if request { Severity::High } else { Severity::Medium },
            rule.cwe(),
            "JAXB unmarshal reads this source with a default XML parser that cannot be hardened: external entities and DTDs are resolved. Parse it with a hardened XMLStreamReader or SAXSource instead",
            n,
            src,
        );
        f.confidence = if request { 0.8 } else { 0.7 };
        f.fix_suggestion = Some("Create an XMLInputFactory with SUPPORT_DTD and IS_SUPPORTING_EXTERNAL_ENTITIES set to false and pass its XMLStreamReader to unmarshal".to_string());
        out.push(f);
    });
    out
}

pub struct JaxbUnmarshalXxe;

impl Rule for JaxbUnmarshalXxe {
    fn id(&self) -> &str {
        "java/xxe-jaxb-unmarshal"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn cwe(&self) -> Option<&str> {
        Some("CWE-611")
    }
    fn description(&self) -> &str {
        "JAXB unmarshal of a raw stream, reader, file or URL resolves external entities and DTDs"
    }
    fn language(&self) -> Language {
        Language::Java
    }
    fn check(&self, source: &str, tree: &tree_sitter::Tree) -> Vec<Finding> {
        let root = tree.root_node();
        unmarshal_findings(self, root, source)
    }
}
