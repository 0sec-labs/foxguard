//! Java deserializer rules: `java/insecure-deserializer-config` (XStream
//! without an allowlist, Jackson default typing, Kryo registration disabled,
//! Fastjson auto-type) and the recognised class filters that
//! `java/no-unsafe-deserialization` accepts. The object-tracking engine is
//! shared with the XXE rule in `java_hardening.rs`.

use std::path::Path;

use tree_sitter::Node;

use crate::rules::common::make_finding;
use crate::rules::java_hardening::{
    analyse_creation, assignment_target, is_conditional, Acc, Spec,
};
use crate::rules::java_primitives::{args_of, enclosing_scope, simple_name, text, walk};
use crate::rules::Rule;
use crate::{Finding, Language, Severity};

// ─── java/insecure-deserializer-config ──────────────────────────────────────

pub struct InsecureDeserializerConfig;

impl InsecureDeserializerConfig {
    fn finding(&self, node: Node, src: &str, msg: &str, confidence: f32) -> Finding {
        let mut f = make_finding(self.id(), self.severity(), self.cwe(), msg, node, src);
        f.confidence = confidence;
        f
    }
}

/// The single initialiser of local `name` under `scope`, provided nothing else
/// declares or assigns that name.
fn single_initializer<'t>(scope: Node<'t>, src: &str, name: &str) -> Option<Node<'t>> {
    let mut inits: Vec<Option<Node>> = Vec::new();
    let mut assigned = false;
    walk(scope, &mut |n| match n.kind() {
        "variable_declarator" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| text(id, src) == name)
            {
                inits.push(n.child_by_field_name("value"));
            }
        }
        "assignment_expression" if assignment_target(n, src).as_deref() == Some(name) => {
            assigned = true;
        }
        _ => {}
    });
    match (inits.as_slice(), assigned) {
        ([Some(i)], false) => Some(*i),
        _ => None,
    }
}

/// True when a Jackson polymorphic type validator expression admits every
/// type: the laissez-faire validator, or a builder that allows `Object` (or an
/// empty prefix) as base type or subtype.
fn validator_is_permissive<'t>(expr: Node<'t>, src: &str, scope: Node<'t>, depth: u8) -> bool {
    let t = text(expr, src);
    if t.contains("LaissezFaireSubTypeValidator") {
        return true;
    }
    let mut permissive = false;
    walk(expr, &mut |n| {
        if n.kind() == "method_invocation"
            && n.child_by_field_name("name")
                .is_some_and(|m| matches!(text(m, src), "allowIfBaseType" | "allowIfSubType"))
        {
            if let Some(a) = args_of(n).first() {
                if matches!(
                    text(*a, src),
                    "Object.class" | "java.lang.Object.class" | "\"\"" | "\"java\"" | "\"java.\""
                ) {
                    permissive = true;
                }
            }
        }
    });
    if permissive {
        return true;
    }
    if expr.kind() == "identifier" && depth < 2 {
        if let Some(init) = single_initializer(scope, src, t) {
            return validator_is_permissive(init, src, scope, depth + 1);
        }
    }
    false
}

impl Rule for InsecureDeserializerConfig {
    fn id(&self) -> &str {
        "java/insecure-deserializer-config"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&str> {
        Some("CWE-502")
    }
    fn description(&self) -> &str {
        "Deserializer configured to instantiate arbitrary types (XStream without an allowlist, Jackson default typing, Kryo without registration, Fastjson auto-type)"
    }
    fn language(&self) -> Language {
        Language::Java
    }
    fn applies_to_path(&self, path: &Path) -> bool {
        path.extension().is_some_and(|e| e == "java")
    }
    fn check(&self, source: &str, tree: &tree_sitter::Tree) -> Vec<Finding> {
        let src = source;
        let root = tree.root_node();
        let mut findings = Vec::new();

        let xstream_spec = Spec {
            derive: &[],
            uses: &["fromXML", "createObjectInputStream"],
            configure: &[
                "allowTypes",
                "allowTypeHierarchy",
                "allowTypesByWildcard",
                "allowTypesByRegExp",
                "addPermission",
                "denyTypes",
                "denyTypeHierarchy",
                "denyTypesByWildcard",
                "denyTypesByRegExp",
                "denyPermission",
            ],
        };

        walk(root, &mut |node| match node.kind() {
            "object_creation_expression" => {
                let Some(ty) = node.child_by_field_name("type") else {
                    return;
                };
                if simple_name(text(ty, src)) != "XStream" {
                    return;
                }
                let mut acc = Acc::new();
                if !analyse_creation(node, src, root, &xstream_spec, &mut acc) {
                    return;
                }
                let f = &acc.facts;
                if f.allow {
                    return;
                }
                let used = !acc.used.is_empty();
                if !used && !acc.returned && !f.unknown {
                    return;
                }
                let (confidence, tail) = if f.unknown || !used {
                    (
                        0.4,
                        " (an allowlist may be added in code this rule cannot see)",
                    )
                } else if f.deny {
                    (0.45, " (a denylist is not an allowlist)")
                } else {
                    (0.6, "")
                };
                findings.push(self.finding(
                    node,
                    src,
                    &format!(
                        "XStream is used to read XML without an allowlist (allowTypes, allowTypeHierarchy, addPermission or setupDefaultSecurity): crafted XML can instantiate arbitrary classes. Releases before 1.4.18 allow everything by default{tail}"
                    ),
                    confidence,
                ));
            }
            "method_invocation" => {
                let Some(name_node) = node.child_by_field_name("name") else {
                    return;
                };
                let args = args_of(node);
                match text(name_node, src) {
                    "enableDefaultTyping" => findings.push(self.finding(
                        node,
                        src,
                        "Jackson enableDefaultTyping() makes the mapper honour class names in the input for broad type sets (a gadget-chain deserialization risk); use activateDefaultTyping with a restrictive PolymorphicTypeValidator, or typed @JsonSubTypes",
                        0.8,
                    )),
                    "activateDefaultTyping" | "activateDefaultTypingAsProperty" => {
                        let scope = enclosing_scope(node);
                        if args
                            .first()
                            .is_some_and(|v| validator_is_permissive(*v, src, scope, 0))
                        {
                            findings.push(self.finding(
                                node,
                                src,
                                "Jackson activateDefaultTyping() with a validator that allows every type (LaissezFaireSubTypeValidator or allowIfBaseType/allowIfSubType of Object): restrict it to the packages you expect",
                                0.8,
                            ));
                        }
                    }
                    "setRegistrationRequired" => {
                        let false_arg = args.first().is_some_and(|a| text(*a, src) == "false");
                        let on_kryo = node.child_by_field_name("object").is_some_and(|o| {
                            let ot = text(o, src);
                            ot.to_ascii_lowercase().contains("kryo")
                                || crate::rules::java_scope::declared_type_at(o, ot, src).is_some_and(|t| t == "Kryo")
                        });
                        if false_arg && on_kryo {
                            findings.push(self.finding(
                                node,
                                src,
                                "Kryo setRegistrationRequired(false) lets the input pick any class to instantiate; keep registration required and register the expected classes",
                                0.8,
                            ));
                        }
                    }
                    "setAutoTypeSupport" if args.first().is_some_and(|a| text(*a, src) == "true") => {
                        findings.push(self.finding(
                            node,
                            src,
                            "Fastjson setAutoTypeSupport(true) lets the input select the class to instantiate; leave it off or restrict it with addAccept",
                            0.8,
                        ));
                    }
                    _ => {}
                }
            }
            _ => {}
        });
        findings
    }
}

// ─── Recognised filters (used by java/no-unsafe-deserialization) ────────────

/// The class overrides `resolveClass`/`resolveProxyClass` with an allowlist:
/// the class name is checked before any class is returned, and the path that
/// fails the check throws. Anything else (a throw that does not look at the
/// requested class, a throw under an unrelated condition, a denylist test)
/// is not trusted and the read stays reported.
fn class_overrides_resolve_class_with_check(class: Node, src: &str) -> bool {
    let mut ok = false;
    walk(class, &mut |n| {
        if n.kind() == "method_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|m| matches!(text(m, src), "resolveClass" | "resolveProxyClass"))
            && resolve_method_is_allowlist(n, src)
        {
            ok = true;
        }
    });
    ok
}

fn mentions(node: Node, src: &str, name: &str) -> bool {
    let mut found = false;
    walk(node, &mut |n| {
        if n.kind() == "identifier" && text(n, src) == name {
            found = true;
        }
    });
    found
}

/// The condition really compares the requested class against something: it
/// calls `startsWith`, `equals`, `contains`, `matches`, ... with the class
/// (name) involved, and no argument is an empty literal. `getName() != null`
/// holds for every class and proves nothing.
fn is_class_name_test(cond: Node, src: &str, param: &str) -> bool {
    let mut found = false;
    walk(cond, &mut |n| {
        if n.kind() != "method_invocation" {
            return;
        }
        let test = n.child_by_field_name("name").is_some_and(|m| {
            matches!(
                text(m, src),
                "startsWith"
                    | "equals"
                    | "equalsIgnoreCase"
                    | "contains"
                    | "matches"
                    | "containsKey"
            )
        });
        let vacuous = args_of(n).iter().any(|a| {
            a.kind() == "string_literal" && matches!(text(*a, src), "\"\"" | "\".*\"" | "\"*\"")
        });
        if test && !vacuous && mentions(n, src, param) {
            found = true;
        }
    });
    found
}

/// `!x` or `!a && !b ...`: true when the condition holds only for classes that
/// are not on some list.
fn is_negated_test(cond: Node, src: &str) -> bool {
    let mut c = cond;
    while c.kind() == "parenthesized_expression" {
        match c.named_child(0) {
            Some(i) => c = i,
            None => return false,
        }
    }
    match c.kind() {
        "unary_expression" => c
            .child_by_field_name("operator")
            .is_some_and(|o| text(o, src) == "!"),
        "binary_expression" => {
            c.child_by_field_name("operator")
                .is_some_and(|o| text(o, src) == "&&")
                && c.child_by_field_name("left")
                    .is_some_and(|l| is_negated_test(l, src))
                && c.child_by_field_name("right")
                    .is_some_and(|r| is_negated_test(r, src))
        }
        _ => false,
    }
}

fn branch_throws(branch: Node) -> bool {
    match branch.kind() {
        "throw_statement" => true,
        "block" => {
            let mut cursor = branch.walk();
            let last = branch
                .named_children(&mut cursor)
                .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
                .last();
            last.is_some_and(branch_throws)
        }
        _ => false,
    }
}

fn resolve_method_is_allowlist(method: Node, src: &str) -> bool {
    let Some(param) = method
        .child_by_field_name("parameters")
        .and_then(|p| p.named_child(0))
        .and_then(|p| p.child_by_field_name("name"))
        .map(|p| text(p, src))
    else {
        return false;
    };
    let Some(body) = method.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    let stmts: Vec<Node> = body
        .named_children(&mut cursor)
        .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
        .collect();
    // Form 1: `if (!allowed(desc...)) throw ..;` before any other statement
    // that can return a class.
    let first_exit = stmts
        .iter()
        .position(|s| {
            let mut returns = s.kind() == "return_statement";
            walk(*s, &mut |n| returns |= n.kind() == "return_statement");
            returns && !(s.kind() == "if_statement" && is_guard_throw(*s, src, param))
        })
        .unwrap_or(stmts.len());
    if stmts[..first_exit]
        .iter()
        .any(|s| is_guard_throw(*s, src, param))
    {
        return true;
    }
    // Form 2: every `return` sits under an `if` that tests the class and the
    // method ends in a `throw`.
    if stmts.last().is_none_or(|l| l.kind() != "throw_statement") {
        return false;
    }
    let mut all_guarded = true;
    let mut any_return = false;
    walk(body, &mut |n| {
        if n.kind() != "return_statement" {
            return;
        }
        any_return = true;
        let mut cur = n.parent();
        let mut guarded = false;
        while let Some(p) = cur {
            if p.id() == body.id() {
                break;
            }
            if p.kind() == "if_statement"
                && p.child_by_field_name("condition")
                    .is_some_and(|c| is_class_name_test(c, src, param) && !is_negated_test(c, src))
                && p.child_by_field_name("consequence").is_some_and(|c| {
                    c.start_byte() <= n.start_byte() && n.end_byte() <= c.end_byte()
                })
            {
                guarded = true;
            }
            cur = p.parent();
        }
        all_guarded &= guarded;
    });
    any_return && all_guarded
}

/// `if (!<test on the class>) throw ..;` with no `else`.
fn is_guard_throw(s: Node, src: &str, param: &str) -> bool {
    s.kind() == "if_statement"
        && s.child_by_field_name("alternative").is_none()
        && s.child_by_field_name("condition")
            .is_some_and(|c| is_class_name_test(c, src, param) && is_negated_test(c, src))
        && s.child_by_field_name("consequence")
            .is_some_and(branch_throws)
}

/// A class declared in this file that extends `ObjectInputStream`.
pub(crate) fn is_same_file_ois_subclass(root: Node, src: &str, name: &str) -> bool {
    let mut ok = false;
    walk(root, &mut |n| {
        if n.kind() == "class_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|c| text(c, src) == name)
            && n.child_by_field_name("superclass")
                .is_some_and(|s| text(s, src).contains("ObjectInputStream"))
        {
            ok = true;
        }
    });
    ok
}

fn same_file_class_with_resolve_check(root: Node, src: &str, name: &str) -> bool {
    let mut ok = false;
    walk(root, &mut |n| {
        if n.kind() == "class_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|c| text(c, src) == name)
            && n.child_by_field_name("superclass")
                .is_some_and(|s| text(s, src).contains("ObjectInputStream"))
            && class_overrides_resolve_class_with_check(n, src)
        {
            ok = true;
        }
    });
    ok
}

/// An expression that creates a stream whose class resolution is checked: a
/// same-file subclass overriding `resolveClass` with a `throw`, an anonymous
/// subclass doing so, or a commons-io `ValidatingObjectInputStream` that has
/// `accept(...)` in its chain.
fn creation_is_filtered(expr: Node, src: &str, root: Node) -> bool {
    let mut cur = expr;
    loop {
        match cur.kind() {
            "parenthesized_expression" => match cur.named_child(0) {
                Some(n) => cur = n,
                None => return false,
            },
            "method_invocation" => {
                let name = cur
                    .child_by_field_name("name")
                    .map(|n| text(n, src))
                    .unwrap_or("");
                let Some(object) = cur.child_by_field_name("object") else {
                    return false;
                };
                if name != "accept" {
                    cur = object;
                    continue;
                }
                // `new ValidatingObjectInputStream(..).accept(..)[.accept(..)]`
                let mut base = Some(object);
                while let Some(b) = base {
                    if b.kind() == "object_creation_expression" {
                        return b.child_by_field_name("type").is_some_and(|t| {
                            simple_name(text(t, src)) == "ValidatingObjectInputStream"
                        });
                    }
                    base = if b.kind() == "method_invocation" {
                        b.child_by_field_name("object")
                    } else {
                        None
                    };
                }
                return false;
            }
            "object_creation_expression" => {
                if cur.child_by_field_name("type").is_some_and(|t| {
                    same_file_class_with_resolve_check(root, src, simple_name(text(t, src)))
                }) {
                    return true;
                }
                let mut cursor = cur.walk();
                let anonymous_check = cur.named_children(&mut cursor).any(|c| {
                    c.kind() == "class_body" && class_overrides_resolve_class_with_check(c, src)
                });
                return anonymous_check;
            }
            _ => return false,
        }
    }
}

/// True when the `createFilter` call `call` provably denotes the JDK's
/// `ObjectInputFilter.Config.createFilter`: the receiver is that class by its
/// fully qualified name, or by a name this file imports from `java.io` that no
/// type declared in the file shadows; an unqualified call needs a static import
/// of exactly that member and no method of that name declared in the file. A
/// project class with its own `createFilter` is therefore not trusted.
fn is_object_input_filter_config_receiver(call: Node, src: &str) -> bool {
    let mut root = call;
    while let Some(p) = root.parent() {
        root = p;
    }
    // The import list comes from the parse tree, which does not translate unicode escapes: an
    // escaped import is invisible, so nothing is trusted in such a file.
    if src.contains("\\u") {
        return false;
    }
    let imports = crate::rules::java_index::ImportCtx::from_tree(root, src);
    const FILTER: &str = "java.io.ObjectInputFilter";
    const CONFIG: &str = "java.io.ObjectInputFilter.Config";
    let index = crate::rules::java_flow::current_project_index();
    // A scanned project class that the name may denote (same package, ambiguous wildcard, a
    // duplicated or unreadable file, or a split package under `java.io`) is never the JDK's.
    let project_type = |name: &str| {
        index.as_ref().is_some_and(|ix| {
            ix.resolve_type(&imports, name).is_some() || ix.may_be_project_type(&imports, name)
        })
    };
    // A wildcard import vouches for a name only when a COMPLETE project index proves no project class
    // of that name exists: a same-package class beats `import java.io.*;`, and a single-file
    // scan cannot see one.
    let wildcard_ok = |package: &str| {
        index.as_ref().is_some_and(|ix| ix.is_complete())
            && imports.on_demand_imports().iter().any(|p| p == package)
    };
    // `ObjectInputFilter` names the JDK type: imported by name, or by `java.io.*` with an index.
    let filter_is_jdk = || {
        if imports.declares_type("ObjectInputFilter") || project_type("ObjectInputFilter") {
            return false;
        }
        match imports.single_import("ObjectInputFilter") {
            Some(full) => full == FILTER,
            None => wildcard_ok("java.io"),
        }
    };
    let config_is_jdk = || {
        if imports.declares_type("Config") || project_type("Config") {
            return false;
        }
        match imports.single_import("Config") {
            Some(full) => full == CONFIG,
            None => wildcard_ok(FILTER),
        }
    };
    match call.child_by_field_name("object").map(|o| text(o, src)) {
        // In an expression a variable beats a type beats a package (JLS 6.4.2), so a project type
        // named `java` or `io` (or a variable `java`) obscures the qualified name; an import is
        // resolved by canonical name and is not affected. Only an index of the whole scan root can
        // show that no such type exists, so the qualified form needs a complete index.
        Some(CONFIG) => {
            index
                .as_ref()
                .is_some_and(|ix| ix.is_complete() && !ix.qualified_name_hidden(&imports, CONFIG))
                && !imports.declares_type("java")
                && !declares_variable(root, src, "java")
                && !project_type(CONFIG)
        }
        Some("ObjectInputFilter.Config") => filter_is_jdk(),
        Some("Config") => config_is_jdk(),
        Some(_) => false,
        None => {
            let owners = imports.static_import_classes("createFilter");
            let via_single = owners.len() == 1 && owners[0] == CONFIG;
            let on_demand = imports.static_on_demand_classes();
            let via_star = owners.is_empty() && on_demand.len() == 1 && on_demand[0] == CONFIG;
            // A method inherited from a supertype (possibly in another file) shadows a
            // static import, so no enclosing type body may inherit.
            (via_single || via_star)
                && !declares_method(root, src, "createFilter")
                && !inside_inheriting_body(call)
        }
    }
}

/// True when `node` sits lexically inside a type body that may inherit members.
fn inside_inheriting_body(node: Node) -> bool {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if matches!(
            n.kind(),
            "class_body" | "enum_body" | "interface_body" | "annotation_type_body"
        ) && crate::rules::java_scope::body_may_inherit(n)
        {
            return true;
        }
        cur = n.parent();
    }
    false
}

/// True when the file declares a variable, field, parameter or pattern binding named `name`
/// anywhere: it would hide a package of that name at the head of a qualified name.
pub(crate) fn declares_variable(root: Node, src: &str, name: &str) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && text(n, src) == name {
            if let Some(p) = n.parent() {
                let named = p.child_by_field_name("name") == Some(n);
                let binding = matches!(
                    p.kind(),
                    "inferred_parameters"
                        | "lambda_expression"
                        | "type_pattern"
                        | "record_pattern_component"
                        | "spread_parameter"
                );
                if named || binding {
                    return true;
                }
            }
        }
        let mut c = n.walk();
        stack.extend(n.children(&mut c));
    }
    false
}

/// True when any method of the file is named `name`.
fn declares_method(root: Node, src: &str, name: &str) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "method_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|x| text(x, src) == name)
        {
            return true;
        }
        let mut c = n.walk();
        stack.extend(n.children(&mut c));
    }
    false
}

/// A `setObjectInputFilter` argument that provably restricts classes: a
/// `createFilter` pattern literal that ends in the reject-all fallback `!*`.
/// `"*"` or a bare allow list leaves every other class allowed, and a lambda,
/// variable or call cannot be read, so none of those is trusted.
fn filter_arg_restricts(arg: Node, src: &str) -> bool {
    arg.kind() == "method_invocation"
        && arg
            .child_by_field_name("name")
            .is_some_and(|n| text(n, src) == "createFilter")
        && is_object_input_filter_config_receiver(arg, src)
        && args_of(arg)
            .first()
            .filter(|a| a.kind() == "string_literal")
            .is_some_and(|lit| {
                let raw = text(*lit, src);
                // An escape (`\u002a`, `\052`, `\*`) can spell a different
                // pattern than the one that reads; a text block is not plain.
                !raw.contains('\\')
                    && !raw.starts_with("\"\"\"")
                    && pattern_is_allowlist(raw.trim_matches('"'))
            })
}

/// Filter patterns are matched first-match-wins. The pattern is an allowlist
/// only if it ends in the reject-all `!*` and every entry before that is a
/// limit (`maxdepth=5`), a rejection (`!pkg.Type`) or a specific class or
/// package (`com.example.*`): a bare `*`, `**` or a module wildcard such as
/// `*/*` before the trailing `!*` allows everything, so `!*` never applies.
fn pattern_is_allowlist(pattern: &str) -> bool {
    let mut entries: Vec<&str> = pattern.split(';').map(str::trim).collect();
    if entries.pop() != Some("!*") {
        return false;
    }
    entries
        .iter()
        .all(|e| e.is_empty() || e.starts_with('!') || e.contains('=') || !e.starts_with('*'))
}

/// A filter variable (`private static final ObjectInputFilter F =
/// ObjectInputFilter.Config.createFilter("...;!*")`) is resolved at the call:
/// only a local declared earlier in an enclosing block (never reassigned) or a
/// `final` field of an enclosing class counts. A parameter, lambda or pattern
/// binding, or an inherited field, may hold any filter, so it stays unread.
fn filter_variable_restricts(arg: Node, src: &str) -> bool {
    arg.kind() == "identifier"
        && crate::rules::java_scope::trusted_initializer_at(arg, text(arg, src), src)
            .is_some_and(|i| filter_arg_restricts(i, src))
}

fn filter_call_before(scope: Node, src: &str, name: &str, read: Node, validating: bool) -> bool {
    let mut ok = false;
    walk(scope, &mut |n| {
        if n.kind() != "method_invocation"
            || n.start_byte() >= read.start_byte()
            || n.child_by_field_name("object")
                .is_none_or(|o| text(o, src) != name)
        {
            return;
        }
        let m = n
            .child_by_field_name("name")
            .map(|x| text(x, src))
            .unwrap_or("");
        let args = args_of(n);
        if !is_conditional(n, scope)
            && ((m == "setObjectInputFilter"
                && args.first().is_some_and(|a| {
                    filter_arg_restricts(*a, src) || filter_variable_restricts(*a, src)
                }))
                || (validating && m == "accept"))
        {
            ok = true;
        }
    });
    ok
}

/// True when the receiver of a `readObject()` call is an `ObjectInputStream`
/// whose classes are allowlisted: created by a checking subclass, given a
/// non-null `setObjectInputFilter(..)` before the read, or a
/// `ValidatingObjectInputStream` with an `accept(..)` before the read.
pub(crate) fn ois_receiver_is_filtered(call: Node, src: &str, root: Node) -> bool {
    let Some(obj) = call.child_by_field_name("object") else {
        return false;
    };
    if creation_is_filtered(obj, src, root) {
        return true;
    }
    if obj.kind() != "identifier" {
        return false;
    }
    let name = text(obj, src);
    let scope = enclosing_scope(call);
    if single_initializer(scope, src, name).is_some_and(|i| creation_is_filtered(i, src, root)) {
        return true;
    }
    // `accept(..)` is an allowlist only on a commons-io validating stream.
    let validating = crate::rules::java_scope::declared_type_at_strict(call, name, src)
        .is_some_and(|t| t == "ValidatingObjectInputStream")
        || single_initializer(scope, src, name).is_some_and(|i| {
            i.kind() == "object_creation_expression"
                && i.child_by_field_name("type")
                    .is_some_and(|t| simple_name(text(t, src)) == "ValidatingObjectInputStream")
        });
    // The filter must be on the stream that is read: the variable is never
    // reassigned (a replaced stream has no filter).
    // A parameter already holds the caller's stream, so any assignment to it
    // replaces that stream; a local may be assigned once (its creation).
    let mut is_parameter = false;
    walk(scope, &mut |n| {
        if matches!(n.kind(), "formal_parameter" | "spread_parameter")
            && n.child_by_field_name("name")
                .is_some_and(|id| text(id, src) == name)
        {
            is_parameter = true;
        }
    });
    let allowed_writes = if is_parameter { 0 } else { 1 };
    variable_writes(scope, src, name) <= allowed_writes
        && filter_call_before(scope, src, name, call, validating)
}

/// Declarations with an initialiser plus assignments to `name` under `scope`.
fn variable_writes(scope: Node, src: &str, name: &str) -> usize {
    let mut writes = 0;
    walk(scope, &mut |n| match n.kind() {
        "variable_declarator"
            if n.child_by_field_name("name")
                .is_some_and(|id| text(id, src) == name)
                && n.child_by_field_name("value").is_some() =>
        {
            writes += 1;
        }
        "assignment_expression"
            if n.child_by_field_name("left")
                .is_some_and(|l| text(l, src) == name) =>
        {
            writes += 1;
        }
        _ => {}
    });
    writes
}

/// True when a `Yaml` receiver is built with a `SafeConstructor`: either the
/// creation expression itself or the single local initialiser it came from.
pub(crate) fn yaml_receiver_is_safe(call: Node, src: &str) -> bool {
    fn safe_creation(e: Node, src: &str) -> bool {
        e.kind() == "object_creation_expression"
            && e.child_by_field_name("type")
                .is_some_and(|t| simple_name(text(t, src)) == "Yaml")
            && args_of(e).first().is_some_and(|a| {
                a.kind() == "object_creation_expression"
                    && a.child_by_field_name("type")
                        .is_some_and(|t| simple_name(text(t, src)) == "SafeConstructor")
            })
    }
    let Some(obj) = call.child_by_field_name("object") else {
        return false;
    };
    if safe_creation(obj, src) {
        return true;
    }
    obj.kind() == "identifier"
        && single_initializer(enclosing_scope(call), src, text(obj, src))
            .is_some_and(|i| safe_creation(i, src))
}
