//! HTML-sink helpers of the Java XSS taint rule: which writers are the response, and which JDK
//! accessors return primitives. See `docs/precision.md`.

use super::guards::{local_initializer, walk_all};
use super::*;

pub(super) const NUMERIC_ACCESSOR: &str = "primitive-returning JDK accessor";

/// JDK methods that return a number or a boolean, so the call is not the text that went in.
const NUMERIC_ACCESSORS: &[&str] = &[
    "length",
    "hashCode",
    "indexOf",
    "lastIndexOf",
    "equals",
    "equalsIgnoreCase",
    "startsWith",
    "endsWith",
    "contains",
    "isEmpty",
    "isBlank",
    "matches",
    "compareTo",
    "compareToIgnoreCase",
];

/// A call to one of [`NUMERIC_ACCESSORS`] that is not shadowed by a method of the same name
/// declared in the scanned file (which may return text).
pub(super) fn is_numeric_accessor(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "method_invocation" || node.child_by_field_name("object").is_none() {
        return false;
    }
    let Some(method) = call_method_name(node, source) else {
        return false;
    };
    if !NUMERIC_ACCESSORS.contains(&method) {
        return false;
    }
    let mut root = node;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut declared = false;
    walk_all(root, &mut |n| {
        if n.kind() == "method_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|x| node_text(x, source) == method)
        {
            declared = true;
        }
    });
    !declared
}

/// `new PrintWriter(response.getOutputStream())`, `new OutputStreamWriter(out)` and the like
/// write to the response when any argument is (or was assigned from) the response writer or
/// stream. Types that only write to files or memory are not the response; an argument of
/// unknown origin (parameter, field, call) keeps the sink.
pub(super) fn creation_wraps_response(creation: Node<'_>, source: &str, depth: usize) -> bool {
    let ty = creation
        .child_by_field_name("type")
        .map(|t| type_final_segment(node_text(t, source)))
        .unwrap_or("");
    if matches!(
        ty,
        "FileWriter"
            | "FileOutputStream"
            | "StringWriter"
            | "ByteArrayOutputStream"
            | "CharArrayWriter"
    ) {
        return false;
    }
    let Some(args) = call_arguments(creation) else {
        return true;
    };
    let mut c = args.walk();
    let nodes: Vec<Node<'_>> = args.named_children(&mut c).collect();
    nodes
        .into_iter()
        .any(|a| expr_may_be_response(a, source, depth + 1))
}

fn expr_may_be_response(expr: Node<'_>, source: &str, depth: usize) -> bool {
    if depth > 6 {
        return true;
    }
    let t = node_text(expr, source).to_ascii_lowercase();
    if t.contains("getwriter") || t.contains("getoutputstream") {
        return true;
    }
    match expr.kind() {
        "string_literal" | "decimal_integer_literal" | "true" | "false" | "null_literal" => false,
        "object_creation_expression" => creation_wraps_response(expr, source, depth),
        "identifier" => match local_initializer(expr, node_text(expr, source), source) {
            Some(init) => expr_may_be_response(init, source, depth + 1),
            None => true,
        },
        _ => true,
    }
}
