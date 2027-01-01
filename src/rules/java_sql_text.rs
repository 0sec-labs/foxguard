//! Whether the SQL text handed to a JDBC, JPA or Spring JDBC call is built from
//! text the caller of the enclosing method supplied.
//!
//! Inline `"..." + x` in the call itself is reported for any non-constant `x`,
//! as the rule always did. Text assembled elsewhere is followed further:
//! `+` concatenation, `String.format` / `formatted`,
//! `concat`, a `StringBuilder` / `StringBuffer` that has such a value
//! appended, and a local variable of the enclosing method that is assigned one
//! of those before the call. The value must come from a parameter (directly,
//! through locals, or by a call on it): this is the repository and DAO shape
//! that request taint does not reach across packages. Constants (`ALL_CAPS`
//! names, literals), values whose declared type cannot carry SQL syntax
//! (numbers, booleans, dates, UUIDs) and servlet-request reads in the same
//! method (the taint rule's case) do not count, so `"... WHERE id = " + id`
//! with an `int id` and `"SELECT " + COLUMNS + " FROM t WHERE a = ?"` stay
//! quiet.

use tree_sitter::Node;

use crate::rules::java::is_literal;
use crate::rules::java_primitives::{args_of, enclosing_scope, simple_name, text, walk};
use crate::rules::java_scope::declared_type_at;

const MAX_DEPTH: u8 = 4;

/// True when `expr`, the SQL argument of a query call, is built at runtime from
/// a value that may carry SQL syntax.
pub(crate) fn is_dynamic_sql(expr: Node, src: &str) -> bool {
    inline_concatenation(expr, src) || built(expr, src, 0)
}

/// `"... '" + x + "'"` written in the call itself with any non-constant
/// operand. This is the historical shape of the rule and does not ask where
/// the value comes from.
fn inline_concatenation(expr: Node, src: &str) -> bool {
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|inner| inline_concatenation(inner, src)),
        "binary_expression" if is_plus(expr, src) => {
            let operands = plus_operands(expr, src);
            operands.iter().any(|o| o.kind() == "string_literal")
                && operands.iter().any(|o| nonconstant(*o, src, 1))
        }
        _ => false,
    }
}

fn built(expr: Node, src: &str, depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|inner| built(inner, src, depth)),
        "ternary_expression" => ["consequence", "alternative"].iter().any(|field| {
            expr.child_by_field_name(field)
                .is_some_and(|branch| built(branch, src, depth))
        }),
        "binary_expression" if is_plus(expr, src) => {
            let operands = plus_operands(expr, src);
            operands.iter().any(|o| built(*o, src, depth + 1))
                || (operands.iter().any(|o| o.kind() == "string_literal")
                    && operands.iter().any(|o| caller_supplied(*o, src, depth + 1)))
        }
        "method_invocation" => built_by_call(expr, src, depth),
        "identifier" => local_is_built(expr, src, depth),
        _ => false,
    }
}

fn built_by_call(call: Node, src: &str, depth: u8) -> bool {
    let Some(name) = call.child_by_field_name("name").map(|n| text(n, src)) else {
        return false;
    };
    let receiver = call.child_by_field_name("object");
    let args = args_of(call);
    match name {
        // String.format(fmt, args...) / String.format(locale, fmt, args...)
        "format" if receiver.is_some_and(|r| simple_name(text(r, src)) == "String") => args
            .iter()
            .skip(1)
            .any(|a| caller_supplied(*a, src, depth + 1)),
        "formatted" => args.iter().any(|a| caller_supplied(*a, src, depth + 1)),
        "concat" => {
            receiver.is_some_and(|r| r.kind() == "string_literal" || built(r, src, depth + 1))
                && (args.iter().any(|a| caller_supplied(*a, src, depth + 1))
                    || receiver.is_some_and(|r| built(r, src, depth + 1)))
        }
        "toString" => receiver.is_some_and(|r| builder_is_dynamic(r, src, depth + 1)),
        _ => false,
    }
}

/// A `StringBuilder` / `StringBuffer` expression (a chain of `append` calls on
/// `new StringBuilder(..)`, or a local holding one) with a non-constant part.
fn builder_is_dynamic(expr: Node, src: &str, depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|inner| builder_is_dynamic(inner, src, depth)),
        "method_invocation" => {
            let name = expr
                .child_by_field_name("name")
                .map(|n| text(n, src))
                .unwrap_or_default();
            if !matches!(name, "append" | "insert") {
                return false;
            }
            args_of(expr)
                .iter()
                .any(|a| caller_supplied(*a, src, depth + 1))
                || expr
                    .child_by_field_name("object")
                    .is_some_and(|o| builder_is_dynamic(o, src, depth))
        }
        "object_creation_expression" => {
            is_builder_type(expr, src)
                && args_of(expr)
                    .iter()
                    .any(|a| caller_supplied(*a, src, depth + 1))
        }
        "identifier" => local_is_built(expr, src, depth),
        _ => false,
    }
}

fn is_builder_type(creation: Node, src: &str) -> bool {
    creation
        .child_by_field_name("type")
        .is_some_and(|t| matches!(simple_name(text(t, src)), "StringBuilder" | "StringBuffer"))
}

/// Every definition of the local `ident` in its enclosing method before the
/// use: the initializer, `=` / `+=` assignments and `append` / `insert` calls
/// on it (also inside an `append` chain). True when one of them builds the text from a non-constant value.
/// Parameters and fields are not locals and give false: a query that only
/// receives SQL text from its caller is not concatenation at this call.
fn local_is_built(ident: Node, src: &str, depth: u8) -> bool {
    let Some(defs) = local_definitions(ident, src) else {
        return false;
    };
    defs.iter().any(|def| match def {
        Definition::Init(value) => {
            builder_is_dynamic(*value, src, depth + 1) || built(*value, src, depth + 1)
        }
        Definition::Assign(value) => built(*value, src, depth + 1),
        Definition::AddAssign(value) => {
            caller_supplied(*value, src, depth + 1) || built(*value, src, depth + 1)
        }
        Definition::Append(call) => args_of(*call)
            .iter()
            .any(|a| caller_supplied(*a, src, depth + 1)),
    })
}

enum Definition<'t> {
    Init(Node<'t>),
    Assign(Node<'t>),
    AddAssign(Node<'t>),
    Append(Node<'t>),
}

/// Definitions of the local named like `ident` that precede it in the enclosing
/// method, or `None` when no local of that name is declared there.
fn local_definitions<'t>(ident: Node<'t>, src: &str) -> Option<Vec<Definition<'t>>> {
    let name = text(ident, src);
    let scope = enclosing_scope(ident);
    let use_start = ident.start_byte();
    let mut declared = false;
    let mut defs = Vec::new();
    walk(scope, &mut |n| {
        if n.start_byte() >= use_start {
            return;
        }
        match n.kind() {
            "variable_declarator"
                if n.parent()
                    .is_some_and(|p| p.kind() == "local_variable_declaration")
                    && n.child_by_field_name("name")
                        .is_some_and(|id| text(id, src) == name) =>
            {
                declared = true;
                if let Some(value) = n.child_by_field_name("value") {
                    defs.push(Definition::Init(value));
                }
            }
            "assignment_expression"
                if n.child_by_field_name("left")
                    .is_some_and(|l| l.kind() == "identifier" && text(l, src) == name) =>
            {
                let Some(right) = n.child_by_field_name("right") else {
                    return;
                };
                let op = n
                    .child_by_field_name("operator")
                    .map(|o| text(o, src))
                    .unwrap_or("=");
                defs.push(if op == "+=" {
                    Definition::AddAssign(right)
                } else {
                    Definition::Assign(right)
                });
            }
            "method_invocation"
                if chain_root(n)
                    .is_some_and(|o| o.kind() == "identifier" && text(o, src) == name)
                    && n.child_by_field_name("name")
                        .is_some_and(|m| matches!(text(m, src), "append" | "insert")) =>
            {
                defs.push(Definition::Append(n));
            }
            _ => {}
        }
    });
    declared.then_some(defs)
}

/// The receiver at the start of a call chain: `sb` for `sb.append(a).append(b)`.
fn chain_root(call: Node) -> Option<Node> {
    let mut object = call.child_by_field_name("object")?;
    while object.kind() == "method_invocation" {
        object = object.child_by_field_name("object")?;
    }
    Some(object)
}

/// True when `expr` carries text the caller of the enclosing method supplied:
/// a `String` (or other non-numeric) parameter, a local derived from one, or a
/// call or field read on one. Literals, constants, values of types that cannot
/// carry SQL syntax, fields of `this`, and values read from a servlet request
/// in this method are not: request input that reaches a query in the same
/// method is the taint rule's case (`java/taint-sql-injection`), which follows
/// the flow and sees sanitizers and constant replacements this rule cannot.
fn caller_supplied(expr: Node, src: &str, depth: u8) -> bool {
    if depth > MAX_DEPTH || is_literal(expr) {
        return false;
    }
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|inner| caller_supplied(inner, src, depth)),
        "ternary_expression" => ["consequence", "alternative"].iter().any(|field| {
            expr.child_by_field_name(field)
                .is_some_and(|branch| caller_supplied(branch, src, depth))
        }),
        // `+` may concatenate strings; every other binary operator yields a
        // number or a boolean.
        "binary_expression" => {
            is_plus(expr, src)
                && plus_operands(expr, src)
                    .iter()
                    .any(|o| caller_supplied(*o, src, depth + 1))
        }
        "cast_expression" => {
            !expr
                .child_by_field_name("type")
                .is_some_and(|t| is_injection_safe_type(text(t, src)))
                && expr
                    .child_by_field_name("value")
                    .is_some_and(|v| caller_supplied(v, src, depth))
        }
        "identifier" => {
            let name = text(expr, src);
            if is_constant_name(name)
                || declared_type_at(expr, name, src).is_some_and(|t| is_injection_safe_type(&t))
            {
                return false;
            }
            if let Some(defs) = local_definitions(expr, src) {
                return defs.iter().any(|def| match def {
                    Definition::Init(v) | Definition::Assign(v) | Definition::AddAssign(v) => {
                        caller_supplied(*v, src, depth + 1)
                    }
                    Definition::Append(call) => args_of(*call)
                        .iter()
                        .any(|a| caller_supplied(*a, src, depth + 1)),
                });
            }
            parameter_type(expr, name, src).is_some_and(|ty| !is_request_type(&ty))
        }
        "field_access" => expr
            .child_by_field_name("object")
            .is_some_and(|o| o.kind() != "this" && caller_supplied(o, src, depth + 1)),
        "array_access" => expr
            .child_by_field_name("array")
            .is_some_and(|a| caller_supplied(a, src, depth + 1)),
        "method_invocation" => {
            let name = expr
                .child_by_field_name("name")
                .map(|n| text(n, src))
                .unwrap_or_default();
            if matches!(
                name,
                "length"
                    | "size"
                    | "ordinal"
                    | "hashCode"
                    | "intValue"
                    | "longValue"
                    | "parseInt"
                    | "parseLong"
                    | "count"
            ) {
                return false;
            }
            match expr.child_by_field_name("object") {
                // `name.trim()`, `form.getName()`: text derived from the receiver.
                Some(r) if !is_class_name(r, src) => caller_supplied(r, src, depth + 1),
                // `String.valueOf(x)`, `String.join(",", xs)`, `helper(x)`.
                _ => args_of(expr)
                    .iter()
                    .any(|a| caller_supplied(*a, src, depth + 1)),
            }
        }
        _ => false,
    }
}

/// The declared type of `name` when it is a formal parameter of the method,
/// constructor or lambda enclosing `at`.
fn parameter_type(at: Node, name: &str, src: &str) -> Option<String> {
    let scope = enclosing_scope(at);
    let params = scope.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    let found = params.named_children(&mut cursor).find(|p| {
        matches!(p.kind(), "formal_parameter" | "spread_parameter")
            && p.child_by_field_name("name")
                .is_some_and(|n| text(n, src) == name)
    })?;
    Some(
        found
            .child_by_field_name("type")
            .map(|t| text(t, src).to_string())
            .unwrap_or_default(),
    )
}

/// Servlet and Spring web objects: their values are request input, which the
/// taint rule follows.
fn is_request_type(ty: &str) -> bool {
    matches!(
        simple_name(ty),
        "HttpServletRequest"
            | "ServletRequest"
            | "HttpServletResponse"
            | "ServletResponse"
            | "HttpSession"
            | "Cookie"
            | "WebRequest"
            | "NativeWebRequest"
    )
}

fn is_class_name(node: Node, src: &str) -> bool {
    matches!(
        node.kind(),
        "identifier" | "scoped_identifier" | "field_access"
    ) && simple_name(text(node, src))
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase())
}

/// True when `expr` may evaluate to text an attacker controls: anything but a
/// literal, a constant, or a value of a type that cannot carry SQL syntax.
fn nonconstant(expr: Node, src: &str, depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    if is_literal(expr) {
        return false;
    }
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|inner| nonconstant(inner, src, depth)),
        "ternary_expression" => ["consequence", "alternative"].iter().any(|field| {
            expr.child_by_field_name(field)
                .is_some_and(|branch| nonconstant(branch, src, depth))
        }),
        // `+` may concatenate strings; every other binary operator yields a
        // number or a boolean.
        "binary_expression" => {
            is_plus(expr, src)
                && plus_operands(expr, src)
                    .iter()
                    .any(|o| nonconstant(*o, src, depth + 1))
        }
        "unary_expression" | "class_literal" | "this" | "instanceof_expression" => false,
        "cast_expression" => {
            !expr
                .child_by_field_name("type")
                .is_some_and(|t| is_injection_safe_type(text(t, src)))
                && expr
                    .child_by_field_name("value")
                    .is_none_or(|v| nonconstant(v, src, depth))
        }
        "identifier" => {
            let name = text(expr, src);
            if is_constant_name(name) {
                return false;
            }
            if declared_type_at(expr, name, src).is_some_and(|t| is_injection_safe_type(&t)) {
                return false;
            }
            // A local that is only ever given constant values.
            match local_definitions(expr, src) {
                Some(defs) if !defs.is_empty() => defs.iter().any(|def| match def {
                    Definition::Init(v) | Definition::Assign(v) | Definition::AddAssign(v) => {
                        nonconstant(*v, src, depth + 1)
                    }
                    Definition::Append(_) => true,
                }),
                _ => true,
            }
        }
        "field_access" => {
            let Some(field) = expr.child_by_field_name("field") else {
                return true;
            };
            let name = text(field, src);
            if is_constant_name(name) {
                return false;
            }
            let on_this = expr
                .child_by_field_name("object")
                .is_some_and(|o| o.kind() == "this");
            !(on_this
                && declared_type_at(expr, name, src).is_some_and(|t| is_injection_safe_type(&t)))
        }
        "method_invocation" => {
            let name = expr
                .child_by_field_name("name")
                .map(|n| text(n, src))
                .unwrap_or_default();
            match name {
                "length" | "size" | "ordinal" | "hashCode" | "intValue" | "longValue"
                | "parseInt" | "parseLong" | "count" => false,
                "valueOf"
                    if expr
                        .child_by_field_name("object")
                        .is_some_and(|r| simple_name(text(r, src)) == "String") =>
                {
                    args_of(expr)
                        .first()
                        .is_none_or(|a| nonconstant(*a, src, depth + 1))
                }
                _ => true,
            }
        }
        _ => true,
    }
}

fn is_plus(expr: Node, src: &str) -> bool {
    expr.child_by_field_name("operator")
        .is_some_and(|op| text(op, src) == "+")
}

/// The operands of a left-nested `a + b + c` chain.
fn plus_operands<'t>(expr: Node<'t>, src: &str) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![expr];
    while let Some(n) = stack.pop() {
        if n.kind() == "binary_expression" && is_plus(n, src) {
            if let Some(r) = n.child_by_field_name("right") {
                stack.push(r);
            }
            if let Some(l) = n.child_by_field_name("left") {
                stack.push(l);
            }
        } else {
            out.push(n);
        }
    }
    out
}

/// `MAX_ROWS`, `BOOKING_COLUMNS`: a constant by Java naming convention.
fn is_constant_name(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Declared types whose string form cannot carry SQL syntax.
fn is_injection_safe_type(ty: &str) -> bool {
    matches!(
        simple_name(ty),
        "int"
            | "long"
            | "short"
            | "byte"
            | "double"
            | "float"
            | "boolean"
            | "char"
            | "Integer"
            | "Long"
            | "Short"
            | "Byte"
            | "Double"
            | "Float"
            | "Boolean"
            | "BigDecimal"
            | "BigInteger"
            | "UUID"
            | "LocalDate"
            | "LocalDateTime"
            | "Instant"
            | "OffsetDateTime"
            | "ZonedDateTime"
    )
}
