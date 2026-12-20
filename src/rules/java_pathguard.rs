//! Recognises a containment check that makes a file path sink safe, so
//! `java/no-path-traversal` stays quiet on the fixed version of archive
//! extraction code and speaks on every version that only looks guarded.
//!
//! This is a sanitizer, so it is deliberately strict. A sink is treated as
//! guarded only when all of this holds, in one method:
//!
//! * the path variable `v` is assigned exactly once (its creation) and never
//!   reassigned;
//! * a containment test `X.startsWith(Y)` exists where `X` is `v` made
//!   canonical (`v.getCanonicalPath()`, `v.toPath().toRealPath()`, ... or a
//!   local assigned once from such an expression; lexical `normalize()` alone
//!   does not count) and `Y` is itself a canonical path; when the
//!   test is on strings, `Y` must also end in a separator (`+ File.separator`),
//!   or `/srv/data-evil` would pass for `/srv/data`; `Path.startsWith` compares
//!   components and needs no separator;
//! * the test fails closed: it is the condition of an `if` whose failing
//!   branch ends in `throw`, `return`, `continue` or `break` (that leaves the
//!   construct holding the sink) and that `if` is a direct statement of a
//!   block that also contains the sink after it, or the sink sits inside the
//!   branch taken only when the test holds;
//! * between the creation of `v` and the check, `v` is only asked for its
//!   name or path, never written to, created or passed on.
//!
//! A check on another variable, a check whose failing branch falls through,
//! a result that is stored but never branched on, a test on a merely absolute
//! (not canonical) path and `contains("..")` string tests all leave the sink
//! reported.

use tree_sitter::Node;

use crate::rules::java_primitives::{args_of, enclosing_scope, text, walk};

/// Methods that resolve `..` and symlinks against the file system. `normalize`
/// is deliberately absent: it is lexical, so a symlink inside the destination
/// still escapes a `normalize()` check.
const CANONICAL: &[&str] = &["getCanonicalPath", "getCanonicalFile", "toRealPath"];
/// Conversions that keep the path a path.
const PASSTHROUGH: &[&str] = &[
    "toPath",
    "toFile",
    "toAbsolutePath",
    "getAbsoluteFile",
    "toString",
];
/// Calls on the path variable that read it without touching the file system
/// state in a harmful way.
const PURE_READS: &[&str] = &[
    "getCanonicalPath",
    "getCanonicalFile",
    "toPath",
    "getAbsolutePath",
    "getAbsoluteFile",
    "getPath",
    "getName",
    "toString",
    "toAbsolutePath",
    "normalize",
    "toRealPath",
];

fn unwrap_parens(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

/// Root identifier and method names (outermost first) of a call chain made of
/// method calls only.
fn call_chain<'a, 't>(expr: Node<'t>, src: &'a str) -> Option<(Node<'t>, Vec<&'a str>)> {
    let mut names = Vec::new();
    let mut n = unwrap_parens(expr);
    loop {
        match n.kind() {
            "method_invocation" => {
                names.push(text(n.child_by_field_name("name")?, src));
                n = unwrap_parens(n.child_by_field_name("object")?);
            }
            "identifier" => return Some((n, names)),
            _ => return None,
        }
    }
}

fn chain_is_canonical(names: &[&str]) -> bool {
    names.iter().any(|m| CANONICAL.contains(m))
        && names
            .iter()
            .all(|m| CANONICAL.contains(m) || PASSTHROUGH.contains(m))
}

/// The chain yields a `String` (`getCanonicalPath`, `toString`), whose
/// `startsWith` is a character-prefix test, rather than a `Path`.
fn is_string_form(names: &[&str]) -> bool {
    names
        .iter()
        .any(|m| matches!(*m, "getCanonicalPath" | "toString"))
}

struct Ctx<'a, 't> {
    src: &'a str,
    scope: Node<'t>,
    /// The path variable under test.
    var: &'a str,
}

impl<'a, 't> Ctx<'a, 't> {
    /// The single initialiser of local `name` under the method scope.
    fn single_init(&self, name: &str) -> Option<Node<'t>> {
        let mut inits: Vec<Option<Node>> = Vec::new();
        let mut assigned = false;
        let src = self.src;
        walk(self.scope, &mut |n| match n.kind() {
            "variable_declarator" => {
                if n.child_by_field_name("name")
                    .is_some_and(|id| text(id, src) == name)
                {
                    inits.push(n.child_by_field_name("value"));
                }
            }
            "formal_parameter" => {
                if n.child_by_field_name("name")
                    .is_some_and(|id| text(id, src) == name)
                {
                    inits.push(None);
                }
            }
            "assignment_expression"
                if n.child_by_field_name("left")
                    .is_some_and(|l| text(l, src) == name) =>
            {
                assigned = true;
            }
            _ => {}
        });
        match (inits.as_slice(), assigned) {
            ([Some(i)], false) => Some(*i),
            _ => None,
        }
    }

    /// `X` is the path variable made canonical or normalised.
    fn is_canonical_of_var(&self, x: Node, depth: u8) -> bool {
        let x = unwrap_parens(x);
        if let Some((root, names)) = call_chain(x, self.src) {
            if text(root, self.src) == self.var && chain_is_canonical(&names) {
                return true;
            }
            // A local assigned once from such an expression.
            if names.is_empty() && depth < 2 {
                if let Some(init) = self.single_init(text(root, self.src)) {
                    return self.is_canonical_of_var(init, depth + 1);
                }
            }
        }
        false
    }

    /// `Y` is a canonical or normalised path. `Some(true)` when it ends at a
    /// path-component boundary: a `Path`, or a string with a separator added.
    /// `Some(false)` for a bare canonical string, which `startsWith` would
    /// also match against a sibling (`/srv/data` and `/srv/data-evil`).
    fn canonical_base(&self, y: Node, depth: u8) -> Option<bool> {
        let y = unwrap_parens(y);
        if y.kind() == "binary_expression"
            && y.child_by_field_name("operator")
                .is_some_and(|o| text(o, self.src) == "+")
        {
            let left = self.canonical_base(y.child_by_field_name("left")?, depth)?;
            let right = y.child_by_field_name("right").map(|r| text(r, self.src));
            let separator = matches!(
                right,
                Some(
                    "File.separator"
                        | "File.separatorChar"
                        | "java.io.File.separator"
                        | "java.io.File.separatorChar"
                        | "\"/\""
                        | "'/'"
                )
            );
            return Some(left || separator);
        }
        let (root, names) = call_chain(y, self.src)?;
        if chain_is_canonical(&names) {
            // Comparing a path with itself proves nothing.
            return (text(root, self.src) != self.var).then_some(!is_string_form(&names));
        }
        if names.is_empty() && depth < 2 {
            let name = text(root, self.src);
            if name != self.var {
                return self.canonical_base(self.single_init(name)?, depth + 1);
            }
        }
        None
    }

    /// The canonical form of the variable is a `String` (not a `Path`).
    fn x_is_string(&self, x: Node, depth: u8) -> bool {
        let x = unwrap_parens(x);
        match call_chain(x, self.src) {
            Some((_, names)) if !names.is_empty() => is_string_form(&names),
            Some((root, _)) if depth < 2 => self
                .single_init(text(root, self.src))
                .is_some_and(|i| self.x_is_string(i, depth + 1)),
            _ => true,
        }
    }

    /// Does `cond` guarantee, when it evaluates to `want`, that the path
    /// variable lies under a canonical base?
    fn cond_implies_contained(&self, cond: Node, want: bool) -> bool {
        let c = unwrap_parens(cond);
        match c.kind() {
            "unary_expression" => {
                let op = c.child_by_field_name("operator").map(|o| text(o, self.src));
                match (op, c.child_by_field_name("operand")) {
                    (Some("!"), Some(inner)) => self.cond_implies_contained(inner, !want),
                    _ => false,
                }
            }
            "binary_expression" => {
                let op = c.child_by_field_name("operator").map(|o| text(o, self.src));
                let (l, r) = (
                    c.child_by_field_name("left"),
                    c.child_by_field_name("right"),
                );
                let (Some(l), Some(r)) = (l, r) else {
                    return false;
                };
                match (op, want) {
                    // true: both hold; false: not both, so nothing is implied.
                    (Some("&&"), true) | (Some("||"), false) => {
                        self.cond_implies_contained(l, want) || self.cond_implies_contained(r, want)
                    }
                    _ => false,
                }
            }
            "method_invocation" => {
                if !want {
                    return false;
                }
                let is_starts_with = c
                    .child_by_field_name("name")
                    .is_some_and(|n| text(n, self.src) == "startsWith");
                let args = args_of(c);
                match (c.child_by_field_name("object"), args.as_slice()) {
                    (Some(x), [y]) if is_starts_with => {
                        self.is_canonical_of_var(x, 0)
                            && self
                                .canonical_base(*y, 0)
                                .is_some_and(|boundary| boundary || !self.x_is_string(x, 0))
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

fn is_comment(n: Node) -> bool {
    matches!(n.kind(), "line_comment" | "block_comment")
}

/// The branch always leaves the construct it is in.
fn branch_exits(branch: Node) -> Option<Node> {
    match branch.kind() {
        "throw_statement" | "return_statement" | "continue_statement" | "break_statement" => {
            Some(branch)
        }
        "block" => {
            let mut cursor = branch.walk();
            let last = branch
                .named_children(&mut cursor)
                .filter(|c| !is_comment(*c))
                .last();
            last.and_then(branch_exits)
        }
        _ => None,
    }
}

fn contains(outer: Node, inner: Node) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// The exit statement really prevents control from reaching `sink`.
fn exit_skips_sink(exit: Node, guard: Node, sink: Node) -> bool {
    match exit.kind() {
        "return_statement" => true,
        "throw_statement" => {
            // A `catch` around the guard that does not also surround the sink
            // could swallow the exception and fall through to the sink.
            let mut cur = guard.parent();
            while let Some(p) = cur {
                if matches!(p.kind(), "method_declaration" | "constructor_declaration") {
                    return true;
                }
                if p.kind() == "try_statement" {
                    let body = p.child_by_field_name("body");
                    let in_body = body.is_some_and(|b| contains(b, guard));
                    let has_catch = {
                        let mut c = p.walk();
                        let found = p.children(&mut c).any(|ch| ch.kind() == "catch_clause");
                        found
                    };
                    if in_body && has_catch && !body.is_some_and(|b| contains(b, sink)) {
                        return false;
                    }
                }
                cur = p.parent();
            }
            true
        }
        "continue_statement" | "break_statement" => {
            // The target construct must hold both the guard and the sink.
            let is_break = exit.kind() == "break_statement";
            let mut cur = exit.parent();
            while let Some(p) = cur {
                let is_loop = matches!(
                    p.kind(),
                    "for_statement" | "enhanced_for_statement" | "while_statement" | "do_statement"
                );
                let is_switch = matches!(p.kind(), "switch_expression" | "switch_statement");
                if is_loop || (is_break && is_switch) {
                    return contains(p, sink) && contains(p, guard);
                }
                if matches!(
                    p.kind(),
                    "method_declaration" | "constructor_declaration" | "lambda_expression"
                ) {
                    return false;
                }
                cur = p.parent();
            }
            false
        }
        _ => false,
    }
}

/// True when every mention of `var` in the statements strictly between
/// `from` (exclusive) and `to` (exclusive) in `block` only reads its path.
fn only_pure_reads_between(block: Node, from: Node, to: Node, var: &str, src: &str) -> bool {
    let mut ok = true;
    let mut cursor = block.walk();
    let stmts: Vec<Node> = block.named_children(&mut cursor).collect();
    for s in stmts {
        if s.start_byte() <= from.start_byte() || s.start_byte() >= to.start_byte() {
            continue;
        }
        walk(s, &mut |n| {
            if n.kind() == "identifier" && text(n, src) == var {
                let pure = n.parent().is_some_and(|p| {
                    p.kind() == "method_invocation"
                        && p.child_by_field_name("object").map(|o| o.id()) == Some(n.id())
                        && p.child_by_field_name("name")
                            .is_some_and(|m| PURE_READS.contains(&text(m, src)))
                });
                if !pure {
                    ok = false;
                }
            }
        });
    }
    ok
}

/// Is the file path sink `sink` protected by a verified containment check?
///
/// `sink` is a `new File(..)`, `new FileInputStream(..)` or `Paths.get(..)`
/// expression.
pub(crate) fn sink_is_guarded(sink: Node, src: &str) -> bool {
    let scope = enclosing_scope(sink);
    let args = args_of(sink);

    // Case 1: the sink consumes a path variable: `new FileInputStream(dest)`.
    if let [only] = args.as_slice() {
        if only.kind() == "identifier" {
            let var = text(*only, src);
            let ctx = Ctx { src, scope, var };
            if var_is_assigned_at_most_once(&ctx) && guard_before_use(&ctx, sink) {
                return true;
            }
        }
    }

    // Case 2: the sink creates the path variable: `File dest = new File(dir, n)`.
    let Some(parent) = sink.parent() else {
        return false;
    };
    let (var, creation_stmt) = match parent.kind() {
        "variable_declarator" => {
            let Some(name) = parent.child_by_field_name("name") else {
                return false;
            };
            let Some(decl) = parent
                .parent()
                .filter(|d| d.kind() == "local_variable_declaration")
            else {
                return false;
            };
            (text(name, src), decl)
        }
        "assignment_expression" => {
            let (Some(left), Some(stmt)) = (
                parent.child_by_field_name("left"),
                parent
                    .parent()
                    .filter(|s| s.kind() == "expression_statement"),
            ) else {
                return false;
            };
            if left.kind() != "identifier" {
                return false;
            }
            (text(left, src), stmt)
        }
        _ => return false,
    };
    let ctx = Ctx { src, scope, var };
    if !var_is_assigned_at_most_once(&ctx) {
        return false;
    }
    guard_after_creation(&ctx, sink, creation_stmt)
}

/// The variable has a single declaration or assignment in the method, so the
/// value that is checked is the value that is used.
fn var_is_assigned_at_most_once(ctx: &Ctx) -> bool {
    let mut writes = 0;
    let src = ctx.src;
    walk(ctx.scope, &mut |n| match n.kind() {
        "variable_declarator" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| text(id, src) == ctx.var)
                && n.child_by_field_name("value").is_some()
            {
                writes += 1;
            }
        }
        "assignment_expression" | "update_expression"
            if n.child_by_field_name("left")
                .or_else(|| n.named_child(0))
                .is_some_and(|l| text(l, src) == ctx.var) =>
        {
            writes += 1;
        }
        _ => {}
    });
    writes <= 1
}

/// The `if` statement `g` is a fail-closed containment check on the variable:
/// its failing branch leaves the construct holding `sink`.
fn is_fail_closed_guard(ctx: &Ctx, g: Node, sink: Node) -> bool {
    if g.kind() != "if_statement" {
        return false;
    }
    let (Some(cond), Some(then)) = (
        g.child_by_field_name("condition"),
        g.child_by_field_name("consequence"),
    ) else {
        return false;
    };
    branch_exits(then).is_some_and(|exit| exit_skips_sink(exit, g, sink))
        && ctx.cond_implies_contained(cond, false)
}

/// The sink creates the variable (`creation_stmt` declares or assigns it): a
/// fail-closed check on it must follow in the same block, with only pure
/// reads of the variable in between.
fn guard_after_creation(ctx: &Ctx, sink: Node, creation_stmt: Node) -> bool {
    let Some(block) = creation_stmt.parent().filter(|p| p.kind() == "block") else {
        return false;
    };
    let mut cursor = block.walk();
    let stmts: Vec<Node> = block.named_children(&mut cursor).collect();
    stmts.into_iter().any(|g| {
        g.start_byte() >= creation_stmt.end_byte()
            && is_fail_closed_guard(ctx, g, sink)
            && only_pure_reads_between(block, creation_stmt, g, ctx.var, ctx.src)
    })
}

/// The sink consumes the variable: a fail-closed check on it precedes the sink
/// on every path, or the sink only runs where the test holds.
fn guard_before_use(ctx: &Ctx, sink: Node) -> bool {
    // Form A: `if (!contained) <exit>;` as an earlier statement of a block
    // that holds the sink (directly or nested).
    let mut child = sink;
    let mut cur = sink.parent();
    while let Some(p) = cur {
        if p.id() == ctx.scope.id() {
            break;
        }
        if p.kind() == "block" {
            let mut cursor = p.walk();
            let stmts: Vec<Node> = p.named_children(&mut cursor).collect();
            if stmts
                .into_iter()
                .any(|g| g.end_byte() <= child.start_byte() && is_fail_closed_guard(ctx, g, sink))
            {
                return true;
            }
        }
        // Form B: the sink runs only in the branch where the test holds.
        if p.kind() == "if_statement" {
            if let Some(cond) = p.child_by_field_name("condition") {
                let in_then = p
                    .child_by_field_name("consequence")
                    .is_some_and(|t| contains(t, child));
                let in_else = p
                    .child_by_field_name("alternative")
                    .is_some_and(|a| contains(a, child));
                if (in_then && ctx.cond_implies_contained(cond, true))
                    || (in_else && ctx.cond_implies_contained(cond, false))
                {
                    return true;
                }
            }
        }
        child = p;
        cur = p.parent();
    }
    false
}
