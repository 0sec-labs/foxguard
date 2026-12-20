//! Scope-aware lookup of a variable's declared type at one use site, so a same-named local in
//! another method cannot overwrite the type seen here. See `docs/precision.md`.

use tree_sitter::Node;

use crate::rules::common::walk_tree;
use crate::rules::java::type_text_base;

fn txt<'s>(n: Node, src: &'s str) -> &'s str {
    &src[n.byte_range()]
}

/// A declaration (`T a = .., b;`) that declares `name`: the declared base type.
fn in_declaration(decl: Node, name: &str, src: &str) -> Option<String> {
    let ty = decl.child_by_field_name("type")?;
    let mut c = decl.walk();
    let found = decl.children(&mut c).any(|child| {
        child.kind() == "variable_declarator"
            && child
                .child_by_field_name("name")
                .is_some_and(|n| txt(n, src) == name)
    });
    found.then(|| type_text_base(txt(ty, src)))
}

/// A parameter-like node (`formal_parameter`, enhanced `for`, resource) with a `name` field.
fn in_parameter(p: Node, name: &str, src: &str) -> Option<String> {
    let n = p.child_by_field_name("name")?;
    if txt(n, src) != name {
        return None;
    }
    Some(
        p.child_by_field_name("type")
            .map(|t| type_text_base(txt(t, src)))
            .unwrap_or_else(|| "?".to_string()),
    )
}

/// A pattern variable (`x instanceof T name`, `case T name`, a record component) named `name`
/// that starts before byte `limit` inside `stmt`: its type. A pattern variable can shadow a field.
fn pattern_binding(stmt: Node, limit: usize, name: &str, src: &str) -> Option<String> {
    let mut hit = None;
    walk_tree(stmt, src, &mut |n, s| {
        if n.start_byte() >= limit {
            return;
        }
        let found = match n.kind() {
            "instanceof_expression" => n
                .child_by_field_name("name")
                .filter(|id| txt(*id, s) == name)
                .map(|_| {
                    n.child_by_field_name("right")
                        .map(|t| type_text_base(txt(t, s)))
                        .unwrap_or_else(|| "?".to_string())
                }),
            "type_pattern" | "record_pattern_component" => {
                let mut c = n.walk();
                let kids: Vec<Node> = n.named_children(&mut c).collect();
                match kids.as_slice() {
                    [t, id] if id.kind() == "identifier" && txt(*id, s) == name => {
                        Some(type_text_base(txt(*t, s)))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if found.is_some() {
            hit = found;
        }
    });
    hit
}

fn in_block(block: Node, before: Node, name: &str, src: &str) -> Option<String> {
    let mut c = block.walk();
    let mut hit = None;
    for child in block.children(&mut c) {
        if child.end_byte() > before.start_byte() {
            break;
        }
        if child.kind() == "local_variable_declaration" {
            if let Some(t) = in_declaration(child, name, src) {
                hit = Some(t);
            }
        }
    }
    hit
}

type Region = (usize, usize);

/// True when `stmt` provably cannot complete normally: it ends in `return`, `throw`, `break`,
/// `continue` or `yield`, or is a block whose last statement does, or an `if` with an `else`
/// whose both branches do. Anything not proved is "can complete".
fn cannot_complete(stmt: Node) -> bool {
    match stmt.kind() {
        "return_statement" | "throw_statement" | "break_statement" | "continue_statement"
        | "yield_statement" => true,
        "block" => {
            let mut c = stmt.walk();
            let last = stmt
                .named_children(&mut c)
                .filter(|n| !matches!(n.kind(), "line_comment" | "block_comment"))
                .last();
            last.is_some_and(cannot_complete)
        }
        "if_statement" => {
            stmt.child_by_field_name("consequence")
                .is_some_and(cannot_complete)
                && stmt
                    .child_by_field_name("alternative")
                    .is_some_and(cannot_complete)
        }
        _ => false,
    }
}

fn range(n: Node) -> Region {
    (n.start_byte(), n.end_byte())
}

/// The byte regions in which the pattern variable declared at `b` is definitely matched, by
/// Java's flow-scoping rules, kept conservative: the true branch of an `if`/ternary/`while`
/// whose condition (or `&&` chain) holds the test, the operands to the right of that `&&`, the
/// whole switch rule or statement group of a `case` pattern, and for a negated test the rest of
/// the block after an `if` whose body provably cannot complete normally. Anything not proved
/// gives no region.
fn pattern_regions(b: Node) -> Vec<Region> {
    let mut cur = b;
    if b.kind() != "instanceof_expression" {
        loop {
            let Some(p) = cur.parent() else {
                return vec![];
            };
            match p.kind() {
                "record_pattern_body"
                | "record_pattern"
                | "record_pattern_component"
                | "pattern"
                | "type_pattern" => cur = p,
                "switch_label" => return p.parent().map(|g| vec![range(g)]).unwrap_or_default(),
                "instanceof_expression" => {
                    cur = p;
                    break;
                }
                _ => return vec![],
            }
        }
    }
    let mut polarity = true;
    let mut regions: Vec<Region> = Vec::new();
    loop {
        let Some(q) = cur.parent() else {
            return regions;
        };
        let is_cond = |field: &str| {
            q.child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        match q.kind() {
            "parenthesized_expression" => cur = q,
            "unary_expression"
                if q.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "!") =>
            {
                polarity = !polarity;
                cur = q;
            }
            "binary_expression" => {
                let op = q.child_by_field_name("operator").map(|o| o.kind());
                if (op == Some("&&") && polarity) || (op == Some("||") && !polarity) {
                    if is_cond("left") {
                        if let Some(r) = q.child_by_field_name("right") {
                            regions.push(range(r));
                        }
                    }
                    cur = q;
                } else {
                    return regions;
                }
            }
            "if_statement" if is_cond("condition") => {
                let then = q.child_by_field_name("consequence");
                let other = q.child_by_field_name("alternative");
                let (inside, outside) = if polarity {
                    (then, other)
                } else {
                    (other, then)
                };
                if let Some(i) = inside {
                    regions.push(range(i));
                }
                // The binding survives the `if` when the branch it is NOT in cannot complete.
                if outside.is_some_and(cannot_complete) {
                    if let Some(parent) = q
                        .parent()
                        .filter(|p| matches!(p.kind(), "block" | "constructor_body"))
                    {
                        regions.push((q.end_byte(), parent.end_byte()));
                    }
                }
                return regions;
            }
            "while_statement" if is_cond("condition") => {
                if polarity {
                    if let Some(body) = q.child_by_field_name("body") {
                        regions.push(range(body));
                    }
                }
                return regions;
            }
            "ternary_expression" if is_cond("condition") => {
                let branch = q.child_by_field_name(if polarity {
                    "consequence"
                } else {
                    "alternative"
                });
                if let Some(br) = branch {
                    regions.push(range(br));
                }
                return regions;
            }
            _ => return regions,
        }
    }
}

/// The pattern variables named `name` in the member that holds `at`: whether there is any, and
/// the type of the innermost one whose flow scope contains `at`. A binding not proved in scope
/// is ignored by `declared_type_at` as if it did not exist.
fn pattern_type_in_scope(at: Node, name: &str, src: &str) -> (bool, Option<String>) {
    let mut member = at;
    while let Some(p) = member.parent() {
        if matches!(
            p.kind(),
            "class_body" | "enum_body_declarations" | "interface_body" | "program"
        ) {
            break;
        }
        member = p;
    }
    let (a0, a1) = (at.start_byte(), at.end_byte());
    let mut best: Option<(usize, String)> = None;
    let mut any = false;
    walk_tree(member, src, &mut |n, s| {
        let ty = match n.kind() {
            "instanceof_expression" => n
                .child_by_field_name("name")
                .filter(|id| txt(*id, s) == name)
                .map(|_| {
                    n.child_by_field_name("right")
                        .map(|t| type_text_base(txt(t, s)))
                        .unwrap_or_else(|| "?".to_string())
                }),
            "type_pattern" | "record_pattern_component" => {
                let mut c = n.walk();
                let kids: Vec<Node> = n.named_children(&mut c).collect();
                match kids.as_slice() {
                    [t, id] if id.kind() == "identifier" && txt(*id, s) == name => {
                        Some(type_text_base(txt(*t, s)))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(ty) = ty {
            any = true;
            if pattern_regions(n)
                .iter()
                .any(|(r0, r1)| *r0 <= a0 && a1 <= *r1)
                && best.as_ref().is_none_or(|(st, _)| n.start_byte() >= *st)
            {
                best = Some((n.start_byte(), ty));
            }
        }
    });
    (any, best.map(|(_, t)| t))
}

/// True when a simple name not declared in this class body may still resolve to an inherited
/// member, so the lookup must not continue to an outer class: the owner has a supertype
/// (`extends`, `implements`, an interface's `extends`), or it is an anonymous class or an enum
/// constant body, whose supertype may live in another file.
pub(crate) fn body_may_inherit(body: Node) -> bool {
    let Some(p) = body.parent() else {
        return false;
    };
    if matches!(p.kind(), "object_creation_expression" | "enum_constant") {
        return true;
    }
    let mut c = p.walk();
    let found = p.children(&mut c).any(|k| {
        matches!(
            k.kind(),
            "superclass" | "super_interfaces" | "extends_interfaces" | "interfaces"
        )
    });
    found
}

/// Type bodies a simple name can resolve in: each is a boundary of the outward walk.
fn is_type_body(k: &str) -> bool {
    matches!(
        k,
        "class_body" | "enum_body" | "interface_body" | "annotation_type_body"
    )
}

/// The `field_declaration`/`constant_declaration` members of a type body (an enum's live inside
/// `enum_body_declarations`).
fn body_members<'t>(body: Node<'t>) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut c = body.walk();
    for k in body.children(&mut c) {
        match k.kind() {
            "field_declaration" | "constant_declaration" => out.push(k),
            "enum_body_declarations" => {
                let mut c2 = k.walk();
                out.extend(
                    k.children(&mut c2).filter(|m| {
                        matches!(m.kind(), "field_declaration" | "constant_declaration")
                    }),
                );
            }
            _ => {}
        }
    }
    out
}

/// A record component named `name` of the record that owns `body`: its type.
fn record_component(body: Node, name: &str, src: &str) -> Option<String> {
    let owner = body.parent().filter(|p| p.kind() == "record_declaration")?;
    let ps = owner.child_by_field_name("parameters")?;
    let mut c = ps.walk();
    let found = ps
        .children(&mut c)
        .filter(|p| matches!(p.kind(), "formal_parameter" | "spread_parameter"))
        .find_map(|p| in_parameter(p, name, src));
    found
}

/// True when the walk may continue from a type body that does not declare the name to the
/// enclosing class: only a plain class (no supertype, not anonymous, not an enum constant body).
fn walk_continues_past(body: Node) -> bool {
    body.kind() == "class_body"
        && body.parent().is_some_and(|p| {
            p.kind() == "class_declaration"
                && p.parent().is_some_and(|gp| {
                    matches!(
                        gp.kind(),
                        "program"
                            | "class_body"
                            | "enum_body"
                            | "enum_body_declarations"
                            | "interface_body"
                    )
                })
        })
        && !body_may_inherit(body)
}

/// True when the declaration's `modifiers` carry any of the keyword tokens `keywords`
/// (`final`, `static`, `private`, ...). They are anonymous nodes in tree-sitter-java; annotation
/// text (`@Value("a static final b")`) is not a modifier, so only the keyword tokens count.
/// This is the single definition of "is declared final/static" for the Java rules.
pub(crate) fn has_modifier(decl: Node, keywords: &[&str]) -> bool {
    let mut c = decl.walk();
    let found = decl
        .children(&mut c)
        .filter(|m| m.kind() == "modifiers")
        .any(|m| {
            let mut c2 = m.walk();
            let any = m.children(&mut c2).any(|k| keywords.contains(&k.kind()));
            any
        });
    found
}

fn has_final_keyword(decl: Node) -> bool {
    has_modifier(decl, &["final"])
}

fn declarator_value<'t>(decl: Node<'t>, name: &str, src: &str) -> Option<Node<'t>> {
    let mut c = decl.walk();
    let found = decl
        .children(&mut c)
        .find(|d| {
            d.kind() == "variable_declarator"
                && d.child_by_field_name("name")
                    .is_some_and(|n| txt(n, src) == name)
        })
        .and_then(|d| d.child_by_field_name("value"));
    found
}

/// The initialiser of the variable `name` as bound at `at`, only when that binding is a local
/// declared in an enclosing block before the use and never assigned there, or a `final` field
/// of an enclosing class. A parameter, lambda, catch, loop, resource or pattern binding, a
/// field that is not final, a name no enclosing class declares (an inherited field) and a
/// class body that may inherit a member (see `body_may_inherit`) and does not declare it all
/// give `None`; so does a record component, and every enum, interface, annotation or record
/// body that does not declare the name.
pub(crate) fn trusted_initializer_at<'t>(at: Node<'t>, name: &str, src: &str) -> Option<Node<'t>> {
    let mut prev = at;
    let mut cur = at.parent();
    while let Some(a) = cur {
        match a.kind() {
            "block" | "constructor_body" | "switch_block_statement_group" | "switch_block" => {
                let mut c = a.walk();
                let mut local: Option<Option<Node>> = None;
                for child in a.children(&mut c) {
                    if child.start_byte() >= at.start_byte() {
                        break;
                    }
                    if child.end_byte() <= at.start_byte()
                        && child.kind() == "local_variable_declaration"
                        && in_declaration(child, name, src).is_some()
                    {
                        local = Some(declarator_value(child, name, src));
                    } else if pattern_binding(child, at.start_byte(), name, src).is_some() {
                        return None;
                    }
                }
                if let Some(value) = local {
                    let mut assigned = false;
                    walk_tree(a, src, &mut |n, s| {
                        if n.kind() == "assignment_expression"
                            && n.child_by_field_name("left")
                                .is_some_and(|l| txt(l, s) == name)
                        {
                            assigned = true;
                        }
                    });
                    return if assigned { None } else { value };
                }
            }
            k if is_type_body(k) => {
                if record_component(a, name, src).is_some() {
                    return None;
                }
                let field = body_members(a)
                    .into_iter()
                    .find(|f| in_declaration(*f, name, src).is_some());
                if let Some(f) = field {
                    let is_final = f.kind() == "constant_declaration" || has_final_keyword(f);
                    return if is_final {
                        declarator_value(f, name, src)
                    } else {
                        None
                    };
                }
                if !walk_continues_past(a) {
                    return None;
                }
            }
            _ => {
                if in_scope_node(a, prev, name, src).is_some() {
                    return None;
                }
            }
        }
        prev = a;
        cur = a.parent();
    }
    None
}

fn in_scope_node(a: Node, prev: Node, name: &str, src: &str) -> Option<String> {
    let mut c = a.walk();
    match a.kind() {
        "block" | "constructor_body" | "switch_block_statement_group" | "switch_block" => {
            in_block(a, prev, name, src)
        }
        "method_declaration" | "constructor_declaration" => {
            let ps = a.child_by_field_name("parameters")?;
            let mut c2 = ps.walk();
            let found = ps
                .children(&mut c2)
                .filter(|p| matches!(p.kind(), "formal_parameter" | "spread_parameter"))
                .find_map(|p| in_parameter(p, name, src));
            found
        }
        "lambda_expression" => {
            let ps = a.child_by_field_name("parameters")?;
            if ps.kind() == "identifier" {
                return (txt(ps, src) == name).then(String::new);
            }
            let mut c2 = ps.walk();
            let found = ps.children(&mut c2).find_map(|p| match p.kind() {
                "identifier" => (txt(p, src) == name).then(String::new),
                "formal_parameter" | "spread_parameter" => in_parameter(p, name, src),
                _ => None,
            });
            found
        }
        "for_statement" => a
            .children_by_field_name("init", &mut c)
            .filter(|i| i.kind() == "local_variable_declaration")
            .find_map(|i| in_declaration(i, name, src)),
        "enhanced_for_statement" => in_parameter(a, name, src),
        "catch_clause" => a
            .children(&mut c)
            .find(|p| p.kind() == "catch_formal_parameter")
            .and_then(|p| p.child_by_field_name("name"))
            .filter(|n| txt(*n, src) == name)
            .map(|_| String::new()),
        "try_with_resources_statement" => {
            let res: Vec<Node> = a
                .children_by_field_name("resources", &mut c)
                .flat_map(|r| {
                    let mut c2 = r.walk();
                    r.children(&mut c2).collect::<Vec<_>>()
                })
                .collect();
            res.into_iter().find_map(|r| in_parameter(r, name, src))
        }
        k if is_type_body(k) => record_component(a, name, src).or_else(|| {
            body_members(a)
                .into_iter()
                .find_map(|f| in_declaration(f, name, src))
        }),
        _ => None,
    }
}

/// The base type of the variable `name` as declared at `at` (a pattern variable only inside its
/// flow scope, see `pattern_regions`): the innermost enclosing
/// declaration (a local before the use, a parameter, loop or catch variable, a resource, a
/// field). A lambda or catch parameter gives `""`. When no declaration is in scope (an inherited
/// field), a file-wide type is used only when every declaration of the name agrees.
pub(crate) fn declared_type_at(at: Node, name: &str, src: &str) -> Option<String> {
    if let Some(t) = pattern_type_in_scope(at, name, src).1 {
        return Some(t);
    }
    declared_type_outer(at, name, src)
}

/// Like `declared_type_at`, for callers that GRANT trust to the declared type: when the member
/// holds a same-named pattern variable that is not proved in scope at `at`, the name may still
/// be that binding (a construct the scope proofs do not cover), so no type is returned instead
/// of the outer declaration's. A proved binding resolves to its own type.
pub(crate) fn declared_type_at_strict(at: Node, name: &str, src: &str) -> Option<String> {
    match pattern_type_in_scope(at, name, src) {
        (_, Some(t)) => Some(t),
        (true, None) => None,
        (false, None) => declared_type_outer(at, name, src),
    }
}

fn declared_type_outer(at: Node, name: &str, src: &str) -> Option<String> {
    let mut prev = at;
    let mut cur = at.parent();
    while let Some(a) = cur {
        if let Some(t) = in_scope_node(a, prev, name, src) {
            return Some(t);
        }
        if is_type_body(a.kind()) && !walk_continues_past(a) {
            return None;
        }
        prev = a;
        cur = a.parent();
    }
    let mut types: Vec<String> = Vec::new();
    let mut root = at;
    while let Some(p) = root.parent() {
        root = p;
    }
    walk_tree(root, src, &mut |n, s| {
        let t = match n.kind() {
            "local_variable_declaration" | "field_declaration" => in_declaration(n, name, s),
            "formal_parameter" | "spread_parameter" => in_parameter(n, name, s),
            _ => None,
        };
        if let Some(t) = t {
            if !types.contains(&t) {
                types.push(t);
            }
        }
    });
    match types.as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    }
}
