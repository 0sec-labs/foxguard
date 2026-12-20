use super::*;

/// Per-factory `java/no-xxe`: true when the XML parser factory or reader
/// created by `creation` (a `...Factory.newInstance()` call or a
/// `new SAXReader()`-style expression) is NOT fully hardened. Recall first:
/// only a call on that same variable that runs on every path (not inside a
/// branch) and sets a complete fix counts: disallow-doctype-decl=true,
/// SUPPORT_DTD=false, ACCESS_EXTERNAL_DTD="", or both external-entity
/// features false. Secure-processing, IS_SUPPORTING_EXTERNAL_ENTITIES alone,
/// one entity feature, unrelated properties, hardening via a helper and
/// hardening of another factory all stay findings.
pub(in crate::rules::java_taint) fn xxe_creation_unhardened(
    creation: Node<'_>,
    source: &str,
) -> bool {
    let mut value = creation;
    let mut parent = value.parent();
    while let Some(p) = parent {
        if matches!(p.kind(), "parenthesized_expression" | "cast_expression") {
            value = p;
            parent = p.parent();
        } else {
            break;
        }
    }
    let Some(parent) = parent else { return true };
    let (name, scope) = match parent.kind() {
        "variable_declarator"
            if parent.child_by_field_name("value").map(|v| v.id()) == Some(value.id()) =>
        {
            let Some(name) = parent.child_by_field_name("name") else {
                return true;
            };
            let mut scope = enclosing_scope(creation);
            if parent
                .parent()
                .is_some_and(|d| d.kind() == "field_declaration")
            {
                scope = parent.parent().and_then(|d| d.parent());
            }
            (node_text(name, source).to_string(), scope)
        }
        "assignment_expression"
            if parent.child_by_field_name("right").map(|v| v.id()) == Some(value.id()) =>
        {
            let Some(left) = parent.child_by_field_name("left") else {
                return true;
            };
            (
                node_text(left, source).to_string(),
                enclosing_scope(creation),
            )
        }
        _ => return true,
    };
    let scope = scope.or_else(|| {
        let mut up = creation.parent();
        while let Some(n) = up {
            if n.kind() == "class_body" {
                return Some(n);
            }
            up = n.parent();
        }
        None
    });
    let Some(scope) = scope else { return true };
    let bare = name.trim_start_matches("this.").to_string();
    // A local factory is only hardened by a call after its creation; a field
    // can be configured by any method, so its order cannot be read here.
    let local = scope.kind() != "class_body";
    let mut seen = Vec::new();
    walk_all(scope, &mut |n| {
        if n.kind() != "method_invocation" || (local && n.start_byte() < creation.end_byte()) {
            return;
        }
        let on_var = n.child_by_field_name("object").is_some_and(|o| {
            let t = node_text(o, source);
            t == name || t.trim_start_matches("this.") == bare
        });
        if !on_var || !conditional_path(n, scope, source, true).is_empty() {
            return;
        }
        if let Some(kind) = classify_hardening(n, source, true) {
            seen.push(kind);
        }
    });
    !(seen.contains(&Hardening::Full)
        || (seen.contains(&Hardening::General) && seen.contains(&Hardening::Parameter)))
}
