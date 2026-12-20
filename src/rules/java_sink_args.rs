//! Argument-level reasoning shared by the Java pattern rules
//! `java/no-path-traversal`, `java/no-ssrf` and `java/no-xss`: which argument
//! of a file or URL constructor can carry an attack, and whether a writer can
//! be the HTTP response. Kept out of `java.rs` so the rule file stays small.

use crate::rules::java::is_literal;

/// True for an UPPER_SNAKE_CASE constant name (`MAP_FILE`, `Config.ROOT_DIR`'s
/// last segment): a value fixed in source, not read from the request.
fn is_upper_snake(name: &str) -> bool {
    let name = name.rsplit('.').next().unwrap_or(name);
    name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A value fixed in source: a literal, an UPPER_SNAKE constant, or a `+`
/// concatenation of those.
fn is_constant_like(node: tree_sitter::Node, src: &str) -> bool {
    match node.kind() {
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|inner| is_constant_like(inner, src)),
        "binary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| &src[op.byte_range()] == "+")
                && node
                    .child_by_field_name("left")
                    .is_some_and(|n| is_constant_like(n, src))
                && node
                    .child_by_field_name("right")
                    .is_some_and(|n| is_constant_like(n, src))
        }
        "identifier" => {
            let name = &src[node.byte_range()];
            is_upper_snake(name) && !declared_as_variable(node, src, name)
        }
        "field_access" => {
            matches!(
                &src[node.byte_range()],
                "File.separator"
                    | "File.pathSeparator"
                    | "File.separatorChar"
                    | "File.pathSeparatorChar"
            ) || crate::rules::java_flow::is_static_final_field_access(node, src)
        }
        _ => is_literal(node),
    }
}

/// A parameter or local variable of this name exists in the file, so an
/// UPPER_SNAKE spelling is not a constant (`void f(String USER_PATH)`).
fn declared_as_variable(node: tree_sitter::Node, src: &str, name: &str) -> bool {
    let mut root = node;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut found = false;
    crate::rules::java_primitives::walk(root, &mut |n| {
        let declares = match n.kind() {
            "formal_parameter" | "spread_parameter" | "catch_formal_parameter" => true,
            "variable_declarator" => n
                .parent()
                .is_some_and(|p| p.kind() == "local_variable_declaration"),
            _ => false,
        };
        if declares
            && n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
        {
            found = true;
        }
    });
    found
}

/// `System.getProperty(..)` / `System.getenv(..)` (possibly joined to
/// constants): configuration of the process, not request data.
fn is_system_config(node: tree_sitter::Node, src: &str) -> bool {
    match node.kind() {
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|inner| is_system_config(inner, src)),
        "binary_expression" => {
            let l = node.child_by_field_name("left");
            let r = node.child_by_field_name("right");
            match (l, r) {
                (Some(l), Some(r)) => {
                    (is_system_config(l, src) || is_constant_like(l, src))
                        && (is_system_config(r, src) || is_constant_like(r, src))
                }
                _ => false,
            }
        }
        "ternary_expression" => {
            let c = node.child_by_field_name("consequence");
            let a = node.child_by_field_name("alternative");
            matches!((c, a), (Some(c), Some(a))
                if (is_system_config(c, src) || is_constant_like(c, src))
                    && (is_system_config(a, src) || is_constant_like(a, src)))
        }
        "identifier" => is_local_system_config(node, src),
        "method_invocation" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| &src[n.byte_range()])
                .unwrap_or("");
            node.child_by_field_name("object")
                .is_some_and(|o| &src[o.byte_range()] == "System")
                && matches!(name, "getProperty" | "getenv")
        }
        _ => false,
    }
}

/// True when `ident` is a local variable in the enclosing method declared once,
/// never reassigned, and initialized from `System.getProperty(..)` or `System.getenv(..)`.
fn is_local_system_config(ident: tree_sitter::Node, src: &str) -> bool {
    let name = &src[ident.byte_range()];
    let mut scope = ident;
    while let Some(p) = scope.parent() {
        scope = p;
        if matches!(
            p.kind(),
            "method_declaration" | "constructor_declaration" | "lambda_expression"
        ) {
            break;
        }
    }
    let mut inits: Vec<Option<tree_sitter::Node>> = Vec::new();
    let mut assigned = false;
    crate::rules::java_primitives::walk(scope, &mut |n| match n.kind() {
        "variable_declarator" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
            {
                let local = n
                    .parent()
                    .is_some_and(|p| p.kind() == "local_variable_declaration");
                inits.push(if local {
                    n.child_by_field_name("value")
                } else {
                    None
                });
            }
        }
        "formal_parameter" | "spread_parameter" | "catch_formal_parameter" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
            {
                inits.push(None);
            }
        }
        "assignment_expression" => {
            if n.child_by_field_name("left")
                .is_some_and(|l| &src[l.byte_range()] == name)
            {
                assigned = true;
            }
        }
        _ => {}
    });
    let [Some(init)] = inits.as_slice() else {
        return false;
    };
    !assigned && is_system_config(*init, src)
}

/// True when `arg` is derived from a classpath resource lookup (`ClassLoader.getResource(..)`),
/// e.g. `url.toURI().getPath()` where `url = classLoader.getResource(...)`.
/// Classpath lookups are confined to the application's classpath roots.
fn is_classpath_resource_path(arg: tree_sitter::Node, src: &str) -> bool {
    let root = leftmost_root(arg);
    if root.kind() != "identifier" {
        return false;
    }
    let name = &src[root.byte_range()];
    let mut scope = root;
    while let Some(p) = scope.parent() {
        scope = p;
        if matches!(
            p.kind(),
            "method_declaration" | "constructor_declaration" | "lambda_expression"
        ) {
            break;
        }
    }
    let mut inits: Vec<Option<tree_sitter::Node>> = Vec::new();
    let mut assigned = false;
    crate::rules::java_primitives::walk(scope, &mut |n| match n.kind() {
        "variable_declarator" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
            {
                let local = n
                    .parent()
                    .is_some_and(|p| p.kind() == "local_variable_declaration");
                inits.push(if local {
                    n.child_by_field_name("value")
                } else {
                    None
                });
            }
        }
        "formal_parameter" | "spread_parameter" | "catch_formal_parameter" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
            {
                inits.push(None);
            }
        }
        "assignment_expression" => {
            if n.child_by_field_name("left")
                .is_some_and(|l| &src[l.byte_range()] == name)
            {
                assigned = true;
            }
        }
        _ => {}
    });
    let [Some(init)] = inits.as_slice() else {
        return false;
    };
    if assigned {
        return false;
    }
    let init_text = &src[init.byte_range()];
    init_text.contains(".getResource(") || init_text.contains("getClassLoader()")
}

/// The argument of `new File(..)` / `new FileInputStream(..)` that can carry a
/// traversal, or `None` when the path is fixed. For `new File(parent, child)`
/// the child is the argument that escapes `parent`, so a constant child with
/// any parent is not reported (an attacker-chosen parent is the taint rules'
/// business) and a dynamic child under a literal parent is.
pub(crate) fn file_path_arg<'t>(
    args: tree_sitter::Node<'t>,
    src: &str,
) -> Option<tree_sitter::Node<'t>> {
    let count = args.named_child_count();
    let arg = if count >= 2 {
        args.named_child((count - 1) as u32)?
    } else {
        args.named_child(0)?
    };
    if is_constant_like(arg, src)
        || (count == 1 && (is_system_config(arg, src) || is_classpath_resource_path(arg, src)))
    {
        return None;
    }
    Some(arg)
}

/// Types whose values are already-constructed locations: a `new URL(..)`
/// built from one of them inherits its (already reviewed) host.
fn is_location_type(ty: &str) -> bool {
    matches!(ty, "URL" | "URI" | "File" | "Path")
}

/// Leftmost operand of a `+` chain or method chain: the value the string is
/// derived from (`url.toString() + "&x"` -> `url`).
fn leftmost_root<'t>(mut node: tree_sitter::Node<'t>) -> tree_sitter::Node<'t> {
    loop {
        let next = match node.kind() {
            "parenthesized_expression" => node.named_child(0),
            "binary_expression" => node.child_by_field_name("left"),
            "method_invocation" => node.child_by_field_name("object"),
            "field_access" => node.child_by_field_name("object"),
            _ => None,
        };
        match next {
            Some(n) => node = n,
            None => return node,
        }
    }
}

/// A local variable of the enclosing method that is declared once, never
/// reassigned, and built only from fixed values (`new URL("http://h/")`,
/// `new File("/srv")`, a literal or constant). A parameter or field is
/// caller-controlled and does not count.
fn is_fixed_local(root: tree_sitter::Node, src: &str) -> bool {
    let name = &src[root.byte_range()];
    let mut scope = root;
    while let Some(p) = scope.parent() {
        scope = p;
        if matches!(
            p.kind(),
            "method_declaration" | "constructor_declaration" | "lambda_expression"
        ) {
            break;
        }
    }
    let mut inits: Vec<Option<tree_sitter::Node>> = Vec::new();
    let mut assigned = false;
    crate::rules::java_primitives::walk(scope, &mut |n| match n.kind() {
        "variable_declarator" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
            {
                let local = n
                    .parent()
                    .is_some_and(|p| p.kind() == "local_variable_declaration");
                inits.push(if local {
                    n.child_by_field_name("value")
                } else {
                    None
                });
            }
        }
        "formal_parameter" | "spread_parameter" | "catch_formal_parameter" => {
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name)
            {
                inits.push(None);
            }
        }
        "assignment_expression" => {
            if n.child_by_field_name("left")
                .is_some_and(|l| &src[l.byte_range()] == name)
            {
                assigned = true;
            }
        }
        _ => {}
    });
    let [Some(init)] = inits.as_slice() else {
        return false;
    };
    if assigned {
        return false;
    }
    if is_constant_like(*init, src) {
        return true;
    }
    if init.kind() == "object_creation_expression" {
        return init.child_by_field_name("arguments").is_some_and(|a| {
            let mut cursor = a.walk();
            let all_fixed = a
                .named_children(&mut cursor)
                .all(|c| is_constant_like(c, src));
            all_fixed
        });
    }
    false
}

/// The value is built from a fixed local (`base.toString() + "&x"`,
/// `file.toURI().toString()`), so it keeps that local's fixed host.
fn derived_from_fixed_local(arg: tree_sitter::Node, src: &str) -> bool {
    let root = leftmost_root(arg);
    // Trust is granted here, so a same-named pattern binding that may be the one in scope
    // leaves the type unknown (`declared_type_at_strict`).
    root.kind() == "identifier"
        && crate::rules::java_scope::declared_type_at_strict(root, &src[root.byte_range()], src)
            .is_some_and(|t| is_location_type(&t))
        && is_fixed_local(root, src)
}

/// The argument of `new URL(..)` that can redirect the request, if any. In
/// `new URL(context, spec)` both decide the host: an absolute `spec` replaces
/// the context, and a caller-supplied `context` is a caller-chosen host. An
/// argument counts as fixed when it is constant, or derived from a local that
/// was built only from fixed values; a parameter of URL, URI, File or Path
/// type is not fixed.
pub(crate) fn url_target_arg<'t>(
    args: tree_sitter::Node<'t>,
    src: &str,
) -> Option<tree_sitter::Node<'t>> {
    let count = args.named_child_count();
    (0..count)
        .filter_map(|i| args.named_child(i as u32))
        .find(|a| !is_constant_like(*a, src) && !derived_from_fixed_local(*a, src))
}

/// True when a writer named like `out`, `writer` or `pw` (or built from a
/// `PrintWriter`) can be the HTTP response: it was taken from a response or
/// page context, is a `JspWriter`, or is a writer parameter or field in a file
/// that deals with servlet responses. Writers that go to files, strings or
/// the console (the usual case for such names) are not an XSS sink.
pub(crate) fn writer_reaches_response(
    receiver: tree_sitter::Node,
    src: &str,
    root: tree_sitter::Node,
) -> bool {
    let text = &src[receiver.byte_range()];
    if text.contains("response")
        || text.contains("Response")
        || text.contains("getOutputStream")
        || text.contains("getOut()")
    {
        return true;
    }
    if receiver.kind() != "identifier" {
        return false;
    }
    let ty = crate::rules::java_scope::declared_type_at(receiver, text, src);
    if ty.as_deref() == Some("JspWriter") {
        return true;
    }
    // An initialiser that reads the response or page context.
    let mut from_response = false;
    let mut inits = 0;
    crate::rules::java_primitives::walk(root, &mut |n| {
        let (name, value) = match n.kind() {
            "variable_declarator" => (
                n.child_by_field_name("name"),
                n.child_by_field_name("value"),
            ),
            "assignment_expression" => (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ),
            _ => return,
        };
        if name.is_some_and(|x| &src[x.byte_range()] == text) {
            if let Some(v) = value {
                inits += 1;
                let vt = &src[v.byte_range()];
                if vt.contains("getWriter")
                    || vt.contains("getOut()")
                    || vt.contains("getOutputStream")
                    || vt.contains("esponse")
                {
                    from_response = true;
                }
            }
        }
    });
    if from_response {
        return true;
    }
    // A writer handed in as a parameter or field, in code that handles
    // servlet responses.
    inits == 0
        && matches!(ty.as_deref(), Some("PrintWriter" | "Writer" | "JspWriter"))
        && (src.contains("ServletResponse") || src.contains("JspWriter"))
}

/// `Integer.toString(n)`, `Long.toHexString(n)`, `list.size()`, `text.length()`:
/// a value made of digits only cannot carry markup. The count accessors are
/// trusted only on a receiver whose declared type is a JDK collection or
/// string type; a method of any other type with the same name may return text.
pub(crate) fn is_digits_only_call(node: tree_sitter::Node, src: &str) -> bool {
    let name = node
        .child_by_field_name("name")
        .map(|n| &src[n.byte_range()])
        .unwrap_or("");
    let receiver = node.child_by_field_name("object");
    let on_number_class = receiver.is_some_and(|o| {
        matches!(
            &src[o.byte_range()],
            "Integer" | "Long" | "Short" | "Byte" | "Double" | "Float" | "Boolean"
        )
    });
    if on_number_class
        && matches!(
            name,
            "toString" | "toHexString" | "toBinaryString" | "toOctalString"
        )
    {
        return true;
    }
    const COUNTED: &[&str] = &[
        "List",
        "ArrayList",
        "LinkedList",
        "Collection",
        "Set",
        "HashSet",
        "TreeSet",
        "Map",
        "HashMap",
        "TreeMap",
        "Queue",
        "Deque",
        "String",
        "StringBuilder",
        "StringBuffer",
        "CharSequence",
    ];
    node.child_by_field_name("arguments")
        .is_some_and(|a| a.named_child_count() == 0)
        && matches!(name, "size" | "length")
        && receiver.is_some_and(|o| {
            o.kind() == "identifier"
                && declared_once(o, src)
                && crate::rules::java_scope::declared_type_at_strict(o, &src[o.byte_range()], src)
                    .is_some_and(|t| COUNTED.contains(&t.as_str()))
        })
}

/// The file declares this identifier exactly once (as a variable, parameter,
/// loop variable, resource, catch or lambda parameter, or a pattern binding
/// in `instanceof`, `switch` or a record pattern). The type map is
/// file-wide and keyed by name, so with two declarations the entry belongs to
/// whichever was seen last, which may not be the one in scope at the use.
fn declared_once(ident: tree_sitter::Node, src: &str) -> bool {
    let name = &src[ident.byte_range()];
    let mut root = ident;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut count = 0;
    crate::rules::java_primitives::walk(root, &mut |n| match n.kind() {
        "variable_declarator"
        | "formal_parameter"
        | "spread_parameter"
        | "catch_formal_parameter"
        | "enhanced_for_statement"
        | "resource"
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name) =>
        {
            count += 1;
        }
        // `x instanceof Foo name`
        "instanceof_expression"
            if n.child_by_field_name("name")
                .is_some_and(|id| &src[id.byte_range()] == name) =>
        {
            count += 1;
        }
        // Binding patterns in `instanceof`, `switch`/`case` and record
        // deconstruction (`Pair(Foo name, var other)`): the binding is an
        // identifier child of a pattern node.
        k if k.contains("pattern") => {
            let mut cursor = n.walk();
            let hit = n
                .named_children(&mut cursor)
                .any(|c| c.kind() == "identifier" && &src[c.byte_range()] == name);
            if hit {
                count += 1;
            }
        }
        "inferred_parameters" => {
            let mut cursor = n.walk();
            let hit = n
                .named_children(&mut cursor)
                .any(|c| &src[c.byte_range()] == name);
            if hit {
                count += 1;
            }
        }
        "lambda_expression"
            if n.child_by_field_name("parameters")
                .is_some_and(|p| p.kind() == "identifier" && &src[p.byte_range()] == name) =>
        {
            count += 1;
        }
        _ => {}
    });
    count == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_java(src: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("java grammar");
        parser.parse(src, None).expect("parse")
    }

    fn first_field_access(node: tree_sitter::Node) -> Option<tree_sitter::Node> {
        let mut found = None;
        crate::rules::java_primitives::walk(node, &mut |n| {
            if found.is_none() && n.kind() == "field_access" {
                found = Some(n);
            }
        });
        found
    }

    #[test]
    fn upper_case_field_access_requires_static_final_constant() {
        let safe = "class Config { static final String REMOTE_URL = \"https://example.com\"; } class T { void m() { fetch(Config.REMOTE_URL); } }";
        let tree = parse_java(safe);
        let fa = first_field_access(tree.root_node()).expect("field_access");
        assert!(is_constant_like(fa, safe));

        let non_final = "class Config { static String REMOTE_URL = \"https://example.com\"; } class T { void m() { fetch(Config.REMOTE_URL); } }";
        let tree = parse_java(non_final);
        let fa = first_field_access(tree.root_node()).expect("field_access");
        assert!(!is_constant_like(fa, non_final));

        let non_static = "class Config { final String REMOTE_URL = \"https://example.com\"; } class T { void m() { fetch(Config.REMOTE_URL); } }";
        let tree = parse_java(non_static);
        let fa = first_field_access(tree.root_node()).expect("field_access");
        assert!(!is_constant_like(fa, non_static));

        let non_const_init = "class Config { static final String REMOTE_URL = System.getenv(\"URL\"); } class T { void m() { fetch(Config.REMOTE_URL); } }";
        let tree = parse_java(non_const_init);
        let fa = first_field_access(tree.root_node()).expect("field_access");
        assert!(!is_constant_like(fa, non_const_init));
    }
}
