//! Precision guards for JavaScript rules.
//!
//! Helpers that keep `js/no-eval` and `js/no-path-traversal` quiet on
//! locally generated arithmetic and non-attacker-controlled path components.

use crate::rules::common::walk_tree;

/// True when `expr` is a pure numeric/Math expression (numbers, arithmetic operators,
/// `Math.*(...)` calls) with no external inputs.
fn is_pure_math_expr(node: tree_sitter::Node, src: &str) -> bool {
    match node.kind() {
        "number" => true,
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|i| is_pure_math_expr(i, src)),
        "unary_expression" => node
            .child_by_field_name("argument")
            .is_some_and(|a| is_pure_math_expr(a, src)),
        "binary_expression" => {
            let l = node.child_by_field_name("left");
            let r = node.child_by_field_name("right");
            matches!((l, r), (Some(l), Some(r)) if is_pure_math_expr(l, src) && is_pure_math_expr(r, src))
        }
        "call_expression" => {
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            let ft = &src[func.byte_range()];
            if !ft.starts_with("Math.") {
                return false;
            }
            node.child_by_field_name("arguments").is_some_and(|a| {
                let mut c = a.walk();
                let ok = a
                    .named_children(&mut c)
                    .all(|arg| is_pure_math_expr(arg, src));
                ok
            })
        }
        _ => false,
    }
}

/// True when `node` is an array literal whose elements are all string or number literals.
fn is_literal_array(node: tree_sitter::Node) -> bool {
    if node.kind() != "array" {
        return false;
    }
    let mut c = node.walk();
    let mut count = 0;
    for child in node.named_children(&mut c) {
        if !matches!(child.kind(), "string" | "number") {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Look up the single local `const`/`let` initializer for `name` inside `fn_scope`
/// (returning `None` if reassigned or not declared locally).
fn local_single_init<'t>(
    fn_scope: tree_sitter::Node<'t>,
    name: &str,
    src: &str,
) -> Option<tree_sitter::Node<'t>> {
    let mut inits: Vec<Option<tree_sitter::Node<'t>>> = Vec::new();
    let mut assigned = false;
    let mut stack = vec![fn_scope];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "variable_declarator" => {
                if n.child_by_field_name("name")
                    .is_some_and(|id| &src[id.byte_range()] == name)
                {
                    inits.push(n.child_by_field_name("value"));
                }
            }
            "assignment_expression" => {
                if n.child_by_field_name("left")
                    .is_some_and(|l| l.kind() == "identifier" && &src[l.byte_range()] == name)
                {
                    assigned = true;
                }
            }
            _ => {}
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            stack.push(child);
        }
    }
    if assigned || inits.len() != 1 {
        return None;
    }
    inits[0]
}

/// True when `node` is a safe component of a server-generated arithmetic string:
/// a pure `Math.*` value (or `.toString()` on one), or an element indexed from
/// a local array of string/number literals.
fn is_generated_math_piece(
    node: tree_sitter::Node,
    fn_scope: tree_sitter::Node,
    src: &str,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    match node.kind() {
        "number" => true,
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|i| is_generated_math_piece(i, fn_scope, src, depth + 1)),
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|o| &src[o.byte_range()])
                .unwrap_or("");
            if op != "+" {
                return is_pure_math_expr(node, src);
            }
            let l = node.child_by_field_name("left");
            let r = node.child_by_field_name("right");
            matches!((l, r), (Some(l), Some(r))
                if is_generated_math_piece(l, fn_scope, src, depth + 1)
                    && is_generated_math_piece(r, fn_scope, src, depth + 1))
        }
        "call_expression" => {
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            if func.kind() == "member_expression" {
                let prop = func
                    .child_by_field_name("property")
                    .map(|p| &src[p.byte_range()])
                    .unwrap_or("");
                if prop == "toString" {
                    if let Some(obj) = func.child_by_field_name("object") {
                        return is_generated_math_piece(obj, fn_scope, src, depth + 1);
                    }
                }
            }
            is_pure_math_expr(node, src)
        }
        "subscript_expression" => {
            let Some(obj) = node.child_by_field_name("object") else {
                return false;
            };
            if obj.kind() == "identifier" {
                let arr_name = &src[obj.byte_range()];
                return local_single_init(fn_scope, arr_name, src).is_some_and(is_literal_array);
            }
            is_literal_array(obj)
        }
        "identifier" => {
            let name = &src[node.byte_range()];
            local_single_init(fn_scope, name, src)
                .is_some_and(|init| is_generated_math_piece(init, fn_scope, src, depth + 1))
        }
        _ => false,
    }
}

/// The built-in eval returns non-strings unchanged. Do not extend this to
/// identifiers, spread arguments or calls that could produce a string.
pub(crate) fn eval_cannot_execute(args: tree_sitter::Node) -> bool {
    let mut cursor = args.walk();
    let Some(mut arg) = args.named_children(&mut cursor).find(|n| !n.is_extra()) else {
        return !args.has_error();
    };
    while arg.kind() == "parenthesized_expression" {
        let Some(inner) = arg.named_child(0) else {
            return false;
        };
        arg = inner;
    }
    matches!(
        arg.kind(),
        "true"
            | "false"
            | "null"
            | "object"
            | "array"
            | "regex"
            | "function_expression"
            | "arrow_function"
    )
}

/// True when `eval(arg)` evaluates a locally constructed arithmetic expression
/// composed solely of `Math.*` numbers and elements from local literal arrays
/// (e.g., server-generated math CAPTCHAs), with zero external/user input.
pub(crate) fn eval_arg_is_generated_math(eval_call: tree_sitter::Node, src: &str) -> bool {
    let Some(args) = eval_call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(arg) = args.named_child(0) else {
        return false;
    };
    let mut fn_scope = eval_call;
    while let Some(p) = fn_scope.parent() {
        fn_scope = p;
        if matches!(
            p.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ) {
            break;
        }
    }
    is_generated_math_piece(arg, fn_scope, src, 0)
}

/// Collect the dynamic variable identifiers referenced inside a JS path expression
/// (skipping static string literals, `__dirname`, `__filename`, and `path.basename(...)`).
/// Returns `None` if the expression contains a non-identifier dynamic sub-expression
/// (e.g. an unguarded function call or member access) that cannot be verified by a
/// simple variable guard.
fn collect_path_dynamic_idents<'a>(
    node: tree_sitter::Node<'a>,
    src: &'a str,
    out: &mut Vec<&'a str>,
) -> bool {
    match node.kind() {
        "string" | "number" | "template_fragment" | "string_fragment" => true,
        "identifier" => {
            let name = &src[node.byte_range()];
            if name != "__dirname" && name != "__filename" {
                out.push(name);
            }
            true
        }
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|inner| collect_path_dynamic_idents(inner, src, out)),
        "binary_expression" => {
            let l = node.child_by_field_name("left");
            let r = node.child_by_field_name("right");
            matches!((l, r), (Some(l), Some(r))
                if collect_path_dynamic_idents(l, src, out)
                    && collect_path_dynamic_idents(r, src, out))
        }
        "template_string" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "template_substitution" {
                    let Some(expr) = child.named_child(0) else {
                        return false;
                    };
                    if !collect_path_dynamic_idents(expr, src, out) {
                        return false;
                    }
                }
            }
            true
        }
        "call_expression" => {
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            let ft = &src[func.byte_range()];
            if ft == "path.basename" || ft.ends_with(".basename") {
                return true;
            }
            if ft == "path.join" || ft == "path.resolve" {
                let Some(args) = node.child_by_field_name("arguments") else {
                    return false;
                };
                let mut c = args.walk();
                return args
                    .named_children(&mut c)
                    .all(|arg| collect_path_dynamic_idents(arg, src, out));
            }
            false
        }
        _ => false,
    }
}

/// True when a condition expression rejects path separators (`/`, `\\`, or `..`)
/// on the given identifier `ident` (e.g. `!file.includes('/')`,
/// `file.indexOf('/') === -1`, `!file.includes('..')`).
fn condition_blocks_traversal(cond: tree_sitter::Node, src: &str, ident: &str) -> bool {
    let text = src[cond.byte_range()].trim();
    // Unwrap parenthesized condition
    let inner = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(text)
        .trim();

    // Check negated includes: `!ident.includes('/')`, `!ident.includes("/")`, `!ident.includes('..')`
    for sep in ["'/'", "\"/\"", "'..'", "\"..\"", "'\\\\'", "\"'\\\\'\""] {
        let neg_includes = format!("!{ident}.includes({sep})");
        if inner.contains(&neg_includes) {
            return true;
        }
        let idx_neg = format!("{ident}.indexOf({sep}) === -1");
        let idx_neg2 = format!("{ident}.indexOf({sep}) == -1");
        let idx_lt = format!("{ident}.indexOf({sep}) < 0");
        if inner.contains(&idx_neg) || inner.contains(&idx_neg2) || inner.contains(&idx_lt) {
            return true;
        }
    }
    false
}

/// True when an initializer/assigned RHS expression is a non-attacker-controlled
/// path component: a string literal, an application config lookup with a literal
/// key (`config.get('...')`), or a filename-only extractor (`path.basename(...)`,
/// `*.extractFilename(...)`). Also unwraps `??` / `||` with a string literal fallback.
fn is_safe_js_path_rhs(node: tree_sitter::Node, src: &str) -> bool {
    match node.kind() {
        "parenthesized_expression" | "as_expression" | "non_null_expression" => node
            .named_child(0)
            .is_some_and(|inner| is_safe_js_path_rhs(inner, src)),
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|o| &src[o.byte_range()])
                .unwrap_or("");
            if matches!(op, "??" | "||") {
                let l = node.child_by_field_name("left");
                let r = node.child_by_field_name("right");
                return matches!((l, r), (Some(l), Some(r))
                    if is_safe_js_path_rhs(l, src)
                        && (r.kind() == "string" || is_safe_js_path_rhs(r, src)));
            }
            false
        }
        "call_expression" => {
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            let ft = &src[func.byte_range()];
            let fn_name = ft.rsplit('.').next().unwrap_or(ft);
            // Basename extractors strip directory separators.
            if fn_name == "basename" || fn_name == "extractFilename" {
                return true;
            }
            // Application config lookups with a static literal key (e.g. config.get('app.file')).
            if ft == "config.get" {
                if let Some(args) = node.child_by_field_name("arguments") {
                    if let Some(first) = args.named_child(0) {
                        if first.kind() == "string" {
                            return true;
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

/// True when `node` is a call to `fs.readdirSync(...)` / `readdirSync(...)`.
fn is_readdir_sync_call(node: tree_sitter::Node, src: &str) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return false;
    };
    let ft = &src[func.byte_range()];
    ft == "readdirSync" || ft.ends_with(".readdirSync")
}

/// True when `ident` is the loop variable of an enclosing `for (const ident of files)`
/// where `files` was initialized from `fs.readdirSync(...)`, OR the callback parameter
/// of `files.forEach((ident) => ...)` inside an enclosing `fs.readdir(..., (err, files) => ...)`.
fn is_readdir_entry_ident(sink_node: tree_sitter::Node, ident: &str, src: &str) -> bool {
    let mut cur = sink_node;
    while let Some(parent) = cur.parent() {
        // Case 1: for (const file of collection) { ... }
        // Both `file` (the entry) and `dirIdent` (if `collection = fs.readdirSync(dirIdent)`
        // where `dirIdent` is a top-level string constant) are safe directory-enumeration parts.
        if parent.kind() == "for_in_statement" {
            let left_matches = parent
                .child_by_field_name("left")
                .is_some_and(|l| &src[l.byte_range()] == ident);
            if let Some(right) = parent.child_by_field_name("right") {
                if left_matches {
                    if is_readdir_sync_call(right, src) {
                        return true;
                    }
                    if right.kind() == "identifier" {
                        let coll_name = &src[right.byte_range()];
                        if ident_initialized_by_readdir_sync(parent, coll_name, src).is_some() {
                            return true;
                        }
                    }
                } else if right.kind() == "identifier" {
                    let coll_name = &src[right.byte_range()];
                    if let Some(dir_arg) = ident_initialized_by_readdir_sync(parent, coll_name, src)
                    {
                        if dir_arg == ident {
                            return true;
                        }
                    }
                }
            }
        }
        // Case 2: files.forEach((ident) => { ... }) inside fs.readdir(..., (err, files) => { ... })
        if matches!(parent.kind(), "arrow_function" | "function_expression")
            && arrow_first_param_matches(parent, ident, src)
        {
            if let Some(call) = parent.parent().and_then(|a| a.parent()) {
                if call.kind() == "call_expression" {
                    if let Some(func) = call.child_by_field_name("function") {
                        if func.kind() == "member_expression" {
                            let prop = func
                                .child_by_field_name("property")
                                .map(|p| &src[p.byte_range()])
                                .unwrap_or("");
                            if matches!(prop, "forEach" | "map" | "filter") {
                                if let Some(obj) = func.child_by_field_name("object") {
                                    if obj.kind() == "identifier" {
                                        let coll_name = &src[obj.byte_range()];
                                        if is_readdir_callback_files_param(call, coll_name, src)
                                            || ident_initialized_by_readdir_sync(
                                                call, coll_name, src,
                                            )
                                            .is_some()
                                        {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        cur = parent;
    }
    false
}

fn arrow_first_param_matches(fn_node: tree_sitter::Node, ident: &str, src: &str) -> bool {
    if let Some(p) = fn_node.child_by_field_name("parameter") {
        return &src[p.byte_range()] == ident;
    }
    if let Some(params) = fn_node.child_by_field_name("parameters") {
        if let Some(first) = params.named_child(0) {
            if first.kind() == "identifier" {
                return &src[first.byte_range()] == ident;
            }
            if first.kind() == "required_parameter" {
                return first
                    .child_by_field_name("pattern")
                    .is_some_and(|pat| &src[pat.byte_range()] == ident);
            }
        }
    }
    false
}

fn is_readdir_callback_files_param(node: tree_sitter::Node, coll_name: &str, src: &str) -> bool {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        if matches!(parent.kind(), "arrow_function" | "function_expression") {
            let second_param_matches = parent
                .child_by_field_name("parameters")
                .and_then(|ps| ps.named_child(1))
                .is_some_and(|p| {
                    if p.kind() == "identifier" {
                        &src[p.byte_range()] == coll_name
                    } else if p.kind() == "required_parameter" {
                        p.child_by_field_name("pattern")
                            .is_some_and(|pat| &src[pat.byte_range()] == coll_name)
                    } else {
                        false
                    }
                });
            if second_param_matches {
                if let Some(call) = parent.parent().and_then(|a| a.parent()) {
                    if call.kind() == "call_expression" {
                        if let Some(func) = call.child_by_field_name("function") {
                            let ft = &src[func.byte_range()];
                            if ft == "readdir" || ft.ends_with(".readdir") {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        cur = parent;
    }
    false
}

fn ident_initialized_by_readdir_sync(
    scope_node: tree_sitter::Node,
    name: &str,
    src: &str,
) -> Option<String> {
    let mut fn_scope = scope_node;
    while let Some(p) = fn_scope.parent() {
        fn_scope = p;
        if matches!(
            p.kind(),
            "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
                | "program"
        ) {
            break;
        }
    }
    let mut found: Option<String> = None;
    walk_tree(fn_scope, src, &mut |n, s| {
        if found.is_some() {
            return;
        }
        if n.kind() == "variable_declarator" {
            let id_ok = n
                .child_by_field_name("name")
                .is_some_and(|id| &s[id.byte_range()] == name);
            if id_ok {
                if let Some(val) = n.child_by_field_name("value") {
                    if is_readdir_sync_call(val, s) {
                        let dir_arg = val
                            .child_by_field_name("arguments")
                            .and_then(|a| a.named_child(0))
                            .filter(|arg| arg.kind() == "identifier")
                            .map(|arg| s[arg.byte_range()].to_string())
                            .unwrap_or_default();
                        found = Some(dir_arg);
                    }
                }
            }
        }
    });
    found
}

/// True when `ident` is provably sourced from a safe non-user source in the file:
/// an `fs.readdir`/`fs.readdirSync` entry, or every declaration/assignment to `ident`
/// before `sink_node` uses a safe RHS (string literal, `config.get('...')`,
/// `path.basename(...)`, or `*.extractFilename(...)`) and `ident` is not a function parameter.
fn ident_is_safe_path_source(sink_node: tree_sitter::Node, ident: &str, src: &str) -> bool {
    if is_readdir_entry_ident(sink_node, ident, src) {
        return true;
    }
    // Walk up to the program root and inspect all declarations/assignments of `ident`
    // in the enclosing function (or top-level module scope) up to `sink_node`.
    let mut root = sink_node;
    let mut enclosing_fn = None;
    while let Some(p) = root.parent() {
        if enclosing_fn.is_none()
            && matches!(
                p.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
            )
        {
            enclosing_fn = Some(p);
        }
        root = p;
    }
    // If `ident` is a parameter of the enclosing function, it is caller-controlled.
    if let Some(fn_node) = enclosing_fn {
        let mut is_param = false;
        if let Some(params) = fn_node.child_by_field_name("parameters") {
            walk_tree(params, src, &mut |n, s| {
                if n.kind() == "identifier" && &s[n.byte_range()] == ident {
                    is_param = true;
                }
            });
        }
        if let Some(p) = fn_node.child_by_field_name("parameter") {
            if &src[p.byte_range()] == ident {
                is_param = true;
            }
        }
        if is_param {
            return false;
        }
    }

    let sink_start = sink_node.start_byte();
    let mut saw_safe_def = false;
    let mut saw_unsafe_def = false;

    // Check declarations/assignments in enclosing function AND top-level statements
    let mut check_node = |n: tree_sitter::Node, s: &str| {
        if n.start_byte() >= sink_start {
            return;
        }
        if n.kind() == "variable_declarator" {
            let id_ok = n
                .child_by_field_name("name")
                .is_some_and(|id| &s[id.byte_range()] == ident);
            if id_ok {
                if let Some(val) = n.child_by_field_name("value") {
                    if is_safe_js_path_rhs(val, s) {
                        saw_safe_def = true;
                    } else {
                        saw_unsafe_def = true;
                    }
                } else {
                    saw_unsafe_def = true;
                }
            }
        } else if n.kind() == "assignment_expression" {
            let left_ok = n
                .child_by_field_name("left")
                .is_some_and(|l| l.kind() == "identifier" && &s[l.byte_range()] == ident);
            if left_ok {
                if let Some(right) = n.child_by_field_name("right") {
                    if is_safe_js_path_rhs(right, s) {
                        saw_safe_def = true;
                    } else {
                        saw_unsafe_def = true;
                    }
                }
            }
        }
    };

    // Walk top-level statements + enclosing function body
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "lexical_declaration" | "variable_declaration" | "export_statement"
        ) {
            walk_tree(child, src, &mut check_node);
        }
    }
    if let Some(fn_node) = enclosing_fn {
        walk_tree(fn_node, src, &mut check_node);
    }

    saw_safe_def && !saw_unsafe_def
}

/// True when `sink_node` sits inside the `consequence` branch of an enclosing
/// `if_statement` in the same function that explicitly guards every dynamic
/// identifier in `path_arg` against path separators.
pub(crate) fn path_arg_is_guarded(
    sink_node: tree_sitter::Node,
    path_arg: tree_sitter::Node,
    src: &str,
) -> bool {
    let mut idents = Vec::new();
    if !collect_path_dynamic_idents(path_arg, src, &mut idents) {
        return false;
    }
    if idents.is_empty() {
        // E.g. path.join(__dirname, path.basename(x)) — no unguarded dynamic idents.
        return true;
    }
    // Every dynamic identifier must either come from a provably safe non-user source
    // (readdir entry, static string const, config.get('...'), basename/extractFilename)
    // or be guarded by an enclosing if-consequence in the same function.
    idents.iter().all(|ident| {
        if ident_is_safe_path_source(sink_node, ident, src) {
            return true;
        }
        let mut cur = sink_node;
        while let Some(parent) = cur.parent() {
            if matches!(
                parent.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
            ) {
                break;
            }
            if parent.kind() == "if_statement" {
                let in_consequence = parent.child_by_field_name("consequence").is_some_and(|c| {
                    c.start_byte() <= sink_node.start_byte() && sink_node.end_byte() <= c.end_byte()
                });
                if in_consequence {
                    if let Some(cond) = parent.child_by_field_name("condition") {
                        if condition_blocks_traversal(cond, src, ident) {
                            return true;
                        }
                    }
                }
            }
            cur = parent;
        }
        false
    })
}
